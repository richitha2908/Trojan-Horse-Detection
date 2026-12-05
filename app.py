"""
Trojan Horse Detection & Host Security System - Flask Backend
Serves the Enterprise Security Dashboard and provides REST APIs for:
- Multi-layer file & directory scanning
- Real-time psutil process & network telemetry
- Quarantine vault management (auto-quarantine, restore, permanent delete)
- SQLite scan history & CSV audit report export
"""

import csv
import io
import json
import os
import shutil
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from flask import Flask, Response, jsonify, render_template, request

from scanner_engine import (
    get_system_telemetry,
    load_signatures,
    scan_bytes,
    scan_file_on_disk,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "security_logs.db")
QUARANTINE_DIR = os.path.join(BASE_DIR, "quarantine")
RESTORED_DIR = os.path.join(BASE_DIR, "restored_files")
DEMO_DIR = os.path.join(BASE_DIR, "demo_samples")

os.makedirs(QUARANTINE_DIR, exist_ok=True)
os.makedirs(RESTORED_DIR, exist_ok=True)
os.makedirs(DEMO_DIR, exist_ok=True)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB upload limit


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initialize SQLite tables for scan logs and quarantine vault."""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            entropy REAL NOT NULL,
            risk_score INTEGER NOT NULL,
            status TEXT NOT NULL,
            threat_reason TEXT NOT NULL,
            detection_layers TEXT NOT NULL,
            quarantined INTEGER NOT NULL DEFAULT 0,
            timestamp TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_filename TEXT NOT NULL,
            original_path TEXT NOT NULL,
            quarantine_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            threat_reason TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


init_db()


def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def quarantine_file(
    filename: str,
    original_path: Optional[str],
    raw_bytes: Optional[bytes],
    sha256: str,
    risk_score: int,
    threat_reason: str,
) -> Dict[str, Any]:
    """Isolate a detected Trojan file into quarantine/ with .quarantined extension."""
    safe_name = os.path.basename(filename).replace(" ", "_")
    unique_name = f"{uuid.uuid4().hex[:10]}_{safe_name}.quarantined"
    quarantine_path = os.path.join(QUARANTINE_DIR, unique_name)

    if original_path and os.path.exists(original_path):
        shutil.move(original_path, quarantine_path)
        stored_original_path = original_path
    else:
        with open(quarantine_path, "wb") as f:
            f.write(raw_bytes or b"")
        stored_original_path = os.path.join(RESTORED_DIR, os.path.basename(filename))

    ts = now_iso()
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO quarantine (
            original_filename, original_path, quarantine_path,
            sha256, risk_score, threat_reason, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            os.path.basename(filename),
            stored_original_path,
            quarantine_path,
            sha256,
            risk_score,
            threat_reason,
            ts,
        ),
    )
    q_id = cur.lastrowid
    conn.commit()
    conn.close()

    return {
        "quarantine_id": q_id,
        "quarantine_path": quarantine_path,
        "timestamp": ts,
    }


def log_scan_result(result: Dict[str, Any], quarantined: bool) -> int:
    """Persist a scan result in SQLite scan_logs."""
    ts = now_iso()
    result["timestamp"] = ts
    result["quarantined"] = quarantined
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO scan_logs (
            filename, file_path, file_size, sha256, entropy,
            risk_score, status, threat_reason, detection_layers,
            quarantined, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result["filename"],
            result["file_path"],
            result["file_size"],
            result["sha256"],
            result["entropy"],
            result["risk_score"],
            result["status"],
            result["threat_reason"],
            json.dumps(result["detection_layers"]),
            1 if quarantined else 0,
            ts,
        ),
    )
    log_id = cur.lastrowid
    conn.commit()
    conn.close()
    result["id"] = log_id
    return log_id


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan-file", methods=["POST"])
def api_scan_file():
    """Scan one or more uploaded files."""
    uploaded_files = request.files.getlist("files")
    if not uploaded_files:
        single = request.files.get("file")
        if single:
            uploaded_files = [single]

    if not uploaded_files or all(f.filename == "" for f in uploaded_files):
        return jsonify({"error": "No file uploaded"}), 400

    signatures = load_signatures()
    results: List[Dict[str, Any]] = []

    for f in uploaded_files:
        if not f.filename:
            continue
        raw_bytes = f.read()
        scan_res = scan_bytes(
            filename=f.filename,
            data=raw_bytes,
            file_path=f"Uploaded: {f.filename}",
            signatures=signatures,
        )

        quarantined = False
        if scan_res["status"] == "Trojan Detected":
            q_info = quarantine_file(
                filename=scan_res["filename"],
                original_path=None,
                raw_bytes=raw_bytes,
                sha256=scan_res["sha256"],
                risk_score=scan_res["risk_score"],
                threat_reason=scan_res["threat_reason"],
            )
            quarantined = True
            scan_res["quarantine_info"] = q_info

        log_scan_result(scan_res, quarantined=quarantined)
        results.append(scan_res)

    return jsonify({"count": len(results), "results": results})


@app.route("/api/scan-url", methods=["POST"])
def api_scan_url():
    """Fetch content from a provided URL/link and run multi-layer Trojan detection."""
    payload = request.get_json(silent=True) or {}
    target_url = (payload.get("url") or "").strip()

    if not target_url:
        return jsonify({"error": "URL is required"}), 400

    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    parsed = urllib.parse.urlparse(target_url)
    if not parsed.netloc:
        return jsonify({"error": "Invalid URL format"}), 400

    req = urllib.request.Request(
        target_url,
        headers={"User-Agent": "SentinelHost-SecurityScanner/1.0"},
    )

    max_bytes = 20 * 1024 * 1024  # 20 MB safety cap
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw_bytes = resp.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                return jsonify({"error": "Remote file exceeds 20 MB scan limit"}), 413

            content_disp = resp.headers.get("Content-Disposition", "")
            content_type = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    except urllib.error.HTTPError as exc:
        return jsonify({"error": f"HTTP {exc.code}: {exc.reason}"}), 400
    except urllib.error.URLError as exc:
        return jsonify({"error": f"Failed to reach URL: {exc.reason}"}), 400
    except Exception as exc:
        return jsonify({"error": f"URL fetch failed: {exc}"}), 400

    # Determine filename from Content-Disposition or URL path
    filename = ""
    if "filename=" in content_disp:
        filename = content_disp.split("filename=")[-1].strip().strip('"').strip("'")
    if not filename:
        url_path = urllib.parse.unquote(parsed.path or "")
        filename = os.path.basename(url_path)
    if not filename:
        ext = ".html" if "html" in content_type else ".txt" if "text" in content_type else ".bin"
        filename = f"{parsed.netloc.replace(':', '_')}{ext}"

    signatures = load_signatures()
    scan_res = scan_bytes(
        filename=filename,
        data=raw_bytes,
        file_path=target_url,
        signatures=signatures,
    )

    quarantined = False
    if scan_res["status"] == "Trojan Detected":
        q_info = quarantine_file(
            filename=scan_res["filename"],
            original_path=None,
            raw_bytes=raw_bytes,
            sha256=scan_res["sha256"],
            risk_score=scan_res["risk_score"],
            threat_reason=scan_res["threat_reason"],
        )
        quarantined = True
        scan_res["quarantine_info"] = q_info

    log_scan_result(scan_res, quarantined=quarantined)
    return jsonify({"url": target_url, "count": 1, "results": [scan_res]})


@app.route("/api/scan-directory", methods=["POST"])
def api_scan_directory():
    """Scan all files inside a specified local directory."""
    payload = request.get_json(silent=True) or {}
    target_dir = (payload.get("directory") or "").strip()

    if not target_dir:
        return jsonify({"error": "Directory path is required"}), 400

    if not os.path.isabs(target_dir):
        target_dir = os.path.abspath(os.path.join(BASE_DIR, target_dir))

    if not os.path.exists(target_dir) or not os.path.isdir(target_dir):
        return jsonify({"error": f"Directory not found: {target_dir}"}), 404

    signatures = load_signatures()
    results: List[Dict[str, Any]] = []
    max_files = 200

    for root, dirs, files in os.walk(target_dir):
        # Never scan the quarantine directory itself
        dirs[:] = [d for d in dirs if os.path.abspath(os.path.join(root, d)) != os.path.abspath(QUARANTINE_DIR)]
        for fname in sorted(files):
            if len(results) >= max_files:
                break
            fpath = os.path.join(root, fname)
            try:
                scan_res = scan_file_on_disk(fpath, signatures=signatures)
            except (OSError, PermissionError) as exc:
                results.append(
                    {
                        "filename": fname,
                        "file_path": fpath,
                        "status": "Error",
                        "risk_score": 0,
                        "threat_reason": f"Unreadable file: {exc}",
                        "detection_layers": ["Skipped"],
                        "quarantined": False,
                    }
                )
                continue

            quarantined = False
            if scan_res["status"] == "Trojan Detected":
                q_info = quarantine_file(
                    filename=scan_res["filename"],
                    original_path=fpath,
                    raw_bytes=None,
                    sha256=scan_res["sha256"],
                    risk_score=scan_res["risk_score"],
                    threat_reason=scan_res["threat_reason"],
                )
                quarantined = True
                scan_res["quarantine_info"] = q_info

            log_scan_result(scan_res, quarantined=quarantined)
            results.append(scan_res)

        if len(results) >= max_files:
            break

    summary = {
        "total": len(results),
        "clean": sum(1 for r in results if r.get("status") == "Clean"),
        "suspicious": sum(1 for r in results if r.get("status") == "Suspicious"),
        "trojan": sum(1 for r in results if r.get("status") == "Trojan Detected"),
    }

    return jsonify({"directory": target_dir, "summary": summary, "results": results})


@app.route("/api/scan-demo", methods=["POST"])
def api_scan_demo():
    """One-click scan of the built-in demo_samples/ folder for live viva demonstration."""
    signatures = load_signatures()
    results: List[Dict[str, Any]] = []

    if os.path.exists(DEMO_DIR):
        for fname in sorted(os.listdir(DEMO_DIR)):
            fpath = os.path.join(DEMO_DIR, fname)
            if not os.path.isfile(fpath):
                continue
            scan_res = scan_file_on_disk(fpath, signatures=signatures)
            quarantined = False
            if scan_res["status"] == "Trojan Detected":
                q_info = quarantine_file(
                    filename=scan_res["filename"],
                    original_path=fpath,
                    raw_bytes=None,
                    sha256=scan_res["sha256"],
                    risk_score=scan_res["risk_score"],
                    threat_reason=scan_res["threat_reason"],
                )
                quarantined = True
                scan_res["quarantine_info"] = q_info

            log_scan_result(scan_res, quarantined=quarantined)
            results.append(scan_res)

    return jsonify(
        {
            "directory": DEMO_DIR,
            "count": len(results),
            "results": results,
        }
    )


@app.route("/api/demo/reset", methods=["POST"])
def api_demo_reset():
    """Restore or recreate trojan_payload_sim.bin in demo_samples/ for repeatable viva demos."""
    demo_trojan_path = os.path.join(DEMO_DIR, "trojan_payload_sim.bin")
    if not os.path.exists(demo_trojan_path):
        # Remove any quarantined copy of trojan_payload_sim.bin if present
        conn = get_db_connection()
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT id, quarantine_path FROM quarantine WHERE original_filename = ?",
            ("trojan_payload_sim.bin",),
        ).fetchall()
        for row in rows:
            if os.path.exists(row["quarantine_path"]):
                try:
                    os.remove(row["quarantine_path"])
                except OSError:
                    pass
            cur.execute("DELETE FROM quarantine WHERE id = ?", (row["id"],))
        conn.commit()
        conn.close()

        content = (
            "TROJAN-SIM-PAYLOAD-V1::HARMLESS-ACADEMIC-TEST-SIGNATURE-0001\n"
            "This is a completely harmless dummy binary/text file created solely for\n"
            "semester cybersecurity viva demonstration. Its SHA-256 hash is registered\n"
            "in signatures.json as Trojan.Win32.Agent.Sim to demonstrate cryptographic\n"
            "hash signature matching and automatic quarantine isolation.\n"
        )
        with open(demo_trojan_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)

    return jsonify({"message": "Demo samples are ready for scanning.", "demo_dir": DEMO_DIR})


@app.route("/api/system-monitor", methods=["GET"])
def api_system_monitor():
    """Return real-time CPU, RAM, processes, and network connections via psutil."""
    telemetry = get_system_telemetry()
    telemetry["timestamp"] = now_iso()
    return jsonify(telemetry)


@app.route("/api/quarantine", methods=["GET"])
def api_get_quarantine():
    """List all files currently isolated in the Quarantine Vault."""
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM quarantine ORDER BY id DESC"
    ).fetchall()
    conn.close()
    items = [dict(r) for r in rows]
    return jsonify({"count": len(items), "items": items})


@app.route("/api/quarantine/restore/<int:item_id>", methods=["POST"])
def api_restore_quarantine(item_id: int):
    """Restore a quarantined file back to its original path."""
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM quarantine WHERE id = ?", (item_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Quarantine record not found"}), 404

    q_path = row["quarantine_path"]
    orig_path = row["original_path"]

    if os.path.exists(q_path):
        os.makedirs(os.path.dirname(orig_path), exist_ok=True)
        shutil.move(q_path, orig_path)

    conn.execute("DELETE FROM quarantine WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()

    return jsonify(
        {
            "message": f"Restored {row['original_filename']} to {orig_path}",
            "restored_path": orig_path,
        }
    )


@app.route("/api/quarantine/delete/<int:item_id>", methods=["DELETE"])
def api_delete_quarantine(item_id: int):
    """Permanently delete a quarantined file from disk and database."""
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM quarantine WHERE id = ?", (item_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Quarantine record not found"}), 404

    q_path = row["quarantine_path"]
    if os.path.exists(q_path):
        os.remove(q_path)

    conn.execute("DELETE FROM quarantine WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()

    return jsonify({"message": f"Permanently deleted {row['original_filename']}"})


@app.route("/api/history", methods=["GET"])
def api_history():
    """Fetch scan history and dashboard aggregate statistics."""
    query_text = (request.args.get("q") or "").strip().lower()
    status_filter = (request.args.get("status") or "").strip()

    conn = get_db_connection()
    all_rows = conn.execute("SELECT * FROM scan_logs ORDER BY id DESC").fetchall()
    q_count = conn.execute("SELECT COUNT(*) AS cnt FROM quarantine").fetchone()["cnt"]
    conn.close()

    stats = {
        "total_scans": len(all_rows),
        "clean_count": sum(1 for r in all_rows if r["status"] == "Clean"),
        "suspicious_count": sum(1 for r in all_rows if r["status"] == "Suspicious"),
        "trojan_count": sum(1 for r in all_rows if r["status"] == "Trojan Detected"),
        "quarantine_count": q_count,
    }

    filtered = []
    for r in all_rows:
        item = dict(r)
        try:
            item["detection_layers"] = json.loads(item["detection_layers"])
        except Exception:
            item["detection_layers"] = []

        if status_filter and item["status"] != status_filter:
            continue
        if query_text:
            haystack = (
                f"{item['filename']} {item['sha256']} {item['threat_reason']} {item['status']}"
            ).lower()
            if query_text not in haystack:
                continue
        filtered.append(item)

    return jsonify({"stats": stats, "history": filtered[:200]})


@app.route("/api/export-report", methods=["GET"])
def api_export_report():
    """Download scan history as a CSV audit report."""
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM scan_logs ORDER BY id DESC").fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "ID",
            "Timestamp",
            "Filename",
            "File Path",
            "Size (Bytes)",
            "SHA-256",
            "Shannon Entropy",
            "Risk Score",
            "Status",
            "Detection Layers",
            "Quarantined",
            "Threat Reason",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r["id"],
                r["timestamp"],
                r["filename"],
                r["file_path"],
                r["file_size"],
                r["sha256"],
                r["entropy"],
                r["risk_score"],
                r["status"],
                r["detection_layers"],
                "Yes" if r["quarantined"] else "No",
                r["threat_reason"],
            ]
        )

    csv_data = output.getvalue()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=trojan_scan_audit_report.csv"
        },
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
