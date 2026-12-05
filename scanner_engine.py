"""
Trojan Horse Detection & Host Security System - Core Detection Engine
Provides multi-layer static, heuristic, signature, and behavioral telemetry analysis.
"""

import hashlib
import json
import math
import os
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

import psutil

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SIGNATURES_FILE = os.path.join(BASE_DIR, "signatures.json")

DOUBLE_EXT_DOCS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".jpg", ".jpeg", ".png", ".gif", ".zip", ".rar", ".csv",
}

RISKY_EXEC_EXTS = {".exe", ".scr", ".bat", ".vbs", ".cmd", ".ps1", ".hta", ".pif", ".com", ".js"}

SUSPICIOUS_PATTERNS: List[Tuple[str, str, int]] = [
    ("powershell -enc", "Encoded PowerShell execution command", 20),
    ("powershell -encodedcommand", "Encoded PowerShell execution command", 20),
    ("keylogger", "Keylogger reference / capability indicator", 20),
    ("reverse_shell", "Reverse shell payload indicator", 20),
    ("socket.connect", "Raw outbound socket connection call", 15),
    (
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\run",
        "Windows Registry Run persistence key",
        20,
    ),
    ("createremotethread", "Process injection API (CreateRemoteThread)", 25),
    ("virtualallocex", "Remote memory allocation API (VirtualAllocEx)", 20),
    ("writeprocessmemory", "Remote memory write API (WriteProcessMemory)", 20),
    ("wscript.shell", "Windows Script Host execution object", 15),
    ("cmd.exe /c", "Command shell invocation", 15),
]

SUSPICIOUS_PORTS = {4444, 5555, 6666, 1337, 31337, 9001, 12345, 27374}
SUSPICIOUS_PATH_FRAGMENTS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\downloads\\",
    "/tmp/",
    "/var/tmp/",
)


def load_signatures(path: str = SIGNATURES_FILE) -> Dict[str, Dict[str, Any]]:
    """Load known Trojan SHA-256 signatures from JSON file."""
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("signatures", {})


def calculate_sha256(data: bytes) -> str:
    """Compute SHA-256 hex digest for raw file bytes."""
    return hashlib.sha256(data).hexdigest()


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate byte-level Shannon entropy (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def check_double_extension(filename: str) -> Tuple[bool, int, Optional[str]]:
    """Detect disguised double extensions (e.g., .pdf.exe) or risky script extensions."""
    lower_name = os.path.basename(filename).lower()
    parts = lower_name.split(".")
    if len(parts) >= 3:
        prev_ext = f".{parts[-2]}"
        last_ext = f".{parts[-1]}"
        if prev_ext in DOUBLE_EXT_DOCS and last_ext in RISKY_EXEC_EXTS:
            return (
                True,
                55,
                f"Disguised double extension detected ({prev_ext}{last_ext})",
            )
    _, ext = os.path.splitext(lower_name)
    if ext in {".scr", ".vbs", ".bat", ".hta", ".pif"}:
        return (
            True,
            35,
            f"High-risk executable/script extension ({ext})",
        )
    return False, 0, None


def scan_suspicious_patterns(data: bytes) -> Tuple[List[str], int]:
    """Scan raw file bytes for suspicious Trojan/malware indicators."""
    text_lower = data.decode("utf-8", errors="ignore").lower()
    matched_reasons: List[str] = []
    score = 0
    seen_descriptions = set()

    for pattern, description, weight in SUSPICIOUS_PATTERNS:
        if pattern in text_lower:
            if description not in seen_descriptions:
                matched_reasons.append(f"Static pattern '{pattern}' ({description})")
                seen_descriptions.add(description)
                score += weight

    # Cap static pattern contribution at 65 unless paired with other heuristics/signatures
    return matched_reasons, min(score, 65)


def classify_score(score: int) -> str:
    """Map numeric risk score (0-100) to classification label."""
    if score >= 70:
        return "Trojan Detected"
    if score >= 30:
        return "Suspicious"
    return "Clean"


def scan_bytes(
    filename: str,
    data: bytes,
    file_path: Optional[str] = None,
    signatures: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run all static, heuristic, and signature detection layers on file bytes."""
    if signatures is None:
        signatures = load_signatures()

    sha256_hash = calculate_sha256(data)
    entropy = calculate_shannon_entropy(data)
    file_size = len(data)

    findings: List[str] = []
    risk_score = 0
    detection_layers: List[str] = []

    # Layer 1: Cryptographic Signature Match
    sig_match = signatures.get(sha256_hash)
    if sig_match:
        sig_name = sig_match.get("name", "Trojan.Unknown")
        sig_family = sig_match.get("family", "Generic")
        findings.append(f"Signature Match: {sig_name} (Family: {sig_family})")
        detection_layers.append("Signature")
        risk_score = 100

    # Layer 2: Heuristic Double-Extension / Risky Extension Check
    has_double_ext, ext_score, ext_reason = check_double_extension(filename)
    if has_double_ext and ext_reason:
        findings.append(ext_reason)
        detection_layers.append("Heuristic")
        risk_score += ext_score

    # Layer 3: Shannon Entropy Analysis
    if entropy > 7.2:
        findings.append(
            f"High Shannon entropy ({entropy:.2f} > 7.20): potential packed/encrypted payload"
        )
        if "Heuristic" not in detection_layers:
            detection_layers.append("Heuristic")
        risk_score += 35

    # Layer 4: Static Pattern / String Analysis
    pattern_findings, pattern_score = scan_suspicious_patterns(data)
    if pattern_findings:
        findings.extend(pattern_findings)
        detection_layers.append("Static Pattern")
        risk_score += pattern_score

    risk_score = min(risk_score, 100)
    status = classify_score(risk_score)
    threat_reason = "; ".join(findings) if findings else "No threats or anomalies detected"

    return {
        "filename": os.path.basename(filename),
        "file_path": file_path or os.path.basename(filename),
        "file_size": file_size,
        "sha256": sha256_hash,
        "entropy": entropy,
        "risk_score": risk_score,
        "status": status,
        "detection_layers": detection_layers if detection_layers else ["Verified Clean"],
        "findings": findings,
        "threat_reason": threat_reason,
        "signature_name": sig_match.get("name") if sig_match else None,
    }


def scan_file_on_disk(
    file_path: str, signatures: Optional[Dict[str, Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """Read a file from disk and run multi-layer detection."""
    with open(file_path, "rb") as f:
        data = f.read()
    return scan_bytes(
        filename=os.path.basename(file_path),
        data=data,
        file_path=os.path.abspath(file_path),
        signatures=signatures,
    )


def get_system_telemetry() -> Dict[str, Any]:
    """Collect real-time CPU, RAM, running processes, and network connections via psutil."""
    cpu_percent = psutil.cpu_percent(interval=0.15)
    mem = psutil.virtual_memory()

    # Collect network connections first to correlate suspicious ports with PIDs
    pid_suspicious_ports: Dict[int, List[int]] = {}
    connections_list: List[Dict[str, Any]] = []
    proc_name_cache: Dict[int, str] = {}

    try:
        raw_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, RuntimeError, OSError):
        raw_conns = []

    for conn in raw_conns:
        if conn.status not in ("ESTABLISHED", "LISTEN"):
            continue
        laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "-"
        raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-"
        lport = conn.laddr.port if conn.laddr else None
        rport = conn.raddr.port if conn.raddr else None

        is_port_suspicious = (lport in SUSPICIOUS_PORTS) or (rport in SUSPICIOUS_PORTS)
        pid = conn.pid
        if pid and is_port_suspicious:
            pid_suspicious_ports.setdefault(pid, []).append(
                rport if rport in SUSPICIOUS_PORTS else lport
            )

        proc_name = "System"
        if pid:
            if pid not in proc_name_cache:
                try:
                    proc_name_cache[pid] = psutil.Process(pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name_cache[pid] = "Unknown"
            proc_name = proc_name_cache[pid]

        connections_list.append(
            {
                "pid": pid or 0,
                "process_name": proc_name,
                "local_address": laddr,
                "remote_address": raddr,
                "status": conn.status,
                "is_flagged": is_port_suspicious,
                "flag_reason": (
                    f"Suspicious port detected ({rport or lport})"
                    if is_port_suspicious
                    else ""
                ),
            }
        )

    # Sort connections so flagged or ESTABLISHED appear first
    connections_list.sort(
        key=lambda c: (not c["is_flagged"], c["status"] != "ESTABLISHED")
    )

    processes_list: List[Dict[str, Any]] = []
    flagged_process_count = 0

    for proc in psutil.process_iter(
        ["pid", "name", "cpu_percent", "memory_percent", "exe", "status"]
    ):
        try:
            info = proc.info
            pid = info["pid"]
            name = info.get("name") or "Unknown"
            exe_path = info.get("exe") or ""
            cpu_p = round(info.get("cpu_percent") or 0.0, 1)
            mem_p = round(info.get("memory_percent") or 0.0, 2)
            status = info.get("status") or "running"

            exe_lower = exe_path.lower()
            flags: List[str] = []

            if any(frag in exe_lower for frag in SUSPICIOUS_PATH_FRAGMENTS):
                flags.append("Executing from Temp/Downloads directory")
            if pid in pid_suspicious_ports:
                ports_str = ", ".join(str(p) for p in set(pid_suspicious_ports[pid]))
                flags.append(f"Suspicious port activity ({ports_str})")

            is_flagged = len(flags) > 0
            if is_flagged:
                flagged_process_count += 1

            processes_list.append(
                {
                    "pid": pid,
                    "name": name,
                    "cpu_percent": cpu_p,
                    "memory_percent": mem_p,
                    "exe_path": exe_path or "Protected / System",
                    "status": status,
                    "is_flagged": is_flagged,
                    "flag_reason": "; ".join(flags),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    # Prioritize flagged processes, then highest memory/CPU usage
    processes_list.sort(
        key=lambda p: (not p["is_flagged"], -(p["memory_percent"] + p["cpu_percent"]))
    )

    flagged_connections_count = sum(1 for c in connections_list if c["is_flagged"])

    return {
        "cpu": {
            "percent": round(cpu_percent, 1),
            "cores": psutil.cpu_count(logical=True) or 1,
        },
        "memory": {
            "percent": round(mem.percent, 1),
            "used_gb": round(mem.used / (1024 ** 3), 2),
            "total_gb": round(mem.total / (1024 ** 3), 2),
        },
        "summary": {
            "total_processes": len(processes_list),
            "flagged_processes": flagged_process_count,
            "active_connections": len(connections_list),
            "flagged_connections": flagged_connections_count,
        },
        "processes": processes_list[:60],
        "connections": connections_list[:60],
    }
