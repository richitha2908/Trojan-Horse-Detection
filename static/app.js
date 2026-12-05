// SentinelHost — Frontend Dashboard Controller

let threatDoughnutChart = null;
let riskBarChart = null;
let monitorInterval = null;
let selectedFiles = [];

const TAB_META = {
  overview: {
    title: "Overview Dashboard",
    subtitle: "Host-based Trojan detection, telemetry, and audit reporting",
  },
  scanner: {
    title: "File & Folder Scanner",
    subtitle: "Multi-layer SHA-256, Shannon entropy, heuristic & static pattern scanning",
  },
  monitor: {
    title: "Live Process & Network Monitor",
    subtitle: "Real-time psutil process behavior and active socket telemetry",
  },
  quarantine: {
    title: "Quarantine Vault",
    subtitle: "Isolated Trojan artifacts neutralized with .quarantined extension",
  },
  demo: {
    title: "Viva Demo Lab",
    subtitle: "Harmless academic test samples for live semester presentation",
  },
};

document.addEventListener("DOMContentLoaded", () => {
  lucide.createIcons();
  initDropZone();
  loadHistory();
  loadQuarantine();
  loadSystemMonitor();
  toggleAutoRefresh();
});

function switchTab(tabId) {
  document.querySelectorAll(".tab-panel").forEach((el) => el.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach((el) => el.classList.remove("active"));

  document.getElementById(`tab-${tabId}`).classList.add("active");
  document.getElementById(`nav-${tabId}`).classList.add("active");

  const meta = TAB_META[tabId] || TAB_META.overview;
  document.getElementById("page-title").textContent = meta.title;
  document.getElementById("page-subtitle").textContent = meta.subtitle;

  if (tabId === "overview") loadHistory();
  if (tabId === "quarantine") loadQuarantine();
  if (tabId === "monitor") loadSystemMonitor();

  lucide.createIcons();
}

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  const colors = {
    info: "bg-[#0F172A] text-white",
    success: "bg-[#10B981] text-white",
    warning: "bg-[#F59E0B] text-white",
    error: "bg-[#EF4444] text-white",
  };
  const toast = document.createElement("div");
  toast.className = `px-4 py-3 rounded-lg shadow-lg text-sm font-medium flex items-center gap-2 transition-opacity duration-300 ${colors[type] || colors.info}`;
  toast.textContent = message;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = "0";
    setTimeout(() => toast.remove(), 300);
  }, 3500);
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function statusBadge(status) {
  if (status === "Clean") {
    return `<span class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-[#10B981] border border-emerald-200">Clean</span>`;
  }
  if (status === "Suspicious") {
    return `<span class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-50 text-[#F59E0B] border border-amber-200">Suspicious</span>`;
  }
  if (status === "Trojan Detected") {
    return `<span class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-red-50 text-[#EF4444] border border-red-200">Trojan Detected</span>`;
  }
  return `<span class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-slate-100 text-slate-600">${escapeHtml(status)}</span>`;
}

function riskBarHtml(score) {
  let color = "bg-[#10B981]";
  if (score >= 70) color = "bg-[#EF4444]";
  else if (score >= 30) color = "bg-[#F59E0B]";
  return `
    <div class="flex items-center gap-2">
      <div class="w-16 bg-slate-100 rounded-full h-1.5 overflow-hidden">
        <div class="${color} h-1.5 rounded-full" style="width: ${score}%"></div>
      </div>
      <span class="text-xs font-semibold text-slate-700">${score}</span>
    </div>
  `;
}

// ==================== OVERVIEW & HISTORY ====================

async function loadHistory() {
  const q = document.getElementById("history-search")?.value || "";
  const status = document.getElementById("history-status-filter")?.value || "";
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (status) params.set("status", status);

  try {
    const res = await fetch(`/api/history?${params.toString()}`);
    const data = await res.json();

    const stats = data.stats;
    document.getElementById("kpi-total").textContent = stats.total_scans;
    document.getElementById("kpi-clean").textContent = stats.clean_count;
    document.getElementById("kpi-suspicious").textContent = stats.suspicious_count;
    document.getElementById("kpi-trojan").textContent = stats.quarantine_count;
    document.getElementById("sidebar-quarantine-badge").textContent = stats.quarantine_count;

    renderCharts(stats, data.history);
    renderHistoryTable(data.history);
  } catch (err) {
    console.error("Failed to load history:", err);
  }
}

function renderHistoryTable(rows) {
  const tbody = document.getElementById("history-table-body");
  if (!rows || rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="px-5 py-8 text-center text-slate-400">No matching scan records found.</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map(
      (r) => `
      <tr class="hover:bg-slate-50/80 transition">
        <td class="px-5 py-3 text-xs text-slate-500 whitespace-nowrap">${escapeHtml(r.timestamp)}</td>
        <td class="px-5 py-3 font-medium text-[#0F172A]">
          ${escapeHtml(r.filename)}
          ${r.quarantined ? `<span class="ml-1.5 text-[10px] px-1.5 py-0.5 rounded bg-red-50 text-[#EF4444] border border-red-200 font-semibold">Quarantined</span>` : ""}
        </td>
        <td class="px-5 py-3 font-mono text-xs text-slate-500" title="${escapeHtml(r.sha256)}">${escapeHtml(r.sha256.slice(0, 14))}...</td>
        <td class="px-5 py-3 text-xs text-slate-600">${Number(r.entropy).toFixed(2)}</td>
        <td class="px-5 py-3">${riskBarHtml(r.risk_score)}</td>
        <td class="px-5 py-3">${statusBadge(r.status)}</td>
        <td class="px-5 py-3 text-xs text-slate-600 max-w-xs">${escapeHtml(r.threat_reason)}</td>
      </tr>
    `
    )
    .join("");
}

function renderCharts(stats, history) {
  const ctxDoughnut = document.getElementById("threatDoughnutChart").getContext("2d");
  const ctxBar = document.getElementById("riskBarChart").getContext("2d");

  const doughnutData = [stats.clean_count, stats.suspicious_count, stats.trojan_count];

  if (threatDoughnutChart) threatDoughnutChart.destroy();
  threatDoughnutChart = new Chart(ctxDoughnut, {
    type: "doughnut",
    data: {
      labels: ["Clean", "Suspicious", "Trojan Detected"],
      datasets: [
        {
          data: doughnutData.some((v) => v > 0) ? doughnutData : [1, 0, 0],
          backgroundColor: ["#10B981", "#F59E0B", "#EF4444"],
          borderWidth: 2,
          borderColor: "#FFFFFF",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "68%",
      plugins: {
        legend: {
          position: "bottom",
          labels: { boxWidth: 12, font: { size: 11 } },
        },
      },
    },
  });

  const recent = (history || []).slice(0, 10).reverse();
  const labels = recent.map((r) =>
    r.filename.length > 16 ? r.filename.slice(0, 14) + "…" : r.filename
  );
  const scores = recent.map((r) => r.risk_score);
  const barColors = recent.map((r) =>
    r.risk_score >= 70 ? "#EF4444" : r.risk_score >= 30 ? "#F59E0B" : "#10B981"
  );

  if (riskBarChart) riskBarChart.destroy();
  riskBarChart = new Chart(ctxBar, {
    type: "bar",
    data: {
      labels: labels.length ? labels : ["No Scans Yet"],
      datasets: [
        {
          label: "Risk Score",
          data: scores.length ? scores : [0],
          backgroundColor: barColors.length ? barColors : ["#E2E8F0"],
          borderRadius: 6,
          barThickness: 24,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: { beginAtZero: true, max: 100, grid: { color: "#F1F5F9" } },
        x: { grid: { display: false }, ticks: { font: { size: 11 } } },
      },
      plugins: {
        legend: { display: false },
      },
    },
  });
}

// ==================== FILE & DIRECTORY SCANNER ====================

function initDropZone() {
  const dropZone = document.getElementById("drop-zone");
  if (!dropZone) return;

  ["dragenter", "dragover"].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.add("border-[#2563EB]", "bg-blue-50/50");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.remove("border-[#2563EB]", "bg-blue-50/50");
    });
  });

  dropZone.addEventListener("drop", (e) => {
    if (e.dataTransfer?.files?.length) {
      handleFileSelection(e.dataTransfer.files);
    }
  });
}

function handleFileSelection(fileList) {
  selectedFiles = Array.from(fileList);
  const listEl = document.getElementById("selected-files-list");
  if (selectedFiles.length === 0) {
    listEl.classList.add("hidden");
    return;
  }
  listEl.classList.remove("hidden");
  listEl.innerHTML = `<span class="font-medium text-[#2563EB]">${selectedFiles.length} file(s) ready:</span> ${selectedFiles
    .map((f) => escapeHtml(f.name))
    .join(", ")}`;
}

async function scanUploadedFiles() {
  if (!selectedFiles.length) {
    showToast("Please select at least one file to scan.", "warning");
    return;
  }
  const formData = new FormData();
  selectedFiles.forEach((f) => formData.append("files", f));

  try {
    const res = await fetch("/api/scan-file", { method: "POST", body: formData });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Scan failed", "error");
      return;
    }
    renderScanCards("scanner-results-container", data.results);
    document.getElementById("scanner-result-count").textContent = `${data.count} file(s) scanned`;
    showToast(`Scanned ${data.count} uploaded file(s).`, "success");
    loadHistory();
    loadQuarantine();
  } catch (err) {
    showToast("Error communicating with scanner backend.", "error");
  }
}

async function scanDirectory() {
  const dirPath = document.getElementById("directory-path-input").value.trim();
  if (!dirPath) {
    showToast("Please enter a directory path.", "warning");
    return;
  }

  try {
    const res = await fetch("/api/scan-directory", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ directory: dirPath }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Directory scan failed", "error");
      return;
    }
    renderScanCards("scanner-results-container", data.results);
    document.getElementById(
      "scanner-result-count"
    ).textContent = `${data.summary.total} scanned (${data.summary.trojan} Trojan, ${data.summary.suspicious} Suspicious, ${data.summary.clean} Clean)`;
    showToast(`Directory scan complete: ${data.summary.total} file(s) analyzed.`, "success");
    loadHistory();
    loadQuarantine();
  } catch (err) {
    showToast("Directory scan request failed.", "error");
  }
}

async function scanUrl() {
  const urlInput = document.getElementById("url-scan-input");
  const targetUrl = urlInput.value.trim();
  if (!targetUrl) {
    showToast("Please enter a URL or link to scan.", "warning");
    return;
  }

  const btn = document.getElementById("url-scan-btn");
  btn.disabled = true;
  btn.classList.add("opacity-60");

  try {
    const res = await fetch("/api/scan-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "URL scan failed", "error");
      return;
    }
    renderScanCards("scanner-results-container", data.results);
    document.getElementById("scanner-result-count").textContent = `Scanned URL: ${data.url}`;
    showToast("URL scan completed.", "success");
    loadHistory();
    loadQuarantine();
  } catch (err) {
    showToast("Error scanning URL.", "error");
  } finally {
    btn.disabled = false;
    btn.classList.remove("opacity-60");
  }
}

function renderScanCards(containerId, results) {
  const container = document.getElementById(containerId);
  if (!results || results.length === 0) {
    container.innerHTML = `<p class="text-sm text-slate-400 text-center py-6">No files found to scan.</p>`;
    return;
  }

  container.innerHTML = results
    .map((r) => {
      const borderClass =
        r.status === "Trojan Detected"
          ? "border-red-200 bg-red-50/30"
          : r.status === "Suspicious"
          ? "border-amber-200 bg-amber-50/30"
          : "border-[#E2E8F0] bg-white";

      const layers = (r.detection_layers || [])
        .map(
          (l) =>
            `<span class="px-2 py-0.5 text-[11px] font-medium rounded bg-slate-100 text-slate-700">${escapeHtml(l)}</span>`
        )
        .join(" ");

      return `
        <div class="p-4 rounded-xl border ${borderClass} flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div class="space-y-1.5">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-semibold text-sm text-[#0F172A]">${escapeHtml(r.filename)}</span>
              ${statusBadge(r.status)}
              ${
                r.quarantined
                  ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-red-100 text-[#EF4444]">Auto-Quarantined</span>`
                  : ""
              }
            </div>
            <p class="text-xs text-slate-600">${escapeHtml(r.threat_reason)}</p>
            <div class="flex flex-wrap items-center gap-3 text-[11px] text-slate-500 pt-1">
              <span><strong>SHA-256:</strong> <code class="font-mono">${escapeHtml((r.sha256 || "").slice(0, 20))}...</code></span>
              <span><strong>Entropy:</strong> ${Number(r.entropy || 0).toFixed(2)}</span>
              <span><strong>Layers:</strong> ${layers}</span>
            </div>
          </div>
          <div class="shrink-0 flex flex-col items-end gap-1">
            <span class="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">Risk Score</span>
            ${riskBarHtml(r.risk_score || 0)}
          </div>
        </div>
      `;
    })
    .join("");
}

// ==================== LIVE PROCESS & NETWORK MONITOR ====================

function toggleAutoRefresh() {
  const enabled = document.getElementById("auto-refresh-toggle")?.checked;
  if (monitorInterval) {
    clearInterval(monitorInterval);
    monitorInterval = null;
  }
  if (enabled) {
    monitorInterval = setInterval(() => {
      loadSystemMonitor();
    }, 5000);
  }
}

async function loadSystemMonitor() {
  try {
    const res = await fetch("/api/system-monitor");
    const data = await res.json();

    document.getElementById("monitor-last-updated").textContent = data.timestamp;
    document.getElementById("cpu-percent").textContent = `${data.cpu.percent}%`;
    document.getElementById("cpu-cores").textContent = `${data.cpu.cores} cores`;
    document.getElementById("cpu-bar").style.width = `${Math.min(data.cpu.percent, 100)}%`;

    document.getElementById("ram-percent").textContent = `${data.memory.percent}%`;
    document.getElementById("ram-detail").textContent = `${data.memory.used_gb} / ${data.memory.total_gb} GB`;
    document.getElementById("ram-bar").style.width = `${Math.min(data.memory.percent, 100)}%`;

    document.getElementById("proc-total").textContent = data.summary.total_processes;
    document.getElementById("proc-flagged").textContent = data.summary.flagged_processes;
    document.getElementById("conn-total").textContent = data.summary.active_connections;
    document.getElementById("conn-flagged").textContent = data.summary.flagged_connections;

    const procBody = document.getElementById("processes-table-body");
    procBody.innerHTML = data.processes
      .map(
        (p) => `
        <tr class="${p.is_flagged ? "bg-amber-50/50" : "hover:bg-slate-50"} transition">
          <td class="px-5 py-2.5 font-mono text-xs text-slate-600">${p.pid}</td>
          <td class="px-5 py-2.5 font-medium text-[#0F172A]">${escapeHtml(p.name)}</td>
          <td class="px-5 py-2.5 text-xs text-slate-600">${p.cpu_percent}%</td>
          <td class="px-5 py-2.5 text-xs text-slate-600">${p.memory_percent}%</td>
          <td class="px-5 py-2.5 text-xs text-slate-500 max-w-xs truncate" title="${escapeHtml(p.exe_path)}">${escapeHtml(p.exe_path)}</td>
          <td class="px-5 py-2.5">
            ${
              p.is_flagged
                ? `<span class="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold bg-amber-100 text-[#F59E0B]">${escapeHtml(p.flag_reason)}</span>`
                : `<span class="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-[#10B981]">Normal</span>`
            }
          </td>
        </tr>
      `
      )
      .join("");

    const connBody = document.getElementById("connections-table-body");
    if (!data.connections.length) {
      connBody.innerHTML = `<tr><td colspan="6" class="px-5 py-6 text-center text-slate-400">No active ESTABLISHED or LISTEN connections visible.</td></tr>`;
    } else {
      connBody.innerHTML = data.connections
        .map(
          (c) => `
          <tr class="${c.is_flagged ? "bg-red-50/40" : "hover:bg-slate-50"} transition">
            <td class="px-5 py-2.5 font-mono text-xs text-slate-600">${c.pid}</td>
            <td class="px-5 py-2.5 font-medium text-[#0F172A]">${escapeHtml(c.process_name)}</td>
            <td class="px-5 py-2.5 font-mono text-xs text-slate-600">${escapeHtml(c.local_address)}</td>
            <td class="px-5 py-2.5 font-mono text-xs text-slate-600">${escapeHtml(c.remote_address)}</td>
            <td class="px-5 py-2.5 text-xs font-medium text-slate-700">${escapeHtml(c.status)}</td>
            <td class="px-5 py-2.5">
              ${
                c.is_flagged
                  ? `<span class="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold bg-red-100 text-[#EF4444]">${escapeHtml(c.flag_reason)}</span>`
                  : `<span class="text-xs text-slate-400">Clean</span>`
              }
            </td>
          </tr>
        `
        )
        .join("");
    }
  } catch (err) {
    console.error("Failed to fetch system monitor:", err);
  }
}

// ==================== QUARANTINE VAULT ====================

async function loadQuarantine() {
  try {
    const res = await fetch("/api/quarantine");
    const data = await res.json();
    document.getElementById("sidebar-quarantine-badge").textContent = data.count;

    const tbody = document.getElementById("quarantine-table-body");
    if (!data.items || data.items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="px-5 py-8 text-center text-slate-400">Quarantine Vault is currently empty.</td></tr>`;
      return;
    }

    tbody.innerHTML = data.items
      .map(
        (item) => `
        <tr class="hover:bg-slate-50 transition">
          <td class="px-5 py-3 font-medium text-[#0F172A]">
            ${escapeHtml(item.original_filename)}
            <p class="text-[11px] text-slate-400 font-normal truncate max-w-xs" title="${escapeHtml(item.original_path)}">${escapeHtml(item.original_path)}</p>
          </td>
          <td class="px-5 py-3 font-mono text-xs text-slate-500" title="${escapeHtml(item.sha256)}">${escapeHtml(item.sha256.slice(0, 16))}...</td>
          <td class="px-5 py-3">${riskBarHtml(item.risk_score)}</td>
          <td class="px-5 py-3 text-xs text-slate-600 max-w-xs">${escapeHtml(item.threat_reason)}</td>
          <td class="px-5 py-3 text-xs text-slate-500 whitespace-nowrap">${escapeHtml(item.timestamp)}</td>
          <td class="px-5 py-3 text-right whitespace-nowrap space-x-2">
            <button onclick="restoreQuarantine(${item.id})"
              class="px-3 py-1.5 rounded-lg border border-[#E2E8F0] bg-white hover:bg-emerald-50 hover:text-[#10B981] hover:border-emerald-200 text-xs font-medium text-slate-700 transition">
              Restore
            </button>
            <button onclick="deleteQuarantine(${item.id})"
              class="px-3 py-1.5 rounded-lg bg-red-50 hover:bg-[#EF4444] hover:text-white text-[#EF4444] border border-red-200 text-xs font-medium transition">
              Delete Permanently
            </button>
          </td>
        </tr>
      `
      )
      .join("");
  } catch (err) {
    console.error("Failed to load quarantine vault:", err);
  }
}

async function restoreQuarantine(id) {
  try {
    const res = await fetch(`/api/quarantine/restore/${id}`, { method: "POST" });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Restore failed", "error");
      return;
    }
    showToast(data.message, "success");
    loadQuarantine();
    loadHistory();
  } catch (err) {
    showToast("Error restoring file.", "error");
  }
}

async function deleteQuarantine(id) {
  try {
    const res = await fetch(`/api/quarantine/delete/${id}`, { method: "DELETE" });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Delete failed", "error");
      return;
    }
    showToast(data.message, "info");
    loadQuarantine();
    loadHistory();
  } catch (err) {
    showToast("Error deleting quarantined file.", "error");
  }
}

// ==================== VIVA DEMO LAB ====================

async function runOneClickDemo() {
  try {
    const res = await fetch("/api/scan-demo", { method: "POST" });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Demo scan failed", "error");
      return;
    }
    switchTab("demo");
    renderScanCards("demo-results-container", data.results);
    showToast(`Viva Demo Scan complete: ${data.count} sample(s) analyzed.`, "success");
    loadHistory();
    loadQuarantine();
  } catch (err) {
    showToast("Failed to run demo scan.", "error");
  }
}

async function resetDemoSamples() {
  try {
    const res = await fetch("/api/demo/reset", { method: "POST" });
    const data = await res.json();
    showToast(data.message || "Demo samples reset.", "info");
    loadQuarantine();
  } catch (err) {
    showToast("Failed to reset demo samples.", "error");
  }
}
