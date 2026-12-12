// Frontend controller for CyberWarden Desktop (Tauri v2).
import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";

// Scan output returned by the Rust backend.
interface ScanOutput {
  folder: string;
  web: boolean;
  minSeverity: string;
  grade: string;
  score: number;
  totalFindings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  filesScanned: number;
  dashboardHtml: string;
}

// App metadata returned by get_app_info.
interface AppInfo {
  version: string;
  engineReady: boolean;
}

// Local storage keys for theme and recent folder history.
const THEME_KEY = "cw_desktop_theme";
const RECENT_KEY = "cw_desktop_recent_folders";

// Cache DOM element references once on startup.
const appVersionEl = document.getElementById("appVersion") as HTMLElement;
const folderInput = document.getElementById("folderInput") as HTMLInputElement;
const browseBtn = document.getElementById("browseBtn") as HTMLButtonElement;
const scanBtn = document.getElementById("scanBtn") as HTMLButtonElement;
const webToggle = document.getElementById("webToggle") as HTMLInputElement;
const severitySelect = document.getElementById("severitySelect") as HTMLSelectElement;
const recentWrap = document.getElementById("recentWrap") as HTMLElement;
const recentList = document.getElementById("recentList") as HTMLElement;
const statusBar = document.getElementById("statusBar") as HTMLElement;
const resultHeader = document.getElementById("resultHeader") as HTMLElement;
const gradeBadge = document.getElementById("gradeBadge") as HTMLElement;
const scoreValue = document.getElementById("scoreValue") as HTMLElement;
const filesScannedEl = document.getElementById("filesScanned") as HTMLElement;
const severityChips = document.getElementById("severityChips") as HTMLElement;
const exportBtn = document.getElementById("exportBtn") as HTMLButtonElement;
const emptyState = document.getElementById("emptyState") as HTMLElement;
const dashboardFrame = document.getElementById("dashboardFrame") as HTMLIFrameElement;

// Keep the latest generated dashboard HTML in memory for one-click export.
let latestDashboardHtml = "";
let latestFolder = "";

// Apply the chosen theme ("system", "dark", or "light") and persist it.
function applyTheme(choice: string): void {
  const valid = choice === "dark" || choice === "light" ? choice : "system";
  if (valid === "system") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", valid);
  }
  try {
    localStorage.setItem(THEME_KEY, valid);
  } catch {
    // Ignore storage errors in restricted environments.
  }
  document.querySelectorAll<HTMLButtonElement>("[data-theme-choice]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.themeChoice === valid));
  });
}

// Read saved recent folders from localStorage.
function loadRecentFolders(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

// Save a newly scanned folder at the front of the recent list (max 5).
function rememberFolder(folder: string): void {
  const next = [folder, ...loadRecentFolders().filter((f) => f !== folder)].slice(0, 5);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors.
  }
  renderRecentFolders(next);
}

// Draw clickable recent-folder pills underneath the options row.
function renderRecentFolders(folders: string[]): void {
  recentList.innerHTML = "";
  if (folders.length === 0) {
    recentWrap.classList.add("hidden");
    return;
  }
  recentWrap.classList.remove("hidden");
  for (const folder of folders) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "recent-chip";
    btn.title = folder;
    btn.textContent = folder;
    btn.addEventListener("click", () => {
      folderInput.value = folder;
    });
    recentList.appendChild(btn);
  }
}

// Update the status bar text and optional error style.
function setStatus(message: string, isError = false): void {
  statusBar.textContent = message;
  statusBar.classList.toggle("error", isError);
}

// Render summary counts and embed the full offline HTML dashboard.
function renderScanResult(result: ScanOutput): void {
  latestDashboardHtml = result.dashboardHtml;
  latestFolder = result.folder;

  gradeBadge.textContent = result.grade;
  gradeBadge.className = "grade-badge";
  if (result.grade === "C") gradeBadge.classList.add("warn");
  if (result.grade === "D" || result.grade === "F") gradeBadge.classList.add("bad");

  scoreValue.textContent = String(Math.round(result.score));
  filesScannedEl.textContent = `${result.filesScanned} file${result.filesScanned === 1 ? "" : "s"} scanned`;

  // Build severity count pills cleanly using DOM APIs.
  severityChips.innerHTML = "";
  const items: Array<{ label: string; cls: string }> = [];
  if (result.critical > 0) items.push({ label: `${result.critical} Critical`, cls: "crit" });
  if (result.high > 0) items.push({ label: `${result.high} High`, cls: "high" });
  if (result.medium > 0) items.push({ label: `${result.medium} Medium`, cls: "med" });
  if (result.low > 0) items.push({ label: `${result.low} Low`, cls: "" });
  if (items.length === 0) items.push({ label: "No issues at this severity", cls: "ok" });

  for (const item of items) {
    const span = document.createElement("span");
    span.className = `chip ${item.cls}`.trim();
    span.textContent = item.label;
    severityChips.appendChild(span);
  }

  resultHeader.classList.remove("hidden");
  emptyState.classList.add("hidden");
  dashboardFrame.classList.remove("hidden");
  dashboardFrame.srcdoc = result.dashboardHtml;
}

// Open native Windows folder chooser dialog.
async function handleBrowse(): Promise<void> {
  try {
    const picked = await open({ directory: true, multiple: false, title: "Choose project folder to scan" });
    if (typeof picked === "string" && picked.trim()) {
      folderInput.value = picked;
      setStatus(`Selected: ${picked}`);
    }
  } catch (err) {
    setStatus(`Could not open folder picker: ${String(err)}`, true);
  }
}

// Invoke the Rust backend to scan the selected folder.
async function handleScan(): Promise<void> {
  const folder = folderInput.value.trim();
  if (!folder) {
    setStatus("Please choose a folder first.", true);
    return;
  }

  scanBtn.disabled = true;
  browseBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  setStatus(`Scanning ${folder}...`);

  try {
    const output = await invoke<ScanOutput>("run_scan", {
      request: {
        folder,
        web: webToggle.checked,
        minSeverity: severitySelect.value,
      },
    });
    rememberFolder(output.folder);
    renderScanResult(output);
    setStatus(
      `Done: Grade ${output.grade} (${Math.round(output.score)}/100) — ${output.totalFindings} finding${
        output.totalFindings === 1 ? "" : "s"
      }.`
    );
  } catch (err) {
    setStatus(String(err), true);
  } finally {
    scanBtn.disabled = false;
    browseBtn.disabled = false;
    scanBtn.textContent = "Run Security Scan";
  }
}

// Save the current offline HTML dashboard to a user-chosen file.
async function handleExport(): Promise<void> {
  if (!latestDashboardHtml) return;
  try {
    const defaultName = latestFolder
      ? `${latestFolder.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "project"}-cyberwarden-report.html`
      : "cyberwarden-report.html";
    const destination = await save({
      title: "Export Offline CyberWarden Report",
      defaultPath: defaultName,
      filters: [{ name: "HTML Report", extensions: ["html"] }],
    });
    if (!destination) return;
    const saved = await invoke<string>("export_dashboard", {
      html: latestDashboardHtml,
      outputPath: destination,
    });
    setStatus(`Report saved to ${saved}`);
  } catch (err) {
    setStatus(`Export failed: ${String(err)}`, true);
  }
}

// Wire up UI events and load initial preferences on startup.
async function init(): Promise<void> {
  let savedTheme = "system";
  try {
    savedTheme = localStorage.getItem(THEME_KEY) || "system";
  } catch {
    // Keep system default.
  }
  applyTheme(savedTheme);
  renderRecentFolders(loadRecentFolders());

  document.querySelectorAll<HTMLButtonElement>("[data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice || "system"));
  });

  browseBtn.addEventListener("click", handleBrowse);
  scanBtn.addEventListener("click", handleScan);
  exportBtn.addEventListener("click", handleExport);
  folderInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleScan();
  });

  try {
    const info = await invoke<AppInfo>("get_app_info");
    appVersionEl.textContent = `v${info.version} • Offline security scanner for AI setups & web apps`;
    if (!info.engineReady) {
      setStatus("Scanner engine not found. Run `npm run build` in repo root first.", true);
    }
  } catch {
    // Running inside plain browser preview without Tauri runtime.
  }
}

init();
