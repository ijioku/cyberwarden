// Frontend controller for CyberWarden Desktop (Tauri v2).
import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import { openPath, openUrl } from "@tauri-apps/plugin-opener";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";

// Scan output returned by the Rust backend.
interface ScanOutput {
  target: string;
  isFile: boolean;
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
  rawJson: string;
  sha256: string | null;
  malwareStatus: string;
  malwareDetails: string;
}

// App metadata returned by get_app_info.
interface AppInfo {
  version: string;
  engineReady: boolean;
  defenderAvailable: boolean;
}

// Threat detected by Windows Defender during a Full System Scan.
interface SystemThreat {
  name: string;
  severity: string;
  paths: string[];
  status: string;
}

// Privacy/spyware item (remote access, camera/mic, startup entry).
interface PrivacyItem {
  category: string;
  name: string;
  detail: string;
  risk: string;
  pid: number | null;
}

// Running user application shown in the RAM & GPU Booster.
interface HeavyProcess {
  pid: number;
  name: string;
  ramMb: number;
  path: string;
  isHeavyApp: boolean;
}

// Sample file inside a cache bucket shown before cleaning.
interface CacheFilePreview {
  name: string;
  path: string;
  sizeMb: number;
}

// Safe cleanable cache bucket (Temp, Chrome, Edge, Brave, Discord).
interface CacheCategory {
  id: string;
  label: string;
  path: string;
  fileCount: number;
  sizeMb: number;
  sampleFiles: CacheFilePreview[];
}

// Fast 2-second snapshot of privacy/spyware, RAM/GPU usage, and caches.
interface SystemSnapshot {
  totalRamGb: number;
  usedRamGb: number;
  privacyItems: PrivacyItem[];
  heavyProcesses: HeavyProcess[];
  caches: CacheCategory[];
}

// Result returned by run_system_scan.
interface SystemScanOutput {
  scanType: string;
  defenderStatus: string;
  defenderSummary: string;
  threats: SystemThreat[];
}

// Result returned by clean_temp_files.
interface CleanResult {
  filesRemoved: number;
  freedMb: number;
}

// Persistent global settings saved on this PC.
interface GlobalSettings {
  theme: "system" | "dark" | "light";
  web: boolean;
  minSeverity: "info" | "low" | "medium" | "high" | "critical";
  runMalwareScan: boolean;
  autoOpenExport: boolean;
  autoCheckUpdates: boolean;
}

// Default global settings for first launch.
const DEFAULT_SETTINGS: GlobalSettings = {
  theme: "system",
  web: true,
  minSeverity: "low",
  runMalwareScan: true,
  autoOpenExport: false,
  autoCheckUpdates: true,
};

// Local storage keys for settings and recent paths.
const SETTINGS_KEY = "cw_desktop_global_settings";
const RECENT_KEY = "cw_desktop_recent_paths";

// Cache DOM references once on startup.
const appVersionEl = document.getElementById("appVersion") as HTMLElement;
const targetInput = document.getElementById("targetInput") as HTMLInputElement;
const browseFolderBtn = document.getElementById("browseFolderBtn") as HTMLButtonElement;
const browseFileBtn = document.getElementById("browseFileBtn") as HTMLButtonElement;
const scanBtn = document.getElementById("scanBtn") as HTMLButtonElement;
const webToggle = document.getElementById("webToggle") as HTMLInputElement;
const malwareToggle = document.getElementById("malwareToggle") as HTMLInputElement;
const severitySelect = document.getElementById("severitySelect") as HTMLSelectElement;
const recentWrap = document.getElementById("recentWrap") as HTMLElement;
const recentList = document.getElementById("recentList") as HTMLElement;
const statusBar = document.getElementById("statusBar") as HTMLElement;
const emptyScanNotice = document.getElementById("emptyScanNotice") as HTMLElement;
const resultHeader = document.getElementById("resultHeader") as HTMLElement;
const gradeBadge = document.getElementById("gradeBadge") as HTMLElement;
const scoreValue = document.getElementById("scoreValue") as HTMLElement;
const filesScannedEl = document.getElementById("filesScanned") as HTMLElement;
const severityChips = document.getElementById("severityChips") as HTMLElement;
const malwareLine = document.getElementById("malwareLine") as HTMLElement;
const vtBtn = document.getElementById("vtBtn") as HTMLButtonElement;
const exportJsonBtn = document.getElementById("exportJsonBtn") as HTMLButtonElement;
const exportHtmlBtn = document.getElementById("exportHtmlBtn") as HTMLButtonElement;
const emptyState = document.getElementById("emptyState") as HTMLElement;
const dashboardFrame = document.getElementById("dashboardFrame") as HTMLIFrameElement;

// Settings modal elements.
const settingsBtn = document.getElementById("settingsBtn") as HTMLButtonElement;
const settingsOverlay = document.getElementById("settingsOverlay") as HTMLElement;
const closeSettingsBtn = document.getElementById("closeSettingsBtn") as HTMLButtonElement;
const settingTheme = document.getElementById("settingTheme") as HTMLSelectElement;
const settingSeverity = document.getElementById("settingSeverity") as HTMLSelectElement;
const settingWeb = document.getElementById("settingWeb") as HTMLInputElement;
const settingMalware = document.getElementById("settingMalware") as HTMLInputElement;
const settingAutoOpen = document.getElementById("settingAutoOpen") as HTMLInputElement;
const settingAutoUpdate = document.getElementById("settingAutoUpdate") as HTMLInputElement;
const checkUpdateBtn = document.getElementById("checkUpdateBtn") as HTMLButtonElement;
const updateCheckStatus = document.getElementById("updateCheckStatus") as HTMLElement;
const clearHistoryBtn = document.getElementById("clearHistoryBtn") as HTMLButtonElement;

// Update banner elements.
const updateBanner = document.getElementById("updateBanner") as HTMLElement;
const updateTitle = document.getElementById("updateTitle") as HTMLElement;
const updateMessage = document.getElementById("updateMessage") as HTMLElement;
const installUpdateBtn = document.getElementById("installUpdateBtn") as HTMLButtonElement;
const dismissUpdateBtn = document.getElementById("dismissUpdateBtn") as HTMLButtonElement;

// Mode tabs and Full System Scan elements.
const tabProjectBtn = document.getElementById("tabProjectBtn") as HTMLButtonElement;
const tabSystemBtn = document.getElementById("tabSystemBtn") as HTMLButtonElement;
const projectView = document.getElementById("projectView") as HTMLElement;
const systemView = document.getElementById("systemView") as HTMLElement;
const hotspotSysScanBtn = document.getElementById("hotspotSysScanBtn") as HTMLButtonElement;
const quickSysScanBtn = document.getElementById("quickSysScanBtn") as HTMLButtonElement;
const fullSysScanBtn = document.getElementById("fullSysScanBtn") as HTMLButtonElement;
const refreshSnapshotBtn = document.getElementById("refreshSnapshotBtn") as HTMLButtonElement;
const exportSysPdfBtn = document.getElementById("exportSysPdfBtn") as HTMLButtonElement;
const exportSysAiBtn = document.getElementById("exportSysAiBtn") as HTMLButtonElement;
const systemStatusBar = document.getElementById("systemStatusBar") as HTMLElement;
const defenderSummary = document.getElementById("defenderSummary") as HTMLElement;
const remediateAllBtn = document.getElementById("remediateAllBtn") as HTMLButtonElement;
const threatList = document.getElementById("threatList") as HTMLElement;
const ramSummary = document.getElementById("ramSummary") as HTMLElement;
const processList = document.getElementById("processList") as HTMLElement;
const killSelectedBtn = document.getElementById("killSelectedBtn") as HTMLButtonElement;
const killHeavyBtn = document.getElementById("killHeavyBtn") as HTMLButtonElement;
const cacheSummary = document.getElementById("cacheSummary") as HTMLElement;
const cacheList = document.getElementById("cacheList") as HTMLElement;
const cleanSelectedCachesBtn = document.getElementById("cleanSelectedCachesBtn") as HTMLButtonElement;
const privacyList = document.getElementById("privacyList") as HTMLElement;

// Keep the latest system snapshot and Defender scan in memory for PDF/AI report export.
let latestSnapshot: SystemSnapshot | null = null;
let latestSystemScan: SystemScanOutput | null = null;
let scanTimerHandle: number | null = null;

// Keep the latest scan result and pending update handle in memory.
let currentSettings: GlobalSettings = loadSettings();
let latestOutput: ScanOutput | null = null;
let pendingUpdate: Update | null = null;

// Load saved global settings from localStorage with safe fallbacks.
function loadSettings(): GlobalSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (!raw) return { ...DEFAULT_SETTINGS };
    const parsed = JSON.parse(raw) as Partial<GlobalSettings>;
    return {
      theme: parsed.theme === "dark" || parsed.theme === "light" ? parsed.theme : "system",
      web: typeof parsed.web === "boolean" ? parsed.web : DEFAULT_SETTINGS.web,
      minSeverity:
        parsed.minSeverity && ["info", "low", "medium", "high", "critical"].includes(parsed.minSeverity)
          ? parsed.minSeverity
          : DEFAULT_SETTINGS.minSeverity,
      runMalwareScan:
        typeof parsed.runMalwareScan === "boolean"
          ? parsed.runMalwareScan
          : DEFAULT_SETTINGS.runMalwareScan,
      autoOpenExport:
        typeof parsed.autoOpenExport === "boolean"
          ? parsed.autoOpenExport
          : DEFAULT_SETTINGS.autoOpenExport,
      autoCheckUpdates:
        typeof parsed.autoCheckUpdates === "boolean"
          ? parsed.autoCheckUpdates
          : DEFAULT_SETTINGS.autoCheckUpdates,
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

// Save updated global settings to localStorage.
function saveSettings(next: GlobalSettings): void {
  currentSettings = next;
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors in restricted contexts.
  }
}

// Sync the chosen theme into the embedded dashboard iframe so top and bottom always match.
function syncIframeTheme(theme: "system" | "dark" | "light"): void {
  try {
    const doc = dashboardFrame.contentDocument;
    if (!doc) return;
    doc.documentElement.setAttribute("data-theme", theme);
    doc.querySelectorAll<HTMLButtonElement>(".seg button").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.theme === theme));
    });
  } catch {
    // Iframe not loaded yet; onload handler will sync it.
  }
}

// Apply theme to the main window, top buttons, Settings dropdown, and embedded dashboard.
function applyTheme(choice: "system" | "dark" | "light"): void {
  if (choice === "system") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", choice);
  }
  document.querySelectorAll<HTMLButtonElement>("[data-theme-choice]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.themeChoice === choice));
  });
  settingTheme.value = choice;
  syncIframeTheme(choice);
  saveSettings({ ...currentSettings, theme: choice });
}

// Apply all saved settings to the main scan controls and Settings modal inputs.
function syncControlsFromSettings(): void {
  webToggle.checked = currentSettings.web;
  malwareToggle.checked = currentSettings.runMalwareScan;
  severitySelect.value = currentSettings.minSeverity;

  settingTheme.value = currentSettings.theme;
  settingSeverity.value = currentSettings.minSeverity;
  settingWeb.checked = currentSettings.web;
  settingMalware.checked = currentSettings.runMalwareScan;
  settingAutoOpen.checked = currentSettings.autoOpenExport;
  settingAutoUpdate.checked = currentSettings.autoCheckUpdates;
  applyTheme(currentSettings.theme);
}

// Read saved recent paths from localStorage.
function loadRecentPaths(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

// Save a newly scanned path at the front of the recent list (max 5).
function rememberPath(targetPath: string): void {
  const next = [targetPath, ...loadRecentPaths().filter((p) => p !== targetPath)].slice(0, 5);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors.
  }
  renderRecentPaths(next);
}

// Draw clickable recent-path pills underneath the options row.
function renderRecentPaths(paths: string[]): void {
  recentList.innerHTML = "";
  if (paths.length === 0) {
    recentWrap.classList.add("hidden");
    return;
  }
  recentWrap.classList.remove("hidden");
  for (const item of paths) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "recent-chip";
    btn.title = item;
    btn.textContent = item;
    btn.addEventListener("click", () => {
      targetInput.value = item;
    });
    recentList.appendChild(btn);
  }
}

// Update the status bar text and optional error style.
function setStatus(message: string, isError = false): void {
  statusBar.textContent = message;
  statusBar.classList.toggle("error", isError);
}

// Render summary counts, Windows Defender malware status, and the embedded offline dashboard.
function renderScanResult(result: ScanOutput): void {
  latestOutput = result;

  // Warn clearly if 0 code/config files matched (for example, an empty folder or .vscode).
  emptyScanNotice.classList.toggle("hidden", result.filesScanned > 0 || result.isFile);

  gradeBadge.textContent = result.grade;
  gradeBadge.className = "grade-badge";
  if (result.grade === "C") gradeBadge.classList.add("warn");
  if (result.grade === "D" || result.grade === "F" || result.malwareStatus === "threat") {
    gradeBadge.classList.add("bad");
  }

  scoreValue.textContent = String(Math.round(result.score));
  filesScannedEl.textContent = result.isFile
    ? `1 file scanned${result.sha256 ? ` • SHA-256: ${result.sha256.slice(0, 12)}...` : ""}`
    : `${result.filesScanned} file${result.filesScanned === 1 ? "" : "s"} scanned`;

  // Build severity count pills safely via DOM APIs.
  severityChips.innerHTML = "";
  const items: Array<{ label: string; cls: string }> = [];
  if (result.critical > 0) items.push({ label: `${result.critical} Critical`, cls: "crit" });
  if (result.high > 0) items.push({ label: `${result.high} High`, cls: "high" });
  if (result.medium > 0) items.push({ label: `${result.medium} Medium`, cls: "med" });
  if (result.low > 0) items.push({ label: `${result.low} Low`, cls: "" });
  if (items.length === 0) items.push({ label: "No code issues at this severity", cls: "ok" });

  for (const item of items) {
    const span = document.createElement("span");
    span.className = `chip ${item.cls}`.trim();
    span.textContent = item.label;
    severityChips.appendChild(span);
  }

  // Show Windows Defender malware scan status clearly.
  malwareLine.className = "malware-line";
  if (result.malwareStatus === "clean") {
    malwareLine.classList.add("clean");
    malwareLine.textContent = `🛡 Malware Scan: Clean — ${result.malwareDetails}`;
  } else if (result.malwareStatus === "threat") {
    malwareLine.classList.add("threat");
    malwareLine.textContent = `⚠ Malware Scan: THREAT DETECTED — ${result.malwareDetails}`;
  } else {
    malwareLine.textContent = `🛡 Malware Scan: ${result.malwareDetails}`;
  }

  // Show VirusTotal hash button whenever a single file was scanned and hashed.
  vtBtn.classList.toggle("hidden", !result.sha256);

  resultHeader.classList.remove("hidden");
  emptyState.classList.add("hidden");
  dashboardFrame.classList.remove("hidden");
  dashboardFrame.srcdoc = result.dashboardHtml;
}

// Open native Windows folder chooser dialog.
async function handleBrowseFolder(): Promise<void> {
  try {
    const picked = await open({ directory: true, multiple: false, title: "Choose project folder to scan" });
    if (typeof picked === "string" && picked.trim()) {
      targetInput.value = picked;
      setStatus(`Selected folder: ${picked}`);
    }
  } catch (err) {
    setStatus(`Could not open folder picker: ${String(err)}`, true);
  }
}

// Open native Windows single-file chooser dialog.
async function handleBrowseFile(): Promise<void> {
  try {
    const picked = await open({ directory: false, multiple: false, title: "Choose a file to scan" });
    if (typeof picked === "string" && picked.trim()) {
      targetInput.value = picked;
      setStatus(`Selected file: ${picked}`);
    }
  } catch (err) {
    setStatus(`Could not open file picker: ${String(err)}`, true);
  }
}

// Invoke the Rust backend to scan the selected folder or file.
async function handleScan(): Promise<void> {
  const target = targetInput.value.trim();
  if (!target) {
    setStatus("Please choose a folder or file first.", true);
    return;
  }

  // Save current quick-toggle choices globally so they stick next time.
  saveSettings({
    ...currentSettings,
    web: webToggle.checked,
    runMalwareScan: malwareToggle.checked,
    minSeverity: severitySelect.value as GlobalSettings["minSeverity"],
  });

  scanBtn.disabled = true;
  browseFolderBtn.disabled = true;
  browseFileBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  setStatus(`Scanning ${target}...`);

  try {
    const output = await invoke<ScanOutput>("run_scan", {
      request: {
        target,
        web: webToggle.checked,
        minSeverity: severitySelect.value,
        runMalwareScan: malwareToggle.checked,
      },
    });
    rememberPath(output.target);
    renderScanResult(output);
    setStatus(
      `Done: Grade ${output.grade} (${Math.round(output.score)}/100) — ${output.totalFindings} code finding${
        output.totalFindings === 1 ? "" : "s"
      } • Malware: ${output.malwareStatus}.`
    );
  } catch (err) {
    setStatus(String(err), true);
  } finally {
    scanBtn.disabled = false;
    browseFolderBtn.disabled = false;
    browseFileBtn.disabled = false;
    scanBtn.textContent = "Run Security Scan";
  }
}

// Helper to build a clean default filename for exports.
function defaultExportBase(): string {
  const raw = latestOutput?.target ?? "project";
  return raw.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "project";
}

// Save the offline HTML dashboard to disk (and optionally open it in the browser).
async function handleExportHtml(): Promise<void> {
  if (!latestOutput?.dashboardHtml) return;
  try {
    const destination = await save({
      title: "Export Offline CyberWarden Report",
      defaultPath: `${defaultExportBase()}-cyberwarden-report.html`,
      filters: [{ name: "HTML Report", extensions: ["html"] }],
    });
    if (!destination) return;
    const saved = await invoke<string>("export_report_file", {
      content: latestOutput.dashboardHtml,
      outputPath: destination,
    });
    setStatus(`HTML report saved to ${saved}`);
    if (currentSettings.autoOpenExport) {
      await openPath(saved);
    }
  } catch (err) {
    setStatus(`HTML export failed: ${String(err)}`, true);
  }
}

// Save the raw scan report as JSON using a native Windows save dialog.
async function handleExportJson(): Promise<void> {
  if (!latestOutput?.rawJson) return;
  try {
    const destination = await save({
      title: "Export CyberWarden JSON Report",
      defaultPath: `${defaultExportBase()}-cyberwarden-report.json`,
      filters: [{ name: "JSON Report", extensions: ["json"] }],
    });
    if (!destination) return;
    const saved = await invoke<string>("export_report_file", {
      content: latestOutput.rawJson,
      outputPath: destination,
    });
    setStatus(`JSON report saved to ${saved}`);
  } catch (err) {
    setStatus(`JSON export failed: ${String(err)}`, true);
  }
}

// Open VirusTotal's public hash lookup page for the scanned file without uploading the file.
async function handleVirusTotal(): Promise<void> {
  if (!latestOutput?.sha256) return;
  try {
    await openUrl(`https://www.virustotal.com/gui/file/${latestOutput.sha256}`);
  } catch (err) {
    setStatus(`Could not open VirusTotal: ${String(err)}`, true);
  }
}

// Check GitHub Releases for a newer CyberWarden version (quiet on startup, verbose when clicked manually).
async function checkForUpdates(manual: boolean): Promise<void> {
  if (manual) {
    checkUpdateBtn.disabled = true;
    checkUpdateBtn.textContent = "Checking...";
    updateCheckStatus.textContent = "Checking GitHub Releases for updates...";
  }
  try {
    const update = await check();
    if (update) {
      pendingUpdate = update;
      updateTitle.textContent = `Update available: v${update.version}`;
      updateMessage.textContent = update.body?.trim()
        ? update.body.trim().slice(0, 140)
        : "A newer version of CyberWarden is ready to install automatically.";
      updateBanner.classList.remove("hidden");
      updateCheckStatus.textContent = `Version ${update.version} is ready to install.`;
    } else if (manual) {
      updateCheckStatus.textContent = "You are already on the latest version of CyberWarden.";
    }
  } catch {
    if (manual) {
      updateCheckStatus.textContent =
        "No published update feed found yet (or you are offline). Once a GitHub Release is published, updates will appear here automatically.";
    }
  } finally {
    if (manual) {
      checkUpdateBtn.disabled = false;
      checkUpdateBtn.textContent = "Check Now";
    }
  }
}

// Download, verify, install the pending update, and restart CyberWarden automatically.
async function installPendingUpdate(): Promise<void> {
  if (!pendingUpdate) return;
  installUpdateBtn.disabled = true;
  dismissUpdateBtn.disabled = true;
  installUpdateBtn.textContent = "Downloading...";

  let downloaded = 0;
  let total = 0;
  try {
    await pendingUpdate.downloadAndInstall((event) => {
      if (event.event === "Started") {
        total = event.data.contentLength ?? 0;
        updateMessage.textContent = "Starting download...";
      } else if (event.event === "Progress") {
        downloaded += event.data.chunkLength;
        if (total > 0) {
          const pct = Math.min(100, Math.round((downloaded / total) * 100));
          installUpdateBtn.textContent = `Downloading ${pct}%`;
          updateMessage.textContent = `Downloading update (${pct}%)...`;
        }
      } else if (event.event === "Finished") {
        installUpdateBtn.textContent = "Restarting...";
        updateMessage.textContent = "Update installed. Restarting CyberWarden...";
      }
    });
    await relaunch();
  } catch (err) {
    updateMessage.textContent = `Update failed: ${String(err)}`;
    installUpdateBtn.disabled = false;
    dismissUpdateBtn.disabled = false;
    installUpdateBtn.textContent = "Retry Update";
  }
}

// Switch between Project/File Scan view and Full System Scan view.
function switchMode(mode: "project" | "system"): void {
  const isSystem = mode === "system";
  tabProjectBtn.classList.toggle("active", !isSystem);
  tabProjectBtn.setAttribute("aria-selected", String(!isSystem));
  tabSystemBtn.classList.toggle("active", isSystem);
  tabSystemBtn.setAttribute("aria-selected", String(isSystem));
  projectView.classList.toggle("hidden", isSystem);
  systemView.classList.toggle("hidden", !isSystem);
  if (isSystem && !latestSnapshot) {
    loadSystemSnapshot();
  }
}

// Update the status line inside the Full System Scan tab.
function setSystemStatus(message: string, isError = false): void {
  systemStatusBar.textContent = message;
  systemStatusBar.classList.toggle("error", isError);
}

// Load the instant (~2s) system snapshot: Privacy/Spyware, RAM/GPU apps, and previewable safe caches.
async function loadSystemSnapshot(): Promise<void> {
  refreshSnapshotBtn.disabled = true;
  setSystemStatus("Refreshing live privacy, RAM/GPU, and safe cache preview...");
  try {
    const snap = await invoke<SystemSnapshot>("get_system_snapshot");
    latestSnapshot = snap;
    renderSnapshot(snap);
    const totalCacheMb = Math.round(snap.caches.reduce((acc, c) => acc + c.sizeMb, 0) * 10) / 10;
    setSystemStatus(
      `Live snapshot ready: ${snap.usedRamGb}/${snap.totalRamGb} GB RAM used • ${snap.privacyItems.length} privacy/startup items • ${totalCacheMb} MB cleanable caches.`
    );
  } catch (err) {
    setSystemStatus(`Could not load system snapshot: ${String(err)}`, true);
  } finally {
    refreshSnapshotBtn.disabled = false;
  }
}

// Draw RAM/GPU heavy apps, previewable cache folders, and Privacy/Spyware items.
function renderSnapshot(snap: SystemSnapshot): void {
  // 1. RAM & GPU Booster card.
  ramSummary.textContent = `Current RAM: ${snap.usedRamGb} GB / ${snap.totalRamGb} GB used. Select apps below to free RAM & GPU memory (Windows system processes and CyberWarden are protected).`;
  processList.innerHTML = "";
  if (snap.heavyProcesses.length === 0) {
    const ok = document.createElement("div");
    ok.className = "sys-item";
    ok.textContent = "No heavy non-system user apps (>40 MB) detected right now.";
    processList.appendChild(ok);
  } else {
    for (const proc of snap.heavyProcesses) {
      const row = document.createElement("div");
      row.className = "sys-item";

      const label = document.createElement("label");
      label.className = "check-row";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.className = "proc-checkbox";
      cb.value = String(proc.pid);
      cb.dataset.name = proc.name;
      cb.dataset.heavy = String(proc.isHeavyApp);
      cb.checked = proc.isHeavyApp;

      const meta = document.createElement("div");
      meta.className = "sys-item-meta";
      const title = document.createElement("strong");
      title.textContent = `${proc.name} — ${proc.ramMb} MB RAM (PID ${proc.pid})`;
      meta.appendChild(title);
      if (proc.path) {
        const code = document.createElement("code");
        code.textContent = proc.path;
        meta.appendChild(code);
      }
      label.appendChild(cb);
      label.appendChild(meta);
      row.appendChild(label);
      processList.appendChild(row);
    }
  }

  // 2. Safe PC & Browser Cache Cleaner card with file preview.
  const totalCacheMb = Math.round(snap.caches.reduce((acc, c) => acc + c.sizeMb, 0) * 10) / 10;
  cacheSummary.textContent = `Found ${totalCacheMb} MB across ${snap.caches.length} safe cache folders. Expand "Preview files" to inspect exact files before cleaning.`;
  cacheList.innerHTML = "";
  for (const cache of snap.caches) {
    const row = document.createElement("div");
    row.className = "sys-item";

    const label = document.createElement("label");
    label.className = "check-row";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.className = "cache-checkbox";
    cb.value = cache.id;
    cb.checked = cache.sizeMb > 0;

    const meta = document.createElement("div");
    meta.className = "sys-item-meta";
    const title = document.createElement("strong");
    title.textContent = `${cache.label} — ${cache.sizeMb} MB (${cache.fileCount} files)`;
    const code = document.createElement("code");
    code.textContent = cache.path;
    meta.appendChild(title);
    meta.appendChild(code);
    label.appendChild(cb);
    label.appendChild(meta);
    row.appendChild(label);

    if (cache.sampleFiles.length > 0) {
      const details = document.createElement("details");
      details.className = "cache-preview";
      const sum = document.createElement("summary");
      sum.textContent = `Preview largest files (${cache.sampleFiles.length} shown of ${cache.fileCount})`;
      details.appendChild(sum);
      const ul = document.createElement("ul");
      for (const f of cache.sampleFiles) {
        const li = document.createElement("li");
        li.textContent = `${f.sizeMb} MB — ${f.name} (${f.path})`;
        ul.appendChild(li);
      }
      details.appendChild(ul);
      row.appendChild(details);
    }

    cacheList.appendChild(row);
  }

  // 3. Privacy & Spyware Check card with Stop Process & Disable Startup buttons.
  privacyList.innerHTML = "";
  if (snap.privacyItems.length === 0) {
    const ok = document.createElement("div");
    ok.className = "sys-item";
    ok.textContent = "No active remote-control apps or active camera/microphone usage detected.";
    privacyList.appendChild(ok);
  } else {
    for (const item of snap.privacyItems) {
      const row = document.createElement("div");
      row.className = `sys-item ${item.risk === "high" ? "high" : item.risk === "medium" ? "medium" : ""}`.trim();
      const meta = document.createElement("div");
      meta.className = "sys-item-meta";
      const title = document.createElement("strong");
      title.textContent = `[${item.category}] ${item.name}`;
      const detail = document.createElement("code");
      detail.textContent = item.detail;
      meta.appendChild(title);
      meta.appendChild(detail);
      row.appendChild(meta);

      const actions = document.createElement("div");
      actions.className = "sys-item-actions";
      if (item.pid) {
        const stopBtn = document.createElement("button");
        stopBtn.type = "button";
        stopBtn.className = "btn danger";
        stopBtn.textContent = "Stop Process";
        stopBtn.addEventListener("click", async () => {
          if (!window.confirm(`Stop ${item.name} (PID ${item.pid}) right now?`)) return;
          try {
            const msg = await invoke<string>("kill_processes", { pids: [item.pid] });
            setSystemStatus(msg);
            await loadSystemSnapshot();
          } catch (err) {
            setSystemStatus(String(err), true);
          }
        });
        actions.appendChild(stopBtn);
      } else if (item.category === "Startup Program") {
        const disBtn = document.createElement("button");
        disBtn.type = "button";
        disBtn.className = "btn secondary";
        disBtn.textContent = "Disable Startup";
        disBtn.addEventListener("click", async () => {
          if (!window.confirm(`Stop "${item.name}" from launching automatically when Windows starts?`)) return;
          try {
            const msg = await invoke<string>("disable_startup_item", { name: item.name });
            setSystemStatus(msg);
            await loadSystemSnapshot();
          } catch (err) {
            setSystemStatus(String(err), true);
          }
        });
        actions.appendChild(disBtn);
      }
      if (actions.children.length > 0) row.appendChild(actions);
      privacyList.appendChild(row);
    }
  }
}

// Render real Windows Defender virus/malware scan results.
function renderDefenderResults(res: SystemScanOutput): void {
  latestSystemScan = res;
  defenderSummary.className = "sys-summary";
  if (res.defenderStatus === "clean" && res.threats.length === 0) {
    defenderSummary.classList.add("clean");
  } else if (res.defenderStatus === "threat" || res.threats.length > 0) {
    defenderSummary.classList.add("threat");
  }
  defenderSummary.textContent = res.defenderSummary;
  remediateAllBtn.classList.toggle("hidden", res.defenderStatus !== "threat" && res.threats.length === 0);

  threatList.innerHTML = "";
  if (res.threats.length === 0) {
    const ok = document.createElement("div");
    ok.className = "sys-item";
    ok.textContent = "No active viruses or malware detected by Windows Defender.";
    threatList.appendChild(ok);
  } else {
    for (const threat of res.threats) {
      const row = document.createElement("div");
      row.className = "sys-item high";

      const meta = document.createElement("div");
      meta.className = "sys-item-meta";
      const title = document.createElement("strong");
      title.textContent = `${threat.name} (${threat.severity} • ${threat.status})`;
      meta.appendChild(title);
      const primaryPath = threat.paths[0] ?? "";
      if (primaryPath) {
        const code = document.createElement("code");
        code.textContent = primaryPath;
        meta.appendChild(code);
      }
      row.appendChild(meta);

      if (primaryPath) {
        const actions = document.createElement("div");
        actions.className = "sys-item-actions";

        const qBtn = document.createElement("button");
        qBtn.type = "button";
        qBtn.className = "btn secondary";
        qBtn.textContent = "Quarantine";
        qBtn.addEventListener("click", async () => {
          try {
            const msg = await invoke<string>("quarantine_or_delete_file", {
              filePath: primaryPath,
              deletePermanently: false,
            });
            setSystemStatus(msg);
            qBtn.disabled = true;
            qBtn.textContent = "Quarantined";
          } catch (err) {
            setSystemStatus(String(err), true);
          }
        });

        const dBtn = document.createElement("button");
        dBtn.type = "button";
        dBtn.className = "btn danger";
        dBtn.textContent = "Delete";
        dBtn.addEventListener("click", async () => {
          if (!window.confirm(`Permanently delete this flagged file?\n\n${primaryPath}`)) return;
          try {
            const msg = await invoke<string>("quarantine_or_delete_file", {
              filePath: primaryPath,
              deletePermanently: true,
            });
            setSystemStatus(msg);
            dBtn.disabled = true;
            dBtn.textContent = "Deleted";
          } catch (err) {
            setSystemStatus(String(err), true);
          }
        });

        actions.appendChild(qBtn);
        actions.appendChild(dBtn);
        row.appendChild(actions);
      }
      threatList.appendChild(row);
    }
  }
}

// Run Fast Hotspot (~30-60s), Quick (~2-5 min), or Deep Full-PC Windows Defender scan with a live elapsed timer.
async function handleSystemScan(scanType: "hotspot" | "quick" | "full"): Promise<void> {
  hotspotSysScanBtn.disabled = true;
  quickSysScanBtn.disabled = true;
  fullSysScanBtn.disabled = true;

  // Refresh the fast 2-second snapshot immediately so the user sees live privacy/RAM/cache results right away.
  loadSystemSnapshot();

  const label =
    scanType === "hotspot"
      ? "Fast Hotspot Scan (Downloads, Desktop, Startup, Temp)"
      : scanType === "full"
      ? "Deep Full-PC Windows Defender Scan"
      : "Quick System Windows Defender Scan";

  const startedAt = Date.now();
  const updateElapsed = () => {
    const secs = Math.floor((Date.now() - startedAt) / 1000);
    const m = Math.floor(secs / 60);
    const s = String(secs % 60).padStart(2, "0");
    setSystemStatus(`Running ${label}... Elapsed ${m}:${s} (real Microsoft Defender scan in progress)`);
  };
  updateElapsed();
  if (scanTimerHandle !== null) clearInterval(scanTimerHandle);
  scanTimerHandle = window.setInterval(updateElapsed, 1000);

  try {
    const result = await invoke<SystemScanOutput>("run_system_scan", { scanType });
    renderDefenderResults(result);
    const secs = Math.floor((Date.now() - startedAt) / 1000);
    setSystemStatus(
      `${label} finished in ${secs}s — ${result.threats.length} active threat${
        result.threats.length === 1 ? "" : "s"
      }.`
    );
  } catch (err) {
    setSystemStatus(String(err), true);
  } finally {
    if (scanTimerHandle !== null) {
      clearInterval(scanTimerHandle);
      scanTimerHandle = null;
    }
    hotspotSysScanBtn.disabled = false;
    quickSysScanBtn.disabled = false;
    fullSysScanBtn.disabled = false;
  }
}

// Ask Windows Defender to quarantine and remove all detected threats.
async function handleRemediateAll(): Promise<void> {
  if (!window.confirm("Run Windows Defender remediation to quarantine and remove detected threats?")) {
    return;
  }
  remediateAllBtn.disabled = true;
  remediateAllBtn.textContent = "Removing threats...";
  setSystemStatus("Running Windows Defender threat quarantine & removal...");
  try {
    const msg = await invoke<string>("remediate_system_threats");
    setSystemStatus(msg);
  } catch (err) {
    setSystemStatus(String(err), true);
  } finally {
    remediateAllBtn.disabled = false;
    remediateAllBtn.textContent = "🛡️ Quarantine & Remove All Threats";
  }
}

// Close either the checked processes or all heavy non-essential apps to free RAM and GPU memory.
async function handleKillApps(heavyOnly: boolean): Promise<void> {
  const boxes = Array.from(document.querySelectorAll<HTMLInputElement>(".proc-checkbox"));
  const chosen = heavyOnly
    ? boxes.filter((b) => b.dataset.heavy === "true")
    : boxes.filter((b) => b.checked);
  if (chosen.length === 0) {
    setSystemStatus("No apps selected to close.");
    return;
  }
  const names = Array.from(new Set(chosen.map((b) => b.dataset.name || "App"))).join(", ");
  if (!window.confirm(`Close these apps to free RAM & GPU memory?\n\n${names}\n\nMake sure your work is saved first.`)) {
    return;
  }
  const pids = chosen.map((b) => Number(b.value)).filter((n) => Number.isFinite(n) && n > 0);
  try {
    const msg = await invoke<string>("kill_processes", { pids });
    setSystemStatus(msg);
    await loadSystemSnapshot();
  } catch (err) {
    setSystemStatus(String(err), true);
  }
}

// Clean only the user-checked safe cache buckets (Temp, Chrome, Edge, Brave, Discord).
async function handleCleanSelectedCaches(): Promise<void> {
  const checked = Array.from(document.querySelectorAll<HTMLInputElement>(".cache-checkbox"))
    .filter((b) => b.checked)
    .map((b) => b.value);
  if (checked.length === 0) {
    setSystemStatus("Select at least one cache folder to clean.");
    return;
  }
  if (!window.confirm(`Clean selected caches (${checked.join(", ")})?\n\nYour passwords, logins, and bookmarks are NOT touched.`)) {
    return;
  }
  cleanSelectedCachesBtn.disabled = true;
  cleanSelectedCachesBtn.textContent = "Cleaning...";
  try {
    const res = await invoke<CleanResult>("clean_selected_caches", { ids: checked });
    setSystemStatus(`Cleaned ${res.filesRemoved} cache files and freed ${res.freedMb} MB.`);
    await loadSystemSnapshot();
  } catch (err) {
    setSystemStatus(String(err), true);
  } finally {
    cleanSelectedCachesBtn.disabled = false;
    cleanSelectedCachesBtn.textContent = "Clean Selected Caches";
  }
}

// Build a clean Markdown report specifically formatted to paste/send to an AI (Claude, ChatGPT, Oriana).
function buildSystemAiMarkdown(): string {
  const now = new Date().toISOString();
  const lines: string[] = [
    "# CyberWarden Full System Security & Cleanup Report",
    `Generated: ${now}`,
    "",
    "Ask an AI: *Review this report and tell me which startup programs, remote-access tools, or files are safe to keep vs. remove.*",
    "",
    "## 1. Windows Defender Antivirus Result",
    latestSystemScan
      ? `- Mode: ${latestSystemScan.scanType}\n- Status: ${latestSystemScan.defenderStatus}\n- Summary: ${latestSystemScan.defenderSummary}`
      : "- Antivirus scan not run yet in this session.",
  ];
  if (latestSystemScan && latestSystemScan.threats.length > 0) {
    lines.push("", "### Detected Threats");
    for (const t of latestSystemScan.threats) {
      lines.push(`- **${t.name}** (${t.severity}, ${t.status}): ${t.paths.join(", ") || "no path"}`);
    }
  }
  if (latestSnapshot) {
    lines.push(
      "",
      "## 2. Privacy & Spyware Audit (Remote Access, Camera/Mic, Startup)",
      ...latestSnapshot.privacyItems.map((p) => `- **[${p.category}] ${p.name}** (${p.risk}): ${p.detail}`),
      "",
      `## 3. RAM & GPU Heavy Apps (${latestSnapshot.usedRamGb} GB / ${latestSnapshot.totalRamGb} GB used)`,
      ...latestSnapshot.heavyProcesses.map((p) => `- **${p.name}** — ${p.ramMb} MB RAM (PID ${p.pid}) ${p.path}`),
      "",
      "## 4. Cleanable Safe Caches",
      ...latestSnapshot.caches.map((c) => `- **${c.label}**: ${c.sizeMb} MB (${c.fileCount} files) at \`${c.path}\``)
    );
  }
  return lines.join("\n");
}

// Export the AI-ready Markdown report via native Windows save dialog.
async function handleExportSystemAi(): Promise<void> {
  if (!latestSnapshot && !latestSystemScan) {
    await loadSystemSnapshot();
  }
  try {
    const destination = await save({
      title: "Export AI-Ready System Security Report",
      defaultPath: "cyberwarden-system-report-for-ai.md",
      filters: [{ name: "Markdown Report", extensions: ["md", "txt"] }],
    });
    if (!destination) return;
    const saved = await invoke<string>("export_report_file", {
      content: buildSystemAiMarkdown(),
      outputPath: destination,
    });
    setSystemStatus(`AI-ready report saved to ${saved}`);
  } catch (err) {
    setSystemStatus(`Export failed: ${String(err)}`, true);
  }
}

// Save a clean print-ready HTML report and open it so the user can Save as PDF immediately.
async function handleExportSystemPdf(): Promise<void> {
  if (!latestSnapshot && !latestSystemScan) {
    await loadSystemSnapshot();
  }
  const md = buildSystemAiMarkdown()
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\n/g, "<br>");
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>CyberWarden System Report</title><style>body{font:14px/1.6 system-ui,sans-serif;max-width:860px;margin:28px auto;padding:0 18px;color:#141824}button{padding:8px 14px;border-radius:8px;border:1px solid #ccc;cursor:pointer;margin-bottom:16px}@media print{button{display:none}}</style></head><body><button onclick="window.print()">Print / Save as PDF</button><div>${md}</div><script>window.onload=function(){window.print();};</script></body></html>`;
  try {
    const destination = await save({
      title: "Save Printable System Report (opens for Save as PDF)",
      defaultPath: "cyberwarden-system-report.html",
      filters: [{ name: "Printable HTML / PDF", extensions: ["html"] }],
    });
    if (!destination) return;
    const saved = await invoke<string>("export_report_file", {
      content: html,
      outputPath: destination,
    });
    await openPath(saved);
    setSystemStatus(`Opened printable PDF report from ${saved} (choose "Save as PDF" in the print dialog).`);
  } catch (err) {
    setSystemStatus(`PDF export failed: ${String(err)}`, true);
  }
}

// Wire up UI events and load initial preferences on startup.
async function init(): Promise<void> {
  syncControlsFromSettings();
  renderRecentPaths(loadRecentPaths());

  // Re-sync the dashboard theme right after every report renders inside the iframe.
  dashboardFrame.addEventListener("load", () => {
    syncIframeTheme(currentSettings.theme);
  });

  // Top theme pill buttons.
  document.querySelectorAll<HTMLButtonElement>("[data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const choice = btn.dataset.themeChoice as GlobalSettings["theme"];
      applyTheme(choice || "system");
    });
  });

  // Main scan and export buttons.
  tabProjectBtn.addEventListener("click", () => switchMode("project"));
  tabSystemBtn.addEventListener("click", () => switchMode("system"));
  hotspotSysScanBtn.addEventListener("click", () => handleSystemScan("hotspot"));
  quickSysScanBtn.addEventListener("click", () => handleSystemScan("quick"));
  fullSysScanBtn.addEventListener("click", () => handleSystemScan("full"));
  refreshSnapshotBtn.addEventListener("click", loadSystemSnapshot);
  exportSysPdfBtn.addEventListener("click", handleExportSystemPdf);
  exportSysAiBtn.addEventListener("click", handleExportSystemAi);
  remediateAllBtn.addEventListener("click", handleRemediateAll);
  killSelectedBtn.addEventListener("click", () => handleKillApps(false));
  killHeavyBtn.addEventListener("click", () => handleKillApps(true));
  cleanSelectedCachesBtn.addEventListener("click", handleCleanSelectedCaches);

  browseFolderBtn.addEventListener("click", handleBrowseFolder);
  browseFileBtn.addEventListener("click", handleBrowseFile);
  scanBtn.addEventListener("click", handleScan);
  exportHtmlBtn.addEventListener("click", handleExportHtml);
  exportJsonBtn.addEventListener("click", handleExportJson);
  vtBtn.addEventListener("click", handleVirusTotal);
  targetInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleScan();
  });

  // Settings modal open/close handlers.
  settingsBtn.addEventListener("click", () => {
    syncControlsFromSettings();
    settingsOverlay.classList.remove("hidden");
  });
  closeSettingsBtn.addEventListener("click", () => settingsOverlay.classList.add("hidden"));
  settingsOverlay.addEventListener("click", (e) => {
    if (e.target === settingsOverlay) settingsOverlay.classList.add("hidden");
  });

  // Save each global setting immediately when changed in the Settings modal.
  settingTheme.addEventListener("change", () => {
    applyTheme(settingTheme.value as GlobalSettings["theme"]);
  });
  settingSeverity.addEventListener("change", () => {
    const val = settingSeverity.value as GlobalSettings["minSeverity"];
    severitySelect.value = val;
    saveSettings({ ...currentSettings, minSeverity: val });
  });
  settingWeb.addEventListener("change", () => {
    webToggle.checked = settingWeb.checked;
    saveSettings({ ...currentSettings, web: settingWeb.checked });
  });
  settingMalware.addEventListener("change", () => {
    malwareToggle.checked = settingMalware.checked;
    saveSettings({ ...currentSettings, runMalwareScan: settingMalware.checked });
  });
  settingAutoOpen.addEventListener("change", () => {
    saveSettings({ ...currentSettings, autoOpenExport: settingAutoOpen.checked });
  });
  settingAutoUpdate.addEventListener("change", () => {
    saveSettings({ ...currentSettings, autoCheckUpdates: settingAutoUpdate.checked });
  });
  checkUpdateBtn.addEventListener("click", () => checkForUpdates(true));
  installUpdateBtn.addEventListener("click", installPendingUpdate);
  dismissUpdateBtn.addEventListener("click", () => updateBanner.classList.add("hidden"));
  clearHistoryBtn.addEventListener("click", () => {
    try {
      localStorage.removeItem(RECENT_KEY);
    } catch {
      // Ignore storage errors.
    }
    renderRecentPaths([]);
    setStatus("Recent scan history cleared.");
  });

  // Query backend version, scanner engine, and Windows Defender status.
  try {
    const info = await invoke<AppInfo>("get_app_info");
    appVersionEl.textContent = `v${info.version} • Offline security${
      info.defenderAvailable ? " & Windows Defender malware" : ""
    } scanner`;
    if (!info.engineReady) {
      setStatus("Scanner engine not found. Run `npm run build` in repo root first.", true);
    }
    // Quietly check for updates a few seconds after launch if enabled in global settings.
    if (currentSettings.autoCheckUpdates) {
      setTimeout(() => {
        checkForUpdates(false);
      }, 3000);
    }
  } catch {
    // Plain browser preview without Tauri runtime.
  }
}

init();
