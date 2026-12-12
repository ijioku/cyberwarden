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
}

// Result returned by run_system_scan.
interface SystemScanOutput {
  scanType: string;
  defenderStatus: string;
  defenderSummary: string;
  threats: SystemThreat[];
  privacyItems: PrivacyItem[];
  cleanableTempMb: number;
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
const quickSysScanBtn = document.getElementById("quickSysScanBtn") as HTMLButtonElement;
const fullSysScanBtn = document.getElementById("fullSysScanBtn") as HTMLButtonElement;
const systemStatusBar = document.getElementById("systemStatusBar") as HTMLElement;
const systemResults = document.getElementById("systemResults") as HTMLElement;
const defenderSummary = document.getElementById("defenderSummary") as HTMLElement;
const remediateAllBtn = document.getElementById("remediateAllBtn") as HTMLButtonElement;
const threatList = document.getElementById("threatList") as HTMLElement;
const privacyList = document.getElementById("privacyList") as HTMLElement;
const tempSummary = document.getElementById("tempSummary") as HTMLElement;
const cleanTempBtn = document.getElementById("cleanTempBtn") as HTMLButtonElement;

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
}

// Update the status line inside the Full System Scan tab.
function setSystemStatus(message: string, isError = false): void {
  systemStatusBar.textContent = message;
  systemStatusBar.classList.toggle("error", isError);
}

// Render real Windows Defender threats, spyware/privacy items, and cleanable temp size.
function renderSystemResults(res: SystemScanOutput): void {
  systemResults.classList.remove("hidden");

  defenderSummary.className = "sys-summary";
  if (res.defenderStatus === "clean" && res.threats.length === 0) {
    defenderSummary.classList.add("clean");
  } else if (res.defenderStatus === "threat" || res.threats.length > 0) {
    defenderSummary.classList.add("threat");
  }
  defenderSummary.textContent = res.defenderSummary;
  remediateAllBtn.classList.toggle("hidden", res.defenderStatus !== "threat" && res.threats.length === 0);

  // Render each detected threat with Quarantine and Delete buttons.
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

  // Render Privacy & Spyware Audit items (remote control, active camera/mic, startup entries).
  privacyList.innerHTML = "";
  if (res.privacyItems.length === 0) {
    const ok = document.createElement("div");
    ok.className = "sys-item";
    ok.textContent = "No active remote-control apps or active camera/microphone usage detected.";
    privacyList.appendChild(ok);
  } else {
    for (const item of res.privacyItems) {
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
      privacyList.appendChild(row);
    }
  }

  tempSummary.textContent = `Found ${res.cleanableTempMb} MB of safe temporary files in your user temp folder.`;
}

// Run a Quick or Deep Full-PC system security scan.
async function handleSystemScan(scanType: "quick" | "full"): Promise<void> {
  quickSysScanBtn.disabled = true;
  fullSysScanBtn.disabled = true;
  setSystemStatus(
    scanType === "full"
      ? "Running Deep Full-PC Windows Defender scan + Privacy Audit... This may take several minutes."
      : "Running Quick System Windows Defender scan + Privacy Audit (usually 1–3 minutes)..."
  );

  try {
    const result = await invoke<SystemScanOutput>("run_system_scan", { scanType });
    renderSystemResults(result);
    setSystemStatus(
      `System scan finished: ${result.threats.length} active threat${
        result.threats.length === 1 ? "" : "s"
      }, ${result.privacyItems.length} privacy/startup item${
        result.privacyItems.length === 1 ? "" : "s"
      }, ${result.cleanableTempMb} MB cleanable temp.`
    );
  } catch (err) {
    setSystemStatus(String(err), true);
  } finally {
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

// Clean safe unlocked temporary files in %TEMP%.
async function handleCleanTemp(): Promise<void> {
  cleanTempBtn.disabled = true;
  cleanTempBtn.textContent = "Cleaning...";
  try {
    const res = await invoke<CleanResult>("clean_temp_files");
    tempSummary.textContent = `Cleaned ${res.filesRemoved} temporary file${
      res.filesRemoved === 1 ? "" : "s"
    } and freed ${res.freedMb} MB.`;
    setSystemStatus(`Temp cleaner freed ${res.freedMb} MB (${res.filesRemoved} files).`);
  } catch (err) {
    setSystemStatus(String(err), true);
  } finally {
    cleanTempBtn.disabled = false;
    cleanTempBtn.textContent = "Clean Safe Temp Files";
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
  quickSysScanBtn.addEventListener("click", () => handleSystemScan("quick"));
  fullSysScanBtn.addEventListener("click", () => handleSystemScan("full"));
  remediateAllBtn.addEventListener("click", handleRemediateAll);
  cleanTempBtn.addEventListener("click", handleCleanTemp);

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
