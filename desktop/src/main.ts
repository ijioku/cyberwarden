// Frontend controller for CyberWarden Desktop (Tauri v2) — 4 clean tabs: Project/File, Virus/Malware, RAM/Cache, Privacy/Spyware.
import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import { openPath, openUrl } from "@tauri-apps/plugin-opener";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";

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

interface AppInfo {
  version: string;
  engineReady: boolean;
  defenderAvailable: boolean;
}

interface SystemThreat {
  name: string;
  severity: string;
  paths: string[];
  status: string;
}

interface PrivacyItem {
  category: string;
  name: string;
  detail: string;
  risk: string;
  pid: number | null;
  // Startup programs only: which place it starts from (hkcu-run, hklm-run, hklm-run32, user-folder, common-folder, task).
  source?: string | null;
  // Startup programs only: plain-English label for that place.
  location?: string | null;
  // Scheduled tasks only: full task path needed to disable it.
  target?: string | null;
}

// Startup items that keep Windows itself safe, so CyberWarden never offers to switch them off.
const PROTECTED_STARTUP = new Set(["securityhealth"]);

interface HeavyProcess {
  pids: number[];
  processCount: number;
  name: string;
  ramMb: number;
  path: string;
  isHeavyApp: boolean;
}

interface CacheFilePreview {
  name: string;
  path: string;
  sizeMb: number;
}

interface CacheCategory {
  id: string;
  label: string;
  path: string;
  fileCount: number;
  sizeMb: number;
  sampleFiles: CacheFilePreview[];
}

interface SystemSnapshot {
  totalRamGb: number;
  usedRamGb: number;
  privacyItems: PrivacyItem[];
  heavyProcesses: HeavyProcess[];
  caches: CacheCategory[];
}

interface SystemScanOutput {
  scanType: string;
  defenderStatus: string;
  defenderSummary: string;
  threats: SystemThreat[];
}

interface CleanResult {
  filesRemoved: number;
  freedMb: number;
}

interface GlobalSettings {
  theme: "system" | "dark" | "light";
  web: boolean;
  minSeverity: "info" | "low" | "medium" | "high" | "critical";
  runMalwareScan: boolean;
  autoOpenExport: boolean;
  autoCheckUpdates: boolean;
}

const DEFAULT_SETTINGS: GlobalSettings = {
  theme: "system",
  web: true,
  minSeverity: "low",
  runMalwareScan: true,
  autoOpenExport: false,
  autoCheckUpdates: true,
};

const SETTINGS_KEY = "cw_desktop_global_settings";
const RECENT_KEY = "cw_desktop_recent_paths";

// Header & Settings DOM references.
const appVersionEl = document.getElementById("appVersion") as HTMLElement;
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

// Update banner DOM references.
const updateBanner = document.getElementById("updateBanner") as HTMLElement;
const updateTitle = document.getElementById("updateTitle") as HTMLElement;
const updateMessage = document.getElementById("updateMessage") as HTMLElement;
const installUpdateBtn = document.getElementById("installUpdateBtn") as HTMLButtonElement;
const dismissUpdateBtn = document.getElementById("dismissUpdateBtn") as HTMLButtonElement;

// 4 Top-Level Tabs and Views.
const tabProjectBtn = document.getElementById("tabProjectBtn") as HTMLButtonElement;
const tabVirusBtn = document.getElementById("tabVirusBtn") as HTMLButtonElement;
const tabRamBtn = document.getElementById("tabRamBtn") as HTMLButtonElement;
const tabPrivacyBtn = document.getElementById("tabPrivacyBtn") as HTMLButtonElement;
const projectView = document.getElementById("projectView") as HTMLElement;
const virusView = document.getElementById("virusView") as HTMLElement;
const ramView = document.getElementById("ramView") as HTMLElement;
const privacyView = document.getElementById("privacyView") as HTMLElement;

// Tab 1 (Project & File Scan) elements.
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

// Tab 2 (Virus & Malware Scan) elements.
const hotspotSysScanBtn = document.getElementById("hotspotSysScanBtn") as HTMLButtonElement;
const quickSysScanBtn = document.getElementById("quickSysScanBtn") as HTMLButtonElement;
const fullSysScanBtn = document.getElementById("fullSysScanBtn") as HTMLButtonElement;
const virusStatusBar = document.getElementById("virusStatusBar") as HTMLElement;
const exportSysPdfBtn = document.getElementById("exportSysPdfBtn") as HTMLButtonElement;
const exportSysAiBtn = document.getElementById("exportSysAiBtn") as HTMLButtonElement;
const defenderSummary = document.getElementById("defenderSummary") as HTMLElement;
const remediateAllBtn = document.getElementById("remediateAllBtn") as HTMLButtonElement;
const threatList = document.getElementById("threatList") as HTMLElement;

// Tab 3 (RAM, GPU & Cache) elements.
const refreshRamBtn = document.getElementById("refreshRamBtn") as HTMLButtonElement;
const killSelectedBtn = document.getElementById("killSelectedBtn") as HTMLButtonElement;
const killHeavyBtn = document.getElementById("killHeavyBtn") as HTMLButtonElement;
const ramSummary = document.getElementById("ramSummary") as HTMLElement;
const ramStatusBar = document.getElementById("ramStatusBar") as HTMLElement;
const procCountHint = document.getElementById("procCountHint") as HTMLElement;
const processList = document.getElementById("processList") as HTMLElement;
const cacheSummaryHint = document.getElementById("cacheSummaryHint") as HTMLElement;
const cacheSummary = document.getElementById("cacheSummary") as HTMLElement;
const cacheList = document.getElementById("cacheList") as HTMLElement;
const cleanSelectedCachesBtn = document.getElementById("cleanSelectedCachesBtn") as HTMLButtonElement;

// Tab 4 (Privacy & Spyware) elements.
const refreshPrivacyBtn = document.getElementById("refreshPrivacyBtn") as HTMLButtonElement;
const privacyStatusBar = document.getElementById("privacyStatusBar") as HTMLElement;
const activeSpywareList = document.getElementById("activeSpywareList") as HTMLElement;
const startupCountHint = document.getElementById("startupCountHint") as HTMLElement;
const startupList = document.getElementById("startupList") as HTMLElement;

let currentSettings: GlobalSettings = loadSettings();
let latestOutput: ScanOutput | null = null;
let latestSnapshot: SystemSnapshot | null = null;
let latestSystemScan: SystemScanOutput | null = null;
let pendingUpdate: Update | null = null;
let scanTimerHandle: number | null = null;

// Load saved global settings from localStorage.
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

// Persist global settings.
function saveSettings(next: GlobalSettings): void {
  currentSettings = next;
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors.
  }
}

// Sync theme into the embedded dashboard iframe.
function syncIframeTheme(theme: "system" | "dark" | "light"): void {
  try {
    const doc = dashboardFrame.contentDocument;
    if (!doc) return;
    doc.documentElement.setAttribute("data-theme", theme);
    doc.querySelectorAll<HTMLButtonElement>(".seg button").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.theme === theme));
    });
  } catch {
    // Wait for iframe load.
  }
}

// Apply theme to main window, settings dropdown, and dashboard iframe.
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

// Sync UI controls from saved global settings.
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

// Switch cleanly between the 4 top-level tabs.
function switchTab(tab: "project" | "virus" | "ram" | "privacy"): void {
  const map: Array<[HTMLButtonElement, HTMLElement, string]> = [
    [tabProjectBtn, projectView, "project"],
    [tabVirusBtn, virusView, "virus"],
    [tabRamBtn, ramView, "ram"],
    [tabPrivacyBtn, privacyView, "privacy"],
  ];
  for (const [btn, view, id] of map) {
    const active = id === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
    view.classList.toggle("hidden", !active);
  }
  if ((tab === "ram" || tab === "privacy") && !latestSnapshot) {
    loadSystemSnapshot();
  }
}

// Status bar helpers for each tab.
function setStatus(el: HTMLElement, message: string, isError = false): void {
  el.textContent = message;
  el.classList.toggle("error", isError);
}

// Recent paths helpers.
function loadRecentPaths(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function rememberPath(targetPath: string): void {
  const next = [targetPath, ...loadRecentPaths().filter((p) => p !== targetPath)].slice(0, 5);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors.
  }
  renderRecentPaths(next);
}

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

// ---------- TAB 1: PROJECT & FILE SCAN ----------
function renderScanResult(result: ScanOutput): void {
  latestOutput = result;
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

  vtBtn.classList.toggle("hidden", !result.sha256);
  resultHeader.classList.remove("hidden");
  emptyState.classList.add("hidden");
  dashboardFrame.classList.remove("hidden");
  dashboardFrame.srcdoc = result.dashboardHtml;
}

async function handleBrowseFolder(): Promise<void> {
  try {
    const picked = await open({ directory: true, multiple: false, title: "Choose project folder to scan" });
    if (typeof picked === "string" && picked.trim()) {
      targetInput.value = picked;
      setStatus(statusBar, `Selected folder: ${picked}`);
    }
  } catch (err) {
    setStatus(statusBar, `Could not open folder picker: ${String(err)}`, true);
  }
}

async function handleBrowseFile(): Promise<void> {
  try {
    const picked = await open({ directory: false, multiple: false, title: "Choose a file to scan" });
    if (typeof picked === "string" && picked.trim()) {
      targetInput.value = picked;
      setStatus(statusBar, `Selected file: ${picked}`);
    }
  } catch (err) {
    setStatus(statusBar, `Could not open file picker: ${String(err)}`, true);
  }
}

async function handleScan(): Promise<void> {
  const target = targetInput.value.trim();
  if (!target) {
    setStatus(statusBar, "Please choose a folder or file first.", true);
    return;
  }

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
  setStatus(statusBar, `Scanning ${target}...`);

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
      statusBar,
      `Done: Grade ${output.grade} (${Math.round(output.score)}/100) — ${output.totalFindings} code finding${
        output.totalFindings === 1 ? "" : "s"
      } • Malware: ${output.malwareStatus}.`
    );
  } catch (err) {
    setStatus(statusBar, String(err), true);
  } finally {
    scanBtn.disabled = false;
    browseFolderBtn.disabled = false;
    browseFileBtn.disabled = false;
    scanBtn.textContent = "Run Security Scan";
  }
}

function defaultExportBase(): string {
  const raw = latestOutput?.target ?? "project";
  return raw.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "project";
}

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
    setStatus(statusBar, `HTML report saved to ${saved}`);
    if (currentSettings.autoOpenExport) await openPath(saved);
  } catch (err) {
    setStatus(statusBar, `HTML export failed: ${String(err)}`, true);
  }
}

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
    setStatus(statusBar, `JSON report saved to ${saved}`);
  } catch (err) {
    setStatus(statusBar, `JSON export failed: ${String(err)}`, true);
  }
}

async function handleVirusTotal(): Promise<void> {
  if (!latestOutput?.sha256) return;
  try {
    await openUrl(`https://www.virustotal.com/gui/file/${latestOutput.sha256}`);
  } catch (err) {
    setStatus(statusBar, `Could not open VirusTotal: ${String(err)}`, true);
  }
}

// ---------- TAB 2: VIRUS & MALWARE SCAN ----------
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
          qBtn.disabled = true;
          qBtn.textContent = "Quarantining...";
          try {
            const msg = await invoke<string>("quarantine_or_delete_file", {
              filePath: primaryPath,
              deletePermanently: false,
            });
            setStatus(virusStatusBar, msg);
            qBtn.textContent = "Quarantined";
          } catch (err) {
            setStatus(virusStatusBar, String(err), true);
            qBtn.disabled = false;
            qBtn.textContent = "Quarantine";
          }
        });

        const dBtn = document.createElement("button");
        dBtn.type = "button";
        dBtn.className = "btn danger";
        dBtn.textContent = "Delete";
        dBtn.addEventListener("click", async () => {
          if (!window.confirm(`Permanently delete this flagged file?\n\n${primaryPath}`)) return;
          dBtn.disabled = true;
          dBtn.textContent = "Deleting...";
          try {
            const msg = await invoke<string>("quarantine_or_delete_file", {
              filePath: primaryPath,
              deletePermanently: true,
            });
            setStatus(virusStatusBar, msg);
            row.remove();
          } catch (err) {
            setStatus(virusStatusBar, String(err), true);
            dBtn.disabled = false;
            dBtn.textContent = "Delete";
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

async function handleSystemScan(scanType: "hotspot" | "quick" | "full"): Promise<void> {
  hotspotSysScanBtn.disabled = true;
  quickSysScanBtn.disabled = true;
  fullSysScanBtn.disabled = true;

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
    setStatus(virusStatusBar, `Running ${label}... Elapsed ${m}:${s} (real Microsoft Defender scan)`);
  };
  updateElapsed();
  if (scanTimerHandle !== null) clearInterval(scanTimerHandle);
  scanTimerHandle = window.setInterval(updateElapsed, 1000);

  try {
    const result = await invoke<SystemScanOutput>("run_system_scan", { scanType });
    renderDefenderResults(result);
    const secs = Math.floor((Date.now() - startedAt) / 1000);
    setStatus(
      virusStatusBar,
      `${label} finished in ${secs}s — ${result.threats.length} active threat${
        result.threats.length === 1 ? "" : "s"
      }.`
    );
  } catch (err) {
    setStatus(virusStatusBar, String(err), true);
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

async function handleRemediateAll(): Promise<void> {
  if (!window.confirm("Run Windows Defender remediation to quarantine and remove detected threats?")) {
    return;
  }
  remediateAllBtn.disabled = true;
  remediateAllBtn.textContent = "Removing threats...";
  setStatus(virusStatusBar, "Running Windows Defender threat quarantine & removal...");
  try {
    const msg = await invoke<string>("remediate_system_threats");
    setStatus(virusStatusBar, msg);
  } catch (err) {
    setStatus(virusStatusBar, String(err), true);
  } finally {
    remediateAllBtn.disabled = false;
    remediateAllBtn.textContent = "🛡️ Quarantine & Remove All Threats";
  }
}

// ---------- TAB 3 & TAB 4: SNAPSHOT (RAM/GPU, CACHES, PRIVACY/SPYWARE) ----------
async function loadSystemSnapshot(): Promise<void> {
  refreshRamBtn.disabled = true;
  refreshPrivacyBtn.disabled = true;
  setStatus(ramStatusBar, "Refreshing RAM, GPU apps, and safe cache preview...");
  setStatus(privacyStatusBar, "Scanning active remote access, camera/mic, and startup entries...");
  try {
    const snap = await invoke<SystemSnapshot>("get_system_snapshot");
    latestSnapshot = snap;
    renderSnapshot(snap);
    setStatus(ramStatusBar, `Updated: ${snap.usedRamGb} / ${snap.totalRamGb} GB RAM used.`);
    setStatus(privacyStatusBar, `Privacy & startup scan complete (${snap.privacyItems.length} items found).`);
  } catch (err) {
    setStatus(ramStatusBar, String(err), true);
    setStatus(privacyStatusBar, String(err), true);
  } finally {
    refreshRamBtn.disabled = false;
    refreshPrivacyBtn.disabled = false;
  }
}

function renderSnapshot(snap: SystemSnapshot): void {
  // Tab 3A: Grouped heavy apps.
  ramSummary.textContent = `Current RAM: ${snap.usedRamGb} GB / ${snap.totalRamGb} GB used. Apps are grouped cleanly so you can close heavy ones in one click.`;
  procCountHint.textContent = `${snap.heavyProcesses.length} apps (>50 MB)`;
  processList.innerHTML = "";
  if (snap.heavyProcesses.length === 0) {
    const ok = document.createElement("div");
    ok.className = "sys-item";
    ok.textContent = "No heavy non-system user apps (>50 MB) running right now.";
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
      cb.value = JSON.stringify(proc.pids);
      cb.dataset.name = proc.name;
      cb.dataset.heavy = String(proc.isHeavyApp);
      cb.checked = proc.isHeavyApp;

      const meta = document.createElement("div");
      meta.className = "sys-item-meta";
      const title = document.createElement("strong");
      const countText = proc.processCount > 1 ? ` (${proc.processCount} processes)` : "";
      title.textContent = `${proc.name}${countText} — ${proc.ramMb} MB RAM`;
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

  // Tab 3B: Safe PC & Browser Cache Cleaner dropdown.
  const totalCacheMb = Math.round(snap.caches.reduce((acc, c) => acc + c.sizeMb, 0) * 10) / 10;
  cacheSummaryHint.textContent = `${totalCacheMb} MB across ${snap.caches.length} folders`;
  cacheSummary.textContent = `Total ${totalCacheMb} MB cleanable. Keeps all logins, passwords, and bookmarks untouched.`;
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

  // Tab 4: Separate Active Remote/Camera/Mic from collapsible Startup Programs.
  const activeAlerts = snap.privacyItems.filter((p) => p.category !== "Startup Program");
  const startups = snap.privacyItems.filter((p) => p.category === "Startup Program");

  activeSpywareList.innerHTML = "";
  if (activeAlerts.length === 0) {
    const ok = document.createElement("div");
    ok.className = "sys-item";
    ok.textContent = "No active remote-control apps or active camera/microphone usage detected right now.";
    activeSpywareList.appendChild(ok);
  } else {
    for (const item of activeAlerts) {
      const row = document.createElement("div");
      row.className = `sys-item ${item.risk === "high" ? "high" : "medium"}`;
      const meta = document.createElement("div");
      meta.className = "sys-item-meta";
      const title = document.createElement("strong");
      title.textContent = `[${item.category}] ${item.name}`;
      const detail = document.createElement("code");
      detail.textContent = item.detail;
      meta.appendChild(title);
      meta.appendChild(detail);
      row.appendChild(meta);

      if (item.pid) {
        const actions = document.createElement("div");
        actions.className = "sys-item-actions";
        const stopBtn = document.createElement("button");
        stopBtn.type = "button";
        stopBtn.className = "btn danger";
        stopBtn.textContent = "Stop Process";
        stopBtn.addEventListener("click", async () => {
          stopBtn.disabled = true;
          stopBtn.textContent = "Stopping...";
          try {
            const msg = await invoke<string>("kill_processes", { pids: [item.pid], elevate: false });
            setStatus(privacyStatusBar, msg);
            row.remove();
          } catch (err) {
            const errStr = String(err);
            if (errStr.includes("ACCESS_DENIED")) {
              setStatus(privacyStatusBar, `${item.name} runs as a Windows Admin service — click "Stop as Admin" to close it.`, true);
              stopBtn.disabled = false;
              stopBtn.textContent = "Stop as Admin";
              stopBtn.onclick = async () => {
                stopBtn.disabled = true;
                stopBtn.textContent = "Asking Windows...";
                try {
                  const adminMsg = await invoke<string>("kill_processes", { pids: [item.pid], elevate: true });
                  setStatus(privacyStatusBar, adminMsg);
                  loadSystemSnapshot();
                } catch (e2) {
                  setStatus(privacyStatusBar, String(e2), true);
                  stopBtn.disabled = false;
                  stopBtn.textContent = "Stop as Admin";
                }
              };
            } else {
              setStatus(privacyStatusBar, errStr, true);
              stopBtn.disabled = false;
              stopBtn.textContent = "Stop Process";
            }
          }
        });
        actions.appendChild(stopBtn);
        row.appendChild(actions);
      }
      activeSpywareList.appendChild(row);
    }
  }

  startupCountHint.textContent = `${startups.length} startup items`;
  startupList.innerHTML = "";
  if (startups.length === 0) {
    const ok = document.createElement("div");
    ok.className = "sys-item";
    // Shown when no startup items are switched on in any checked place.
    ok.textContent = "No startup entries found (registry, Startup folders and Scheduled Tasks checked).";
    startupList.appendChild(ok);
  } else {
    for (const item of startups) {
      const row = document.createElement("div");
      row.className = "sys-item";
      const meta = document.createElement("div");
      meta.className = "sys-item-meta";
      const title = document.createElement("strong");
      title.textContent = item.name;
      const detail = document.createElement("code");
      detail.textContent = item.detail;
      meta.appendChild(title);
      // Show where the item starts from (registry, Startup folder or Scheduled Task) as safe plain text.
      if (item.location) {
        const where = document.createElement("small");
        where.textContent = item.location;
        meta.appendChild(where);
      }
      meta.appendChild(detail);
      row.appendChild(meta);

      // Windows Security's own tray item is protected: show it, but never offer to disable it.
      if (PROTECTED_STARTUP.has(item.name.toLowerCase())) {
        const note = document.createElement("small");
        note.textContent = "Windows Security (keep on)";
        row.appendChild(note);
        startupList.appendChild(row);
        continue;
      }

      const disBtn = document.createElement("button");
      disBtn.type = "button";
      disBtn.className = "btn secondary";
      disBtn.textContent = "Disable Startup";
      // Arguments that tell the backend exactly which startup place to switch off.
      const disableArgs = { name: item.name, source: item.source ?? "hkcu-run", target: item.target ?? null };
      // Ask the backend to switch the item off, optionally with Windows Admin permission (UAC prompt).
      const runDisable = async (elevate: boolean): Promise<void> => {
        disBtn.disabled = true;
        disBtn.textContent = elevate ? "Asking Windows..." : "Disabling...";
        try {
          const msg = await invoke<string>("disable_startup_item", { ...disableArgs, elevate });
          setStatus(privacyStatusBar, `${msg}. (Note: if ${item.name} is still open in your tray, close it too.)`);
          row.remove();
        } catch (err) {
          const errStr = String(err);
          // Machine-wide items need Admin: turn the button into "Disable as Admin" instead of failing.
          if (!elevate && errStr.includes("ACCESS_DENIED")) {
            setStatus(privacyStatusBar, `${item.name} starts for all users, so Windows needs Admin permission. Click "Disable as Admin".`, true);
            disBtn.textContent = "Disable as Admin";
            disBtn.dataset.elevate = "true";
          } else {
            setStatus(privacyStatusBar, errStr, true);
            disBtn.textContent = elevate ? "Disable as Admin" : "Disable Startup";
          }
          disBtn.disabled = false;
        }
      };
      disBtn.addEventListener("click", async () => {
        // Admin mode was switched on by an earlier "Access denied" answer.
        const elevate = disBtn.dataset.elevate === "true";
        if (!elevate && !window.confirm(`Stop "${item.name}" from launching when Windows starts?`)) return;
        await runDisable(elevate);
      });
      row.appendChild(disBtn);
      startupList.appendChild(row);
    }
  }
}

async function handleKillApps(heavyOnly: boolean): Promise<void> {
  const boxes = Array.from(document.querySelectorAll<HTMLInputElement>(".proc-checkbox"));
  const chosen = heavyOnly ? boxes.filter((b) => b.dataset.heavy === "true") : boxes.filter((b) => b.checked);
  if (chosen.length === 0) {
    setStatus(ramStatusBar, "No apps selected to close.");
    return;
  }
  const names = Array.from(new Set(chosen.map((b) => b.dataset.name || "App"))).join(", ");
  if (!window.confirm(`Close these apps to free RAM & GPU memory?\n\n${names}\n\nMake sure your work is saved first.`)) {
    return;
  }
  const allPids: number[] = [];
  for (const b of chosen) {
    try {
      const parsed = JSON.parse(b.value) as number[];
      for (const p of parsed) if (Number.isFinite(p) && p > 0) allPids.push(p);
    } catch {
      // Ignore malformed entry.
    }
  }
  killSelectedBtn.disabled = true;
  killHeavyBtn.disabled = true;
  setStatus(ramStatusBar, `Closing ${names}...`);
  try {
    const msg = await invoke<string>("kill_processes", { pids: allPids, elevate: false });
    setStatus(ramStatusBar, msg);
    await loadSystemSnapshot();
  } catch (err) {
    setStatus(ramStatusBar, String(err), true);
  } finally {
    killSelectedBtn.disabled = false;
    killHeavyBtn.disabled = false;
  }
}

async function handleCleanSelectedCaches(): Promise<void> {
  const checked = Array.from(document.querySelectorAll<HTMLInputElement>(".cache-checkbox"))
    .filter((b) => b.checked)
    .map((b) => b.value);
  if (checked.length === 0) {
    setStatus(ramStatusBar, "Select at least one cache folder to clean.");
    return;
  }
  if (!window.confirm(`Clean selected caches (${checked.join(", ")})?\n\nYour passwords, logins, and bookmarks are NOT touched.`)) {
    return;
  }
  cleanSelectedCachesBtn.disabled = true;
  cleanSelectedCachesBtn.textContent = "Cleaning...";
  try {
    const res = await invoke<CleanResult>("clean_selected_caches", { ids: checked });
    setStatus(ramStatusBar, `Cleaned ${res.filesRemoved} cache files and freed ${res.freedMb} MB.`);
    await loadSystemSnapshot();
  } catch (err) {
    setStatus(ramStatusBar, String(err), true);
  } finally {
    cleanSelectedCachesBtn.disabled = false;
    cleanSelectedCachesBtn.textContent = "Clean Selected Caches";
  }
}

// ---------- PDF & AI REPORT EXPORT ----------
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
      ...latestSnapshot.heavyProcesses.map((p) => `- **${p.name}** (${p.processCount} procs) — ${p.ramMb} MB RAM ${p.path}`),
      "",
      "## 4. Cleanable Safe Caches",
      ...latestSnapshot.caches.map((c) => `- **${c.label}**: ${c.sizeMb} MB (${c.fileCount} files) at \`${c.path}\``)
    );
  }
  return lines.join("\n");
}

async function handleExportSystemAi(): Promise<void> {
  if (!latestSnapshot) await loadSystemSnapshot();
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
    setStatus(virusStatusBar, `AI-ready report saved to ${saved}`);
  } catch (err) {
    setStatus(virusStatusBar, `Export failed: ${String(err)}`, true);
  }
}

async function handleExportSystemPdf(): Promise<void> {
  if (!latestSnapshot) await loadSystemSnapshot();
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
    setStatus(virusStatusBar, `Opened printable PDF report from ${saved} (choose "Save as PDF").`);
  } catch (err) {
    setStatus(virusStatusBar, `PDF export failed: ${String(err)}`, true);
  }
}

// ---------- AUTO-UPDATER ----------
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
        "No published update feed found yet (or offline). Once a GitHub Release is published, updates will appear automatically.";
    }
  } finally {
    if (manual) {
      checkUpdateBtn.disabled = false;
      checkUpdateBtn.textContent = "Check Now";
    }
  }
}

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

// ---------- STARTUP ----------
async function init(): Promise<void> {
  syncControlsFromSettings();
  renderRecentPaths(loadRecentPaths());

  dashboardFrame.addEventListener("load", () => syncIframeTheme(currentSettings.theme));
  document.querySelectorAll<HTMLButtonElement>("[data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme((btn.dataset.themeChoice as GlobalSettings["theme"]) || "system"));
  });

  // 4 Top Tabs.
  tabProjectBtn.addEventListener("click", () => switchTab("project"));
  tabVirusBtn.addEventListener("click", () => switchTab("virus"));
  tabRamBtn.addEventListener("click", () => switchTab("ram"));
  tabPrivacyBtn.addEventListener("click", () => switchTab("privacy"));

  // Tab 1 buttons.
  browseFolderBtn.addEventListener("click", handleBrowseFolder);
  browseFileBtn.addEventListener("click", handleBrowseFile);
  scanBtn.addEventListener("click", handleScan);
  exportHtmlBtn.addEventListener("click", handleExportHtml);
  exportJsonBtn.addEventListener("click", handleExportJson);
  vtBtn.addEventListener("click", handleVirusTotal);
  targetInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleScan();
  });

  // Tab 2 buttons.
  hotspotSysScanBtn.addEventListener("click", () => handleSystemScan("hotspot"));
  quickSysScanBtn.addEventListener("click", () => handleSystemScan("quick"));
  fullSysScanBtn.addEventListener("click", () => handleSystemScan("full"));
  remediateAllBtn.addEventListener("click", handleRemediateAll);
  exportSysPdfBtn.addEventListener("click", handleExportSystemPdf);
  exportSysAiBtn.addEventListener("click", handleExportSystemAi);

  // Tab 3 & Tab 4 buttons.
  refreshRamBtn.addEventListener("click", loadSystemSnapshot);
  refreshPrivacyBtn.addEventListener("click", loadSystemSnapshot);
  killSelectedBtn.addEventListener("click", () => handleKillApps(false));
  killHeavyBtn.addEventListener("click", () => handleKillApps(true));
  cleanSelectedCachesBtn.addEventListener("click", handleCleanSelectedCaches);

  // Settings modal.
  settingsBtn.addEventListener("click", () => {
    syncControlsFromSettings();
    settingsOverlay.classList.remove("hidden");
  });
  closeSettingsBtn.addEventListener("click", () => settingsOverlay.classList.add("hidden"));
  settingsOverlay.addEventListener("click", (e) => {
    if (e.target === settingsOverlay) settingsOverlay.classList.add("hidden");
  });
  settingTheme.addEventListener("change", () => applyTheme(settingTheme.value as GlobalSettings["theme"]));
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
      // Ignore.
    }
    renderRecentPaths([]);
    setStatus(statusBar, "Recent scan history cleared.");
  });

  try {
    const info = await invoke<AppInfo>("get_app_info");
    appVersionEl.textContent = `v${info.version} • Offline security${
      info.defenderAvailable ? " & Windows Defender antivirus" : ""
    }`;
    if (!info.engineReady) {
      setStatus(statusBar, "Scanner engine not found. Run `npm run build` in repo root first.", true);
    }
    if (currentSettings.autoCheckUpdates) {
      setTimeout(() => checkForUpdates(false), 3000);
    }
  } catch {
    // Plain browser preview.
  }
}

init();
