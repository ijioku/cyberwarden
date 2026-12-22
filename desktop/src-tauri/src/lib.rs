// Rust backend for CyberWarden Desktop: project/file code scanning, fast hotspot & full-system Windows Defender scans, spyware/privacy audit, RAM/GPU process booster, safe browser/temp cache preview & cleaner, and report export.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Manager;

// Summary, malware scan result, raw JSON, and full offline dashboard HTML returned for a project/file scan.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanOutput {
    target: String,
    is_file: bool,
    web: bool,
    min_severity: String,
    grade: String,
    score: f64,
    total_findings: u64,
    critical: u64,
    high: u64,
    medium: u64,
    low: u64,
    info: u64,
    files_scanned: u64,
    dashboard_html: String,
    raw_json: String,
    sha256: Option<String>,
    malware_status: String,
    malware_details: String,
}

// One real malware/virus threat reported by Windows Defender.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemThreat {
    name: String,
    severity: String,
    paths: Vec<String>,
    status: String,
}

// One privacy or spyware finding (camera/mic access, remote-control app, or startup program).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PrivacyItem {
    category: String,
    name: String,
    detail: String,
    risk: String,
    pid: Option<u32>,
    // For startup programs only: which place it starts from (hkcu-run, hklm-run, hklm-run32, user-folder, common-folder, task).
    source: Option<String>,
    // For startup programs only: a plain-English label for that place, shown to the user.
    location: Option<String>,
    // For scheduled tasks only: the full task path (folder + name) needed to disable it.
    target: Option<String>,
}

// One grouped running user app shown in the RAM & GPU Booster.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeavyProcess {
    pids: Vec<u32>,
    process_count: u32,
    name: String,
    ram_mb: f64,
    path: String,
    is_heavy_app: bool,
}

// One preview file inside a cleanable cache bucket so the user sees exact files before deleting.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CacheFilePreview {
    name: String,
    path: String,
    size_mb: f64,
}

// One safe cleanable cache category (Windows Temp, Chrome Cache, Edge Cache, Discord Cache).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CacheCategory {
    id: String,
    label: String,
    path: String,
    file_count: u64,
    size_mb: f64,
    sample_files: Vec<CacheFilePreview>,
}

// Fast 2-second snapshot of privacy/spyware, RAM/GPU usage, and cleanable caches.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemSnapshot {
    total_ram_gb: f64,
    used_ram_gb: f64,
    privacy_items: Vec<PrivacyItem>,
    heavy_processes: Vec<HeavyProcess>,
    caches: Vec<CacheCategory>,
}

// Full-system or hotspot antivirus scan result returned to the Full System Scan tab.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemScanOutput {
    scan_type: String,
    defender_status: String,
    defender_summary: String,
    threats: Vec<SystemThreat>,
}

// Result returned after cleaning selected cache categories.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CleanResult {
    files_removed: u64,
    freed_mb: f64,
}

// Basic app metadata shown in the desktop header.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    version: String,
    engine_ready: bool,
    defender_available: bool,
}

// Request payload accepted by the run_scan command.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScanRequest {
    target: String,
    web: bool,
    min_severity: String,
    run_malware_scan: bool,
}

// Allowed severity values (validated before passing to the CLI).
fn is_valid_severity(value: &str) -> bool {
    matches!(value, "critical" | "high" | "medium" | "low" | "info")
}

// Locate Windows Defender's built-in command-line scanner on Windows.
fn find_defender_cli() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let standard = PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
        if standard.exists() {
            return Some(standard);
        }
    }
    None
}

// Hide the console window on Windows for any background Command.
fn hide_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

// Compute SHA-256 fingerprint for a single file (used for optional VirusTotal hash lookup).
fn compute_sha256(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

// Run a read-only Windows Defender malware/virus scan on a specific file or folder.
fn run_defender_scan(target: &Path) -> (String, String) {
    let Some(mp_cmd) = find_defender_cli() else {
        return (
            "unavailable".into(),
            "Windows Defender CLI (MpCmdRun.exe) was not found on this machine.".into(),
        );
    };

    let mut cmd = Command::new(mp_cmd);
    cmd.args([
        "-Scan",
        "-ScanType",
        "3",
        "-File",
        &target.to_string_lossy(),
        "-DisableRemediation",
    ]);
    hide_window(&mut cmd);

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let combined = if stdout.is_empty() { stderr } else { stdout };
            match out.status.code() {
                Some(0) => (
                    "clean".into(),
                    "Windows Defender found no viruses or malware.".into(),
                ),
                Some(2) => (
                    "threat".into(),
                    if combined.is_empty() {
                        "Windows Defender detected a threat in this target.".into()
                    } else {
                        combined
                    },
                ),
                other => (
                    "warning".into(),
                    if combined.is_empty() {
                        format!("Windows Defender scan finished with code {other:?}.")
                    } else {
                        combined
                    },
                ),
            }
        }
        Err(e) => ("unavailable".into(), format!("Could not start Windows Defender: {e}")),
    }
}

// Run a real PowerShell snippet silently and return trimmed stdout.
fn run_ps(script: &str) -> String {
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    hide_window(&mut cmd);
    match cmd.output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        Err(_) => String::new(),
    }
}

// Query Windows Defender's real active/recent threat detections via PowerShell.
fn fetch_defender_threats() -> Vec<SystemThreat> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$threats = @()
$active = Get-MpThreat
foreach ($t in $active) {
  if ($t.IsActive -or $t.DidThreatExecute) {
    $sev = switch ($t.SeverityID) { 5 { 'Critical' } 4 { 'High' } 2 { 'Medium' } 1 { 'Low' } default { 'Unknown' } }
    $threats += [pscustomobject]@{
      name = [string]$t.ThreatName
      severity = $sev
      paths = @($t.Resources | ForEach-Object { [string]$_ })
      status = if ($t.IsActive) { 'Active' } else { 'Detected' }
    }
  }
}
$threats | ConvertTo-Json -Depth 4 -Compress
"#;
    let raw = run_ps(script);
    if raw.is_empty() {
        return Vec::new();
    }
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = match parsed {
        Value::Array(items) => items,
        obj @ Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    arr.into_iter()
        .map(|item| SystemThreat {
            name: item["name"].as_str().unwrap_or("Unknown Threat").to_string(),
            severity: item["severity"].as_str().unwrap_or("High").to_string(),
            paths: item["paths"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|p| p.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            status: item["status"].as_str().unwrap_or("Detected").to_string(),
        })
        .collect()
}

// Run a real Windows privacy & spyware audit (camera/mic usage, remote-control apps, and startup items).
fn collect_privacy_audit() -> Vec<PrivacyItem> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$items = @()

# 1. Check active remote-control / screen-sharing processes.
$remoteNames = @('anydesk','teamviewer','rustdesk','tvnserver','winvnc','vncserver','ammyy','screenconnect','splashtop','mstsc','sshd')
Get-Process | ForEach-Object {
  $n = $_.ProcessName.ToLower()
  if ($remoteNames -contains $n) {
    $items += [pscustomobject]@{
      category = 'Remote Access'
      name = $_.ProcessName
      detail = "Running right now (PID $($_.Id)). Someone could view or control your screen if you did not start this."
      risk = 'high'
      pid = [int]$_.Id
    }
  }
}

# 2. Check apps currently using Camera or Microphone (LastUsedTimeStop = 0 means active right now).
foreach ($sensor in @('webcam','microphone')) {
  $base = "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$sensor"
  if (Test-Path $base) {
    Get-ChildItem $base -Recurse | ForEach-Object {
      $props = Get-ItemProperty $_.PSPath
      if ($props.LastUsedTimeStart -and $props.LastUsedTimeStop -eq 0) {
        $appName = Split-Path $_.PSPath -Leaf
        $items += [pscustomobject]@{
          category = if ($sensor -eq 'webcam') { 'Camera Active' } else { 'Microphone Active' }
          name = $appName
          detail = "Actively using your $sensor right now."
          risk = 'medium'
          pid = $null
        }
      }
    }
  }
}

# 3. List every common startup location (spyware and stubborn apps like Riot Client hide in several of them).
# Windows (and Task Manager) mark a startup item as switched off with a flag under these StartupApproved keys.
$approvedUser = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
$approvedAll = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
# Returns true when the StartupApproved flag says this item is already switched off (odd first byte = disabled).
function Test-StartupOff($approvedKey, $valueName) {
  $flag = (Get-ItemProperty -Path $approvedKey -Name $valueName -ErrorAction SilentlyContinue).$valueName
  if ($flag -is [byte[]] -and $flag.Length -gt 0) { return (($flag[0] -band 1) -eq 1) }
  return $false
}
# Adds one startup item to the results list.
function Add-Startup($name, $detail, $source, $location, $target) {
  $script:items += [pscustomobject]@{
    category = 'Startup Program'
    name = $name
    detail = $detail
    risk = 'info'
    pid = $null
    source = $source
    location = $location
    target = $target
  }
}

# 3a. Registry Run keys: this user, all users (64-bit), and all users (32-bit apps).
$runSources = @(
  @{ key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; approved = "$approvedUser\Run"; source = 'hkcu-run'; location = 'Registry: this user (HKCU Run)' },
  @{ key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; approved = "$approvedAll\Run"; source = 'hklm-run'; location = 'Registry: all users (HKLM Run) - needs Admin' },
  @{ key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; approved = "$approvedAll\Run32"; source = 'hklm-run32'; location = 'Registry: all users, 32-bit (HKLM Run32) - needs Admin' }
)
foreach ($rs in $runSources) {
  if (Test-Path $rs.key) {
    # Read every value in the Run key, skipping PowerShell's own helper properties.
    (Get-ItemProperty $rs.key).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
      # Only show items that are still switched on.
      if (-not (Test-StartupOff $rs.approved $_.Name)) {
        Add-Startup $_.Name ([string]$_.Value) $rs.source $rs.location $null
      }
    }
  }
}

# 3b. Startup folders: this user's folder and the all-users folder (shortcuts placed there launch at sign-in).
$folderSources = @(
  @{ path = [Environment]::GetFolderPath('Startup'); approved = "$approvedUser\StartupFolder"; source = 'user-folder'; location = 'Startup folder: this user' },
  @{ path = [Environment]::GetFolderPath('CommonStartup'); approved = "$approvedAll\StartupFolder"; source = 'common-folder'; location = 'Startup folder: all users - needs Admin' }
)
foreach ($fs in $folderSources) {
  if ($fs.path -and (Test-Path $fs.path)) {
    # List files in the folder, ignoring Windows' hidden desktop.ini.
    Get-ChildItem -Path $fs.path -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
      # Only show shortcuts that are still switched on.
      if (-not (Test-StartupOff $fs.approved $_.Name)) {
        Add-Startup $_.Name $_.FullName $fs.source $fs.location $null
      }
    }
  }
}

# 3c. Scheduled Tasks that start at sign-in or boot (skipping Windows' own tasks under \Microsoft\).
Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  # Collect the trigger types of this task (logon = at sign-in, boot = when Windows starts).
  $triggerTypes = @($_.Triggers | ForEach-Object { $_.CimClass.CimClassName })
  if ($triggerTypes -contains 'MSFT_TaskLogonTrigger' -or $triggerTypes -contains 'MSFT_TaskBootTrigger') {
    # Show the program the task runs so the user knows what it is.
    $action = @($_.Actions | Select-Object -First 1)
    $cmdText = if ($action -and $action[0].Execute) { "$($action[0].Execute) $($action[0].Arguments)".Trim() } else { 'Scheduled task' }
    Add-Startup $_.TaskName $cmdText 'task' 'Scheduled Task (runs at sign-in or boot)' ($_.TaskPath + $_.TaskName)
  }
}

$items | ConvertTo-Json -Depth 4 -Compress
"#;
    let raw = run_ps(script);
    if raw.is_empty() {
        return Vec::new();
    }
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = match parsed {
        Value::Array(items) => items,
        obj @ Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    arr.into_iter()
        .map(|item| PrivacyItem {
            category: item["category"].as_str().unwrap_or("System").to_string(),
            name: item["name"].as_str().unwrap_or("Unknown").to_string(),
            detail: item["detail"].as_str().unwrap_or("").to_string(),
            risk: item["risk"].as_str().unwrap_or("info").to_string(),
            pid: item["pid"].as_u64().map(|p| p as u32),
            // Copy the startup location id, if the item has one.
            source: item["source"].as_str().map(|s| s.to_string()),
            // Copy the plain-English startup location label, if any.
            location: item["location"].as_str().map(|s| s.to_string()),
            // Copy the scheduled task path, if any.
            target: item["target"].as_str().map(|s| s.to_string()),
        })
        .collect()
}

// Inspect total/used RAM and the top memory-using non-system user apps (grouped cleanly by app name).
fn collect_ram_and_processes() -> (f64, f64, Vec<HeavyProcess>) {
    let my_pid = std::process::id();
    let script = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$totalGb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
$usedGb = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 1)

# Never list core Windows system/kernel processes (including Memory Compression) or CyberWarden itself.
$protected = @('system','idle','registry','memory compression','smss','csrss','wininit','services','lsass','svchost','dwm','explorer','winlogon','fontdrvhost','sihost','taskhostw','ctfmon','searchhost','startmenuexperiencehost','shellexperiencehost','msmpeng','securityhealthservice','cyberwarden-desktop','msedgewebview2','runtimebroker','applicationframehost','textinputhost','widgets')
$heavyApps = @('chrome','msedge','brave','firefox','discord','whatsapp','whatsapp.root','telegram','steam','steamwebhelper','riotclientservices','riotclientux','spotify','code','antigravity','cursor','ollama','node','python','anydesk','slack','teams','ms-teams','notion','obs64','claude')

$rawProcs = Get-Process | Where-Object {{
  $_.Id -ne {my_pid} -and $_.WorkingSet64 -gt 20MB -and ($protected -notcontains $_.ProcessName.ToLower())
}}

$grouped = $rawProcs | Group-Object {{ $_.ProcessName.ToLower() }} | ForEach-Object {{
  $first = $_.Group[0]
  $sumMb = [math]::Round((($_.Group | Measure-Object WorkingSet64 -Sum).Sum) / 1MB, 1)
  $n = $_.Name
  [pscustomobject]@{{
    pids = @($_.Group | ForEach-Object {{ [int]$_.Id }})
    processCount = [int]$_.Count
    name = $first.ProcessName
    ramMb = $sumMb
    path = if ($first.Path) {{ [string]$first.Path }} else {{ '' }}
    isHeavyApp = ($heavyApps -contains $n)
  }}
}} | Where-Object {{ $_.ramMb -ge 50 }} | Sort-Object ramMb -Descending | Select-Object -First 15

[pscustomobject]@{{
  totalGb = $totalGb
  usedGb = $usedGb
  procs = @($grouped)
}} | ConvertTo-Json -Depth 4 -Compress
"#
    );
    let raw = run_ps(&script);
    if raw.is_empty() {
        return (0.0, 0.0, Vec::new());
    }
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return (0.0, 0.0, Vec::new()),
    };
    let total = parsed["totalGb"].as_f64().unwrap_or(0.0);
    let used = parsed["usedGb"].as_f64().unwrap_or(0.0);
    let procs = parsed["procs"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|p| HeavyProcess {
                    pids: p["pids"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|v| v as u32)).collect())
                        .unwrap_or_default(),
                    process_count: p["processCount"].as_u64().unwrap_or(1) as u32,
                    name: p["name"].as_str().unwrap_or("App").to_string(),
                    ram_mb: p["ramMb"].as_f64().unwrap_or(0.0),
                    path: p["path"].as_str().unwrap_or("").to_string(),
                    is_heavy_app: p["isHeavyApp"].as_bool().unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default();
    (total, used, procs)
}

// Known safe cache folders (never deletes logins, bookmarks, passwords, or Windows system files).
fn known_cache_targets() -> Vec<(&'static str, &'static str, PathBuf)> {
    let mut targets = vec![("temp", "Windows User Temp Files (%TEMP%)", std::env::temp_dir())];
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(&local_app);
        targets.push((
            "chrome",
            "Google Chrome Cache (keeps logins & bookmarks)",
            base.join("Google").join("Chrome").join("User Data").join("Default").join("Cache").join("Cache_Data"),
        ));
        targets.push((
            "edge",
            "Microsoft Edge Cache (keeps logins & bookmarks)",
            base.join("Microsoft").join("Edge").join("User Data").join("Default").join("Cache").join("Cache_Data"),
        ));
        targets.push((
            "brave",
            "Brave Browser Cache (keeps logins & bookmarks)",
            base.join("BraveSoftware").join("Brave-Browser").join("User Data").join("Default").join("Cache").join("Cache_Data"),
        ));
    }
    if let Ok(roaming_app) = std::env::var("APPDATA") {
        let base = PathBuf::from(&roaming_app);
        targets.push((
            "discord",
            "Discord App Cache (keeps login)",
            base.join("discord").join("Cache").join("Cache_Data"),
        ));
    }
    targets
}

// Inspect a cache folder's total size, file count, and largest sample files so the user can preview before deleting.
fn inspect_cache_dir(id: &str, label: &str, dir: &Path) -> Option<CacheCategory> {
    if !dir.exists() || !dir.is_dir() {
        return None;
    }
    let mut count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut files: Vec<(u64, String, String)> = Vec::new();

    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    let len = meta.len();
                    count += 1;
                    total_bytes = total_bytes.saturating_add(len);
                    let name = entry.file_name().to_string_lossy().to_string();
                    files.push((len, name, p.to_string_lossy().to_string()));
                }
            }
        }
    }

    // Sort largest files first so the preview shows what is taking the most space.
    files.sort_by(|a, b| b.0.cmp(&a.0));
    let sample_files = files
        .into_iter()
        .take(12)
        .map(|(len, name, path)| CacheFilePreview {
            name,
            path,
            size_mb: (len as f64 / (1024.0 * 1024.0) * 100.0).round() / 100.0,
        })
        .collect();

    Some(CacheCategory {
        id: id.to_string(),
        label: label.to_string(),
        path: dir.to_string_lossy().to_string(),
        file_count: count,
        size_mb: (total_bytes as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        sample_files,
    })
}

// Locate the bundled Node binary and cli.cjs sidecar, falling back to dev paths during development.
fn resolve_engine(app: &tauri::AppHandle) -> Result<(PathBuf, PathBuf), String> {
    let node_name = if cfg!(windows) { "node.exe" } else { "node" };

    // First check the packaged Tauri resource directory (production installer).
    if let Ok(res_dir) = app.path().resource_dir() {
        let bundled_node = res_dir.join("resources").join(node_name);
        let bundled_cli = res_dir.join("resources").join("cli.cjs");
        if bundled_node.exists() && bundled_cli.exists() {
            return Ok((bundled_node, bundled_cli));
        }
        let flat_node = res_dir.join(node_name);
        let flat_cli = res_dir.join("cli.cjs");
        if flat_node.exists() && flat_cli.exists() {
            return Ok((flat_node, flat_cli));
        }
    }

    // Fallback for local development (`npm run tauri dev`).
    let dev_cli = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("dist")
        .join("cli.cjs");
    if dev_cli.exists() {
        return Ok((PathBuf::from(node_name), dev_cli));
    }

    Err("CyberWarden scanner engine not found. Reinstall the app or run `npm run build` first.".into())
}

// Run the bundled CLI with arguments and return its stdout, hiding any console window on Windows.
fn exec_cli(node_bin: &Path, cli_script: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(node_bin);
    cmd.arg(cli_script).args(args);
    hide_window(&mut cmd);

    let output = cmd
        .output()
        .map_err(|e| format!("Could not start CyberWarden scanner: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    // CyberWarden exits with code 1 when findings exist (e.g. --fail-on), so accept stdout when present.
    if !output.status.success() && stdout.trim().is_empty() {
        return Err(if stderr.trim().is_empty() {
            format!("Scanner exited with status {}", output.status)
        } else {
            stderr.trim().to_string()
        });
    }

    Ok(stdout)
}

// Return app version, engine availability, and Windows Defender availability to the frontend.
#[tauri::command]
fn get_app_info(app: tauri::AppHandle) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        engine_ready: resolve_engine(&app).is_ok(),
        defender_available: find_defender_cli().is_some(),
    }
}

// Fast (~2 second) system snapshot: Privacy/Spyware audit, RAM/GPU heavy apps, and previewable safe caches.
#[tauri::command]
async fn get_system_snapshot() -> Result<SystemSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let privacy_items = collect_privacy_audit();
        let (total_ram_gb, used_ram_gb, heavy_processes) = collect_ram_and_processes();
        let caches: Vec<CacheCategory> = known_cache_targets()
            .into_iter()
            .filter_map(|(id, label, path)| inspect_cache_dir(id, label, &path))
            .collect();

        Ok(SystemSnapshot {
            total_ram_gb,
            used_ram_gb,
            privacy_items,
            heavy_processes,
            caches,
        })
    })
    .await
    .map_err(|e| format!("Snapshot worker failed: {e}"))?
}

// Run a real Hotspot (~30-60s), Quick (~2-5 min), or Deep Full-PC Windows Defender antivirus scan.
#[tauri::command]
async fn run_system_scan(scan_type: String) -> Result<SystemScanOutput, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mode = match scan_type.as_str() {
            "hotspot" => "hotspot",
            "full" => "full",
            _ => "quick",
        };

        let Some(mp_cmd) = find_defender_cli() else {
            return Ok(SystemScanOutput {
                scan_type: mode.to_string(),
                defender_status: "unavailable".into(),
                defender_summary: "Windows Defender CLI (MpCmdRun.exe) was not found on this machine.".into(),
                threats: Vec::new(),
            });
        };

        // Hotspot mode scans the high-risk malware zones (Downloads, Desktop, Startup, %TEMP%) in ~30-60s.
        let (defender_status, defender_summary) = if mode == "hotspot" {
            let mut zones: Vec<PathBuf> = vec![std::env::temp_dir()];
            if let Ok(profile) = std::env::var("USERPROFILE") {
                let p = PathBuf::from(&profile);
                zones.push(p.join("Downloads"));
                zones.push(p.join("Desktop"));
            }
            if let Ok(appdata) = std::env::var("APPDATA") {
                zones.push(
                    PathBuf::from(appdata)
                        .join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs")
                        .join("Startup"),
                );
            }

            let mut found_threat = false;
            let mut scanned_count = 0;
            for zone in zones {
                if !zone.exists() {
                    continue;
                }
                scanned_count += 1;
                let (st, _) = run_defender_scan(&zone);
                if st == "threat" {
                    found_threat = true;
                }
            }
            if found_threat {
                (
                    "threat".to_string(),
                    format!("Fast Hotspot Scan checked {scanned_count} high-risk malware zones and found threats!"),
                )
            } else {
                (
                    "clean".to_string(),
                    format!(
                        "Fast Hotspot Scan checked {scanned_count} high-risk zones (Downloads, Desktop, Startup, Temp): no viruses or malware found."
                    ),
                )
            }
        } else {
            let arg_type = if mode == "full" { "2" } else { "1" };
            let mut cmd = Command::new(mp_cmd);
            cmd.args(["-Scan", "-ScanType", arg_type, "-DisableRemediation"]);
            hide_window(&mut cmd);
            match cmd.output() {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let combined = if stdout.is_empty() { stderr } else { stdout };
                    match out.status.code() {
                        Some(0) => (
                            "clean".to_string(),
                            if mode == "full" {
                                "Deep Full-PC Windows Defender scan completed: no viruses or malware found.".to_string()
                            } else {
                                "Quick System Windows Defender scan completed: no viruses or malware found.".to_string()
                            },
                        ),
                        Some(2) => (
                            "threat".to_string(),
                            if combined.is_empty() {
                                "Windows Defender detected viruses or malware on your system!".to_string()
                            } else {
                                combined
                            },
                        ),
                        other => (
                            "warning".to_string(),
                            if combined.is_empty() {
                                format!("Windows Defender finished with status {other:?}.")
                            } else {
                                combined
                            },
                        ),
                    }
                }
                Err(e) => ("unavailable".to_string(), format!("Could not run Windows Defender: {e}")),
            }
        };

        let threats = fetch_defender_threats();
        Ok(SystemScanOutput {
            scan_type: mode.to_string(),
            defender_status,
            defender_summary,
            threats,
        })
    })
    .await
    .map_err(|e| format!("System scan worker failed: {e}"))?
}

// Run Windows Defender's real remediation scan to quarantine and remove detected threats (user-approved).
#[tauri::command]
async fn remediate_system_threats() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let Some(mp_cmd) = find_defender_cli() else {
            return Err("Windows Defender CLI (MpCmdRun.exe) is not available on this PC.".into());
        };
        let mut cmd = Command::new(mp_cmd);
        cmd.args(["-Scan", "-ScanType", "1"]);
        hide_window(&mut cmd);
        let out = cmd
            .output()
            .map_err(|e| format!("Could not start Windows Defender remediation: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.code() == Some(0) || out.status.code() == Some(2) {
            Ok(if text.is_empty() {
                "Windows Defender remediation completed. Detected threats were quarantined or removed.".into()
            } else {
                text
            })
        } else {
            Err(format!("Windows Defender remediation exited with code {:?}.", out.status.code()))
        }
    })
    .await
    .map_err(|e| format!("Remediation worker failed: {e}"))?
}

// Close user-selected running processes (by PID) to free RAM and GPU memory, reporting real errors honestly.
#[tauri::command]
async fn kill_processes(pids: Vec<u32>, elevate: Option<bool>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let my_pid = std::process::id();
        let valid_pids: Vec<u32> = pids.into_iter().filter(|&p| p != 0 && p != my_pid).collect();
        if valid_pids.is_empty() {
            return Err("No valid process selected.".into());
        }

        // Elevated path (prompts Windows UAC) for Admin/SYSTEM services like AnyDesk.
        if elevate == Some(true) {
            let args_list = valid_pids
                .iter()
                .map(|p| format!("/PID {p}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ps = format!(
                "Start-Process -FilePath 'taskkill.exe' -ArgumentList '{args_list} /F /T' -Verb RunAs -Wait"
            );
            let mut cmd = Command::new("powershell");
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", &ps]);
            hide_window(&mut cmd);
            let out = cmd.output().map_err(|e| format!("Could not prompt Admin stop: {e}"))?;
            if out.status.success() {
                return Ok("Admin stop command completed.".into());
            }
            return Err("Admin stop was cancelled or denied.".into());
        }

        let mut closed = 0u32;
        let mut denied = 0u32;
        for pid in valid_pids {
            let mut cmd = Command::new("taskkill");
            cmd.args(["/PID", &pid.to_string(), "/F", "/T"]);
            hide_window(&mut cmd);
            if let Ok(out) = cmd.output() {
                if out.status.success() {
                    closed += 1;
                } else {
                    let err_text = String::from_utf8_lossy(&out.stderr).to_lowercase();
                    if err_text.contains("access is denied") {
                        denied += 1;
                    }
                }
            }
        }

        if closed == 0 && denied > 0 {
            return Err(
                "ACCESS_DENIED: This app runs as a Windows Administrator service (like AnyDesk). Click 'Stop as Admin' to close it with Windows permission."
                    .into(),
            );
        }
        if denied > 0 {
            return Ok(format!(
                "Closed {closed} process(es); {denied} required Administrator permission."
            ));
        }
        Ok(format!(
            "Closed {closed} app process{}. RAM and GPU memory freed.",
            if closed == 1 { "" } else { "es" }
        ))
    })
    .await
    .map_err(|e| format!("Process closer failed: {e}"))?
}

// The 12-byte "switched off" flag Windows and Task Manager write under StartupApproved (first byte 03 = disabled).
const STARTUP_OFF_FLAG: &str = "030000000000000000000000";

// Reject names with quotes, shell symbols or control characters so they can never break out of a command line.
fn safe_startup_text(text: &str) -> bool {
    // Must have text, and stay under the normal Windows path length.
    !text.is_empty()
        && text.len() <= 260
        // No characters that could end a quoted argument or start a new command.
        && !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '%'))
}

// Work out which program and arguments switch off one startup item, without running anything yet.
// Returns (program, arguments, whether this place normally needs Administrator rights).
fn startup_disable_plan(
    name: &str,
    source: &str,
    target: Option<&str>,
) -> Result<(String, Vec<String>, bool), String> {
    // Pick the StartupApproved key for registry/folder items, and whether that key is machine-wide (needs Admin).
    let approved = match source {
        // This user's Run key: flag lives under HKCU, no Admin needed.
        "hkcu-run" => Some((r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", false)),
        // This user's Startup folder: flag lives under HKCU, no Admin needed.
        "user-folder" => Some((r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder", false)),
        // All-users Run key (64-bit apps): flag lives under HKLM, needs Admin.
        "hklm-run" => Some((r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", true)),
        // All-users Run key (32-bit apps): flag lives under HKLM Run32, needs Admin.
        "hklm-run32" => Some((r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32", true)),
        // All-users Startup folder: flag lives under HKLM, needs Admin.
        "common-folder" => Some((r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder", true)),
        // Scheduled tasks are handled below.
        "task" => None,
        // Anything else is refused.
        other => return Err(format!("Unknown startup location '{other}'.")),
    };

    // Registry and folder items: write the "switched off" flag (Windows keeps it even if the app re-adds its Run entry).
    if let Some((key, needs_admin)) = approved {
        // Refuse unsafe names before building the command.
        if !safe_startup_text(name) {
            return Err("This startup item name has unusual characters; disable it from Task Manager instead.".into());
        }
        // reg add <key> /v <name> /t REG_BINARY /d <flag> /f
        let args = vec![
            "add".to_string(),
            key.to_string(),
            "/v".to_string(),
            name.to_string(),
            "/t".to_string(),
            "REG_BINARY".to_string(),
            "/d".to_string(),
            STARTUP_OFF_FLAG.to_string(),
            "/f".to_string(),
        ];
        return Ok(("reg".to_string(), args, needs_admin));
    }

    // Scheduled task: needs its full path (folder + name), which must start with a backslash.
    let task_path = target.unwrap_or("").trim();
    if !task_path.starts_with('\\') || !safe_startup_text(task_path) {
        return Err("Missing or unsafe scheduled task path.".into());
    }
    // Never touch Windows' own tasks.
    if task_path.to_ascii_lowercase().starts_with(r"\microsoft\") {
        return Err("Windows system tasks are protected and cannot be disabled here.".into());
    }
    // schtasks /Change /TN <path> /DISABLE (many app tasks need Admin, so allow the UAC fallback).
    let args = vec![
        "/Change".to_string(),
        "/TN".to_string(),
        task_path.to_string(),
        "/DISABLE".to_string(),
    ];
    Ok(("schtasks".to_string(), args, true))
}

// Turn a list of arguments into one command-line string, quoting any that contain spaces or backslash paths.
fn join_args_for_elevation(args: &[String]) -> String {
    args.iter()
        // Wrap arguments with spaces or backslashes in double quotes (already checked to contain no quotes).
        .map(|a| if a.contains(' ') || a.contains('\\') { format!("\"{a}\"") } else { a.clone() })
        .collect::<Vec<_>>()
        .join(" ")
}

// Switch off a user-confirmed startup item in any common place (Run keys, Startup folders, Scheduled Tasks).
// Uses the same StartupApproved flag as Task Manager, so stubborn apps like Riot Client can't silently re-enable themselves.
#[tauri::command]
async fn disable_startup_item(
    name: String,
    source: Option<String>,
    target: Option<String>,
    elevate: Option<bool>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        // Clean up the name and default to the old HKCU Run location for older callers.
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            return Err("Missing startup item name.".to_string());
        }
        let source = source.unwrap_or_else(|| "hkcu-run".to_string());
        // Build the exact command that will switch this item off.
        let (program, args, needs_admin) = startup_disable_plan(&trimmed, &source, target.as_deref())?;

        // Admin path: ask Windows (UAC) to run the same command with Administrator rights.
        if elevate == Some(true) {
            let arg_line = join_args_for_elevation(&args);
            // Start the command elevated, wait for it, and pass its exit code back.
            let ps = format!(
                "$p = Start-Process -FilePath '{program}.exe' -ArgumentList '{arg_line}' -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode"
            );
            let mut cmd = Command::new("powershell");
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", &ps]);
            hide_window(&mut cmd);
            let out = cmd.output().map_err(|e| format!("Could not ask Windows for Admin permission: {e}"))?;
            // Exit code 0 means the elevated command worked.
            if out.status.success() {
                return Ok(format!("Disabled startup item (as Admin): {trimmed}"));
            }
            return Err("Admin disable was cancelled or denied.".to_string());
        }

        // Normal path: run the command directly (no shell, so arguments can't be misread).
        let mut cmd = Command::new(&program);
        cmd.args(&args);
        hide_window(&mut cmd);
        let out = cmd
            .output()
            .map_err(|e| format!("Could not update Windows startup settings: {e}"))?;
        if out.status.success() {
            return Ok(format!("Disabled startup item: {trimmed}"));
        }
        // Machine-wide places fail without Admin: tell the app to offer the "Disable as Admin" button.
        if needs_admin {
            return Err(format!(
                "ACCESS_DENIED: '{trimmed}' starts for all users, so Windows needs Administrator permission. Click 'Disable as Admin'."
            ));
        }
        Err(format!("Could not disable startup item '{trimmed}' (it may already be removed)."))
    })
    .await
    .map_err(|e| format!("Startup disabler failed: {e}"))?
}

// Move a flagged file into CyberWarden's non-executable quarantine folder (or delete if requested).
#[tauri::command]
fn quarantine_or_delete_file(file_path: String, delete_permanently: bool) -> Result<String, String> {
    // Strip Windows Defender prefixes like "file:_" if present.
    let cleaned = file_path
        .trim()
        .strip_prefix("file:_")
        .unwrap_or(file_path.trim());
    let target = PathBuf::from(cleaned);
    if !target.exists() || !target.is_file() {
        return Err(format!("File not found on disk (may already be removed): {cleaned}"));
    }

    if delete_permanently {
        fs::remove_file(&target).map_err(|e| format!("Could not delete file: {e}"))?;
        return Ok(format!("Permanently deleted: {cleaned}"));
    }

    // Move to %LOCALAPPDATA%\CyberWarden\Quarantine with a .quarantined suffix so it cannot execute.
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let q_dir = base.join("CyberWarden").join("Quarantine");
    fs::create_dir_all(&q_dir).map_err(|e| format!("Could not create quarantine folder: {e}"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fname = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "threat".to_string());
    let dest = q_dir.join(format!("{stamp}-{fname}.quarantined"));
    fs::rename(&target, &dest)
        .or_else(|_| {
            fs::copy(&target, &dest)?;
            fs::remove_file(&target)
        })
        .map_err(|e| format!("Could not quarantine file: {e}"))?;
    Ok(format!("Quarantined safely to {}", dest.to_string_lossy()))
}

// Safely remove unlocked files from ONLY the user-checked cache buckets (temp, chrome, edge, brave, discord).
#[tauri::command]
async fn clean_selected_caches(ids: Vec<String>) -> Result<CleanResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut files_removed: u64 = 0;
        let mut bytes_freed: u64 = 0;

        for (id, _label, dir) in known_cache_targets() {
            if !ids.iter().any(|x| x == id) || !dir.exists() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        if fs::remove_file(&p).is_ok() {
                            files_removed += 1;
                            bytes_freed = bytes_freed.saturating_add(size);
                        }
                    }
                }
            }
        }

        Ok(CleanResult {
            files_removed,
            freed_mb: (bytes_freed as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        })
    })
    .await
    .map_err(|e| format!("Cache cleaner failed: {e}"))?
}

// Run CyberWarden (and optional Windows Defender malware scan) on a local folder or single file.
#[tauri::command]
async fn run_scan(app: tauri::AppHandle, request: ScanRequest) -> Result<ScanOutput, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let target_path = PathBuf::from(request.target.trim());
        if request.target.trim().is_empty() || !target_path.exists() {
            return Err("Please choose an existing file or folder to scan.".into());
        }
        if !is_valid_severity(&request.min_severity) {
            return Err("Invalid minimum severity value.".into());
        }

        let is_file = target_path.is_file();
        let (node_bin, cli_script) = resolve_engine(&app)?;
        let target_str = target_path.to_string_lossy().to_string();

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let temp_dir = std::env::temp_dir().join(format!("cyberwarden-scan-{stamp}"));
        fs::create_dir_all(&temp_dir).map_err(|e| format!("Could not create temp dir: {e}"))?;

        let scan_dir = if is_file {
            let staged_dir = temp_dir.join("single-file");
            fs::create_dir_all(&staged_dir)
                .map_err(|e| format!("Could not stage file for scan: {e}"))?;
            let file_name = target_path
                .file_name()
                .ok_or_else(|| "Selected file has no valid name.".to_string())?;
            fs::copy(&target_path, staged_dir.join(file_name))
                .map_err(|e| format!("Could not copy file for scan: {e}"))?;
            staged_dir
        } else {
            target_path.clone()
        };

        let scan_dir_str = scan_dir.to_string_lossy().to_string();
        let json_path = temp_dir.join("report.json");
        let html_path = temp_dir.join("dashboard.html");
        let json_str = json_path.to_string_lossy().to_string();
        let html_str = html_path.to_string_lossy().to_string();

        let mut json_args: Vec<&str> = vec![
            "scan",
            "--path",
            &scan_dir_str,
            "--format",
            "json",
            "--min-severity",
            &request.min_severity,
            "-o",
            &json_str,
        ];
        if request.web {
            json_args.push("--web");
        }
        exec_cli(&node_bin, &cli_script, &json_args)?;

        let mut html_args: Vec<&str> = vec![
            "scan",
            "--path",
            &scan_dir_str,
            "--format",
            "dashboard",
            "--min-severity",
            &request.min_severity,
            "-o",
            &html_str,
        ];
        if request.web {
            html_args.push("--web");
        }
        exec_cli(&node_bin, &cli_script, &html_args)?;

        let (malware_status, malware_details) = if request.run_malware_scan {
            run_defender_scan(&target_path)
        } else {
            ("skipped".into(), "Malware scan is turned off in Settings.".into())
        };

        let sha256 = if is_file {
            compute_sha256(&target_path)
        } else {
            None
        };

        let raw_json = fs::read_to_string(&json_path)
            .map_err(|e| format!("Could not read scan JSON: {e}"))?;
        let dashboard_html = fs::read_to_string(&html_path)
            .map_err(|e| format!("Could not read dashboard HTML: {e}"))?;
        let _ = fs::remove_dir_all(&temp_dir);

        let parsed: Value = serde_json::from_str(&raw_json)
            .map_err(|e| format!("Could not parse scan JSON: {e}"))?;

        let grade = parsed["score"]["grade"].as_str().unwrap_or("?").to_string();
        let score = parsed["score"]["numericScore"].as_f64().unwrap_or(0.0);
        let summary = &parsed["summary"];

        Ok(ScanOutput {
            target: target_str,
            is_file,
            web: request.web,
            min_severity: request.min_severity,
            grade,
            score,
            total_findings: summary["totalFindings"].as_u64().unwrap_or(0),
            critical: summary["critical"].as_u64().unwrap_or(0),
            high: summary["high"].as_u64().unwrap_or(0),
            medium: summary["medium"].as_u64().unwrap_or(0),
            low: summary["low"].as_u64().unwrap_or(0),
            info: summary["info"].as_u64().unwrap_or(0),
            files_scanned: summary["filesScanned"].as_u64().unwrap_or(0),
            dashboard_html,
            raw_json,
            sha256,
            malware_status,
            malware_details,
        })
    })
    .await
    .map_err(|e| format!("Scan worker failed: {e}"))?
}

// Save an HTML, Markdown, or JSON report to a user-chosen file path.
#[tauri::command]
fn export_report_file(content: String, output_path: String) -> Result<String, String> {
    if output_path.trim().is_empty() {
        return Err("No export file path provided.".into());
    }
    let target = PathBuf::from(output_path.trim());
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Could not create folder: {e}"))?;
    }
    fs::write(&target, content).map_err(|e| format!("Could not write file: {e}"))?;
    Ok(target.to_string_lossy().to_string())
}

// Launch the Tauri v2 desktop application with registered plugins and commands.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            get_system_snapshot,
            run_scan,
            run_system_scan,
            remediate_system_threats,
            kill_processes,
            disable_startup_item,
            quarantine_or_delete_file,
            clean_selected_caches,
            export_report_file
        ])
        .run(tauri::generate_context!())
        .expect("error while running CyberWarden Desktop");
}

// Unit tests for the startup-disable command builder (no registry or tasks are touched).
#[cfg(test)]
mod startup_tests {
    use super::*;

    // HKCU Run items get the Task Manager "off" flag under HKCU StartupApproved, without needing Admin.
    #[test]
    fn hkcu_run_writes_user_flag() {
        let (prog, args, admin) = startup_disable_plan("RiotClient", "hkcu-run", None).unwrap();
        assert_eq!(prog, "reg");
        assert!(args[1].starts_with(r"HKCU\") && args[1].ends_with(r"StartupApproved\Run"));
        assert!(args.contains(&STARTUP_OFF_FLAG.to_string()));
        assert!(!admin);
    }

    // HKLM Run and Run32 items write the flag under HKLM and are marked as needing Admin.
    #[test]
    fn hklm_sources_need_admin() {
        let (_, args, admin) = startup_disable_plan("Riot Client", "hklm-run", None).unwrap();
        assert!(args[1].starts_with(r"HKLM\") && args[1].ends_with(r"StartupApproved\Run"));
        assert!(admin);
        let (_, args32, _) = startup_disable_plan("Riot Client", "hklm-run32", None).unwrap();
        assert!(args32[1].ends_with(r"StartupApproved\Run32"));
        let (_, argsf, adminf) = startup_disable_plan("Riot.lnk", "common-folder", None).unwrap();
        assert!(argsf[1].ends_with(r"StartupApproved\StartupFolder") && adminf);
    }

    // Scheduled tasks are disabled with schtasks, and Windows' own tasks are protected.
    #[test]
    fn tasks_use_schtasks_and_protect_windows_tasks() {
        let (prog, args, _) = startup_disable_plan("RiotUpdater", "task", Some(r"\RiotUpdater")).unwrap();
        assert_eq!(prog, "schtasks");
        assert_eq!(args, vec!["/Change", "/TN", r"\RiotUpdater", "/DISABLE"]);
        assert!(startup_disable_plan("x", "task", Some(r"\Microsoft\Windows\Defrag\ScheduledDefrag")).is_err());
        assert!(startup_disable_plan("x", "task", None).is_err());
    }

    // Names that could break out of a command line, and unknown locations, are refused.
    #[test]
    fn unsafe_input_is_refused() {
        assert!(startup_disable_plan("evil' ; calc", "hkcu-run", None).is_err());
        assert!(startup_disable_plan("a\"b", "hklm-run", None).is_err());
        assert!(startup_disable_plan("ok", "hkcu-runonce", None).is_err());
        assert!(startup_disable_plan("ok", "task", Some(r"\a$(calc)")).is_err());
    }

    // Elevated command lines quote paths and names with spaces.
    #[test]
    fn elevation_args_are_quoted() {
        let (_, args, _) = startup_disable_plan("Riot Client", "hklm-run", None).unwrap();
        let line = join_args_for_elevation(&args);
        assert!(line.contains("\"Riot Client\""));
        assert!(line.contains(r#""HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run""#));
    }
}
