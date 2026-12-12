// Rust backend for CyberWarden Desktop: scans folders or single files, runs Windows Defender malware checks, and exports offline reports.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Manager;

// Summary, malware scan result, raw JSON, and full offline dashboard HTML returned to the desktop UI.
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

// Run a read-only Windows Defender malware/virus scan on a file or folder.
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

    // Hide the console window on Windows.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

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

    // Prevent flashing a black Command Prompt window on Windows.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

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

// Run CyberWarden (and optional Windows Defender malware scan) on a local folder or single file.
#[tauri::command]
async fn run_scan(app: tauri::AppHandle, request: ScanRequest) -> Result<ScanOutput, String> {
    // Run blocking scan work on a worker thread so the desktop window stays responsive.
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

        // Create unique temp directory for report outputs (and single-file staging if scanning one file).
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let temp_dir = std::env::temp_dir().join(format!("cyberwarden-scan-{stamp}"));
        fs::create_dir_all(&temp_dir).map_err(|e| format!("Could not create temp dir: {e}"))?;

        // If the user picked a single file, stage a copy inside a temp folder so CyberWarden scans just that file.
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

        // Build CLI args for the JSON report.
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

        // Build CLI args for the interactive offline HTML dashboard.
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

        // Run optional Windows Defender malware/virus check on the original file or folder.
        let (malware_status, malware_details) = if request.run_malware_scan {
            run_defender_scan(&target_path)
        } else {
            ("skipped".into(), "Malware scan is turned off in Settings.".into())
        };

        // Compute SHA-256 hash when scanning a single file.
        let sha256 = if is_file {
            compute_sha256(&target_path)
        } else {
            None
        };

        // Read both generated files and clean up the temporary folder immediately.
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

// Save an HTML or JSON report to a user-chosen file path.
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
            run_scan,
            export_report_file
        ])
        .run(tauri::generate_context!())
        .expect("error while running CyberWarden Desktop");
}
