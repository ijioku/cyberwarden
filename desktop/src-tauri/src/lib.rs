// Rust backend for CyberWarden Desktop: runs the bundled scanner engine and exports offline HTML reports.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Manager;

// Summary + full offline dashboard HTML returned to the desktop UI after a scan.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanOutput {
    folder: String,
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
}

// Basic app metadata shown in the desktop header.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    version: String,
    engine_ready: bool,
}

// Request payload accepted by the run_scan command.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScanRequest {
    folder: String,
    web: bool,
    min_severity: String,
}

// Allowed severity values (validated before passing to the CLI).
fn is_valid_severity(value: &str) -> bool {
    matches!(value, "critical" | "high" | "medium" | "low" | "info")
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

// Return app version and engine availability to the frontend.
#[tauri::command]
fn get_app_info(app: tauri::AppHandle) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        engine_ready: resolve_engine(&app).is_ok(),
    }
}

// Run a CyberWarden scan on a local folder and return summary counts plus the full offline dashboard HTML.
#[tauri::command]
async fn run_scan(app: tauri::AppHandle, request: ScanRequest) -> Result<ScanOutput, String> {
    // Run the blocking scan on a worker thread so the desktop window stays smooth and responsive.
    tauri::async_runtime::spawn_blocking(move || {
        let folder_path = PathBuf::from(request.folder.trim());
        if request.folder.trim().is_empty() || !folder_path.exists() {
            return Err("Please choose an existing folder to scan.".into());
        }
        if !folder_path.is_dir() {
            return Err("Selected path is not a folder.".into());
        }
        if !is_valid_severity(&request.min_severity) {
            return Err("Invalid minimum severity value.".into());
        }

        let (node_bin, cli_script) = resolve_engine(&app)?;
        let folder_str = folder_path.to_string_lossy().to_string();

        // Create unique temp paths for the JSON summary and HTML dashboard output.
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let temp_dir = std::env::temp_dir().join(format!("cyberwarden-scan-{stamp}"));
        fs::create_dir_all(&temp_dir).map_err(|e| format!("Could not create temp dir: {e}"))?;
        let json_path = temp_dir.join("report.json");
        let html_path = temp_dir.join("dashboard.html");
        let json_str = json_path.to_string_lossy().to_string();
        let html_str = html_path.to_string_lossy().to_string();

        // Build CLI args for the JSON report.
        let mut json_args: Vec<&str> = vec![
            "scan",
            "--path",
            &folder_str,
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
            &folder_str,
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

        // Read both generated files and clean up the temporary folder immediately.
        let json_raw = fs::read_to_string(&json_path)
            .map_err(|e| format!("Could not read scan JSON: {e}"))?;
        let dashboard_html = fs::read_to_string(&html_path)
            .map_err(|e| format!("Could not read dashboard HTML: {e}"))?;
        let _ = fs::remove_dir_all(&temp_dir);

        let parsed: Value = serde_json::from_str(&json_raw)
            .map_err(|e| format!("Could not parse scan JSON: {e}"))?;

        let grade = parsed["score"]["grade"].as_str().unwrap_or("?").to_string();
        let score = parsed["score"]["numericScore"].as_f64().unwrap_or(0.0);
        let summary = &parsed["summary"];

        Ok(ScanOutput {
            folder: folder_str,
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
        })
    })
    .await
    .map_err(|e| format!("Scan worker failed: {e}"))?
}

// Save the generated offline HTML dashboard to a user-chosen file path.
#[tauri::command]
fn export_dashboard(html: String, output_path: String) -> Result<String, String> {
    if output_path.trim().is_empty() {
        return Err("No export file path provided.".into());
    }
    let target = PathBuf::from(output_path.trim());
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Could not create folder: {e}"))?;
    }
    fs::write(&target, html).map_err(|e| format!("Could not write report: {e}"))?;
    Ok(target.to_string_lossy().to_string())
}

// Launch the Tauri v2 desktop application with registered plugins and commands.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            run_scan,
            export_dashboard
        ])
        .run(tauri::generate_context!())
        .expect("error while running CyberWarden Desktop");
}
