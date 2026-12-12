// Hide the Windows console window in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// Entry point delegates to the library crate so Tauri builds cleanly on Windows.
fn main() {
    cyberwarden_desktop_lib::run()
}
