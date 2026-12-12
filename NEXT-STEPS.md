# NEXT STEPS: CyberWarden Windows Desktop App (Handoff for Claude)

Updated 2026-12-12. Read this whole file before editing anything.
**Strict Rules:**
- **Never sign, tag, or credit any AI** in commits, PRs, branches, READMEs, or code. Git identity is `ijioku` (`112877441+ijioku@users.noreply.github.com`).
- **Never push directly to `main`.** Work on branch `feat/windows-desktop-app` (Pull Request #1: `https://github.com/ijioku/cyberwarden/pull/1`).
- **Keep the GitHub Marketplace Action untouched:** `action.yml` → `dist/action.js` must keep passing `tests/action.test.ts` (28/28).
- **Plain-English comments:** Every line or small group of lines you write or change gets a simple comment on the line above it.

---

## Current State Right Now

- **Branch:** `feat/windows-desktop-app` (PR #1 open against `main`, CI & action tests verified).
- **What is built & passing (`tsc --noEmit` exit 0, `npm run build` exit 0, 2,371+ core/analysis/misc tests + 6 MCP tests + 28 action tests passing):**
  1. **Self-contained CLI bundle (`dist/cli.cjs`):** Built via `tsup.config.ts`, bundled with `node.exe` inside Tauri resources via `desktop/scripts/stage-engine.mjs` so end users need zero Node.js installed.
  2. **Local stdio MCP server (`cyberwarden mcp` in `src/mcp/server.ts`):** Exposes `scan_folder`, `scan_web`, `generate_dashboard` for Arizen Desktop & Oriana (`C:\dev\orikella`). Integration kit is in `integrations/arizen/`.
  3. **Tauri v2 Windows Desktop App (`desktop/`):**
     - **4 separate tabs** (`desktop/index.html`, `desktop/src/main.ts`, `desktop/src/styles.css`, `desktop/src-tauri/src/lib.rs`):
       1. **Project & File Scan:** Native Choose Folder + Choose File, `--web` toggle, minimum severity filter, embedded offline dashboard (CSP fixed so theme/PDF/JSON all work), native Export HTML & Export JSON, Windows Defender file/folder check + SHA-256 VirusTotal lookup, 0-files warning banner.
       2. **Virus & Malware Scan:** Fast Hotspot Scan (~30–60s: Downloads, Desktop, Startup, `%TEMP%`), Quick System Scan (`-ScanType 1`), Deep Full-PC Scan (`-ScanType 2`), live elapsed timer, Quarantine / Delete / Windows Defender Remediation buttons, Save PDF Report & Export AI Report (`.md`).
       3. **RAM, GPU & Cache:** Live RAM display, grouped running apps (`Memory Compression` & Windows core processes excluded), Close Selected / Close All Heavy Apps, collapsible Safe PC & Browser Cache Cleaner (Temp, Chrome, Edge, Brave, Discord) with expandable file preview before deleting.
       4. **Privacy & Spyware:** Active remote-access detection (AnyDesk, TeamViewer, RDP, etc.) with **Stop Process** + automatic **Stop as Admin** (UAC) fallback when Windows returns `Access is denied`, active Camera/Mic check, and collapsible Windows Startup Programs list with **Disable Startup**.
     - **Full-screen startup scan beam** (respects `prefers-reduced-motion`).
     - **Global Settings modal (`⚙ Settings`):** Saves Theme (synced to both app & embedded dashboard), Default Severity, `--web`, Malware Scan, Auto-open Export, Auto-check Updates, Check Now, Clear History.
     - **Built-in Auto-Updater (`@tauri-apps/plugin-updater` + `@tauri-apps/plugin-process`):** Points to `https://github.com/ijioku/cyberwarden/releases/latest/download/latest.json` (`installMode: "passive"`). Public key is in `desktop/src-tauri/tauri.conf.json`; private key is on Dozen's PC at `%USERPROFILE%\.tauri\cyberwarden.key` (NEVER commit it).
  4. **Windows CI workflow (`.github/workflows/desktop-build.yml`):** Builds `.exe` on PRs; on `v*` tags signs the `.exe`, generates `latest.json`, and attaches both to GitHub Releases when `TAURI_SIGNING_PRIVATE_KEY` secret is set.

---

## Next Atomic Steps (In Order)

1. **Manual smoke test of the redesigned 4-tab installer (Dozen):**
   - Close any running CyberWarden window (so the `.exe` is not locked), then run `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`.
   - Verify all 4 tabs load cleanly, scan buttons are visible on **Virus & Malware Scan**, **RAM & Cache** groups Chrome cleanly without `Memory Compression`, and **Stop as Admin** works on AnyDesk in **Privacy & Spyware**.
2. **One-time GitHub Secret + merge PR #1 (Dozen):**
   - Copy `%USERPROFILE%\.tauri\cyberwarden.key` to GitHub secret `TAURI_SIGNING_PRIVATE_KEY` at `https://github.com/ijioku/cyberwarden/settings/secrets/actions`.
   - Merge PR #1 (`https://github.com/ijioku/cyberwarden/pull/1`).
   - Tag `v1.7.1` (after bumping `version` in `package.json`, `desktop/package.json`, `desktop/src-tauri/Cargo.toml`, `desktop/src-tauri/tauri.conf.json`) to verify end-to-end in-app auto-update!
3. **Optional — Incremental Deep Scan Cache & Cancel Scan button (Claude next):**
   - Add a **Cancel Scan** button in `desktop/src-tauri/src/lib.rs` (store running `MpCmdRun.exe` child PID in Tauri state so clicking Cancel kills it cleanly).
   - Optionally add a local incremental scan cache (path + size + mtime) for faster repeat Deep Scans.
4. **Optional — Separate Standalone PC Guard App (New Repo `C:\dev\cyberwarden-guard`):**
   - Dozen wants to spin out the Full-PC Virus, Spyware & Cleaner engine into its own standalone Windows `.exe` app (personal use first, potential standalone product + CyberWarden Pro bundle). Start that in a dedicated repo/chat after PR #1 merges.

---

## Windows & Environment Gotchas (Save Time)

- **Windows Defender / Explorer lock during `makensis`:** If `npm --prefix desktop run tauri -- build` ends with `failed to bundle project: Access is denied. (os error 5)`, close CyberWarden if open, delete the old `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`, and re-run `npm --prefix desktop run tauri -- build`.
- **Rust release build speed:** `desktop/src-tauri/Cargo.toml` uses `lto = true` for tiny binaries (~25 MB with bundled Node), so release linking takes ~3–4 minutes. For fast UI iteration during dev, use `npm --prefix desktop run tauri -- dev`.
- **PowerShell encoding:** Always write UTF-8 without BOM; never use bare `Set-Content` on UTF-8 files.
- **Miniclaw tests in restricted sandboxes:** `tests/miniclaw/server.test.ts` and `integration.test.ts` write to `C:\tmp\...` which fails with `EPERM` inside strict sandboxes but passes normally outside sandbox / in GitHub CI.

---

## Reference

- **Repo:** `C:\dev\cyberwarden` (`https://github.com/ijioku/cyberwarden`)
- **PR #1:** `https://github.com/ijioku/cyberwarden/pull/1` (branch `feat/windows-desktop-app`)
- **Arizen / Oriana repo:** `C:\dev\orikella` (`https://github.com/ijioku/arizen`, private)
- **Root verify:** `npm run typecheck && npm run build && npx vitest run tests/mcp/server.test.ts tests/action.test.ts`
- **Desktop typecheck:** `npx --prefix desktop tsc --noEmit`
- **Desktop `.exe` build:** `npm --prefix desktop run tauri -- build`
- **Installer output:** `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`
- **Updater signing key (local, private, never commit):** `%USERPROFILE%\.tauri\cyberwarden.key`
