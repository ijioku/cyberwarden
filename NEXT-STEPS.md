# NEXT STEPS: CyberWarden Windows Desktop App (Handoff for Claude)

Updated 2026-12-22. Read this whole file before editing anything.
**Start here:** the 1.7.0 installer was rebuilt 2026-12-22 20:01 (25.26 MiB) with the dropdown fix (`f367894`) AND the stubborn-startup fix (`86aec15`). Begin at "Next Atomic Steps" step 1 (smoke test).
**Strict Rules:**
- **Never sign, tag, or credit any AI** in commits, PRs, branches, READMEs, or code. Git identity is `ijioku` (`112877441+ijioku@users.noreply.github.com`).
- **Never push directly to `main`.** Work on branch `feat/windows-desktop-app` (Pull Request #1: `https://github.com/ijioku/cyberwarden/pull/1`).
- **Keep the GitHub Marketplace Action untouched:** `action.yml` → `dist/action.js` must keep passing `tests/action.test.ts` (28/28).
- **Plain-English comments:** Every line or small group of lines you write or change gets a simple comment on the line above it.
- **No secret-shaped literals in tests:** Build synthetic canary keys at runtime (`["sk", "live", "CANARY..."].join("_")`) so GitHub Push Protection (`GH013`) never blocks a push.

---

## Current State Right Now

- **Branch:** `feat/windows-desktop-app`, pushed and in sync with `origin` (includes `f367894` dropdown/scrollbar fix and `86aec15` startup fix). PR #1 is open against `main`.
- **Local untracked files:** `gate.json` and `client-report.html` (generated demo report for Lagos Bistro / Dozen Digital — do **not** commit).
- **Verified passing:**
  - `npm run typecheck && npm run build`: exit 0 (`dist/index.js`, `dist/action.js`, `dist/cli.cjs` all rebuilt with 285 rules).
  - `npx vitest run tests/gate/gate.test.ts tests/purple-team/purple-team-10-rounds.test.ts tests/action.test.ts tests/mcp/server.test.ts`: **50/50 passed** (6 Gate + 10 Purple Team + 28 Action + 6 MCP).
  - `npm run corpus:gate`: **11/11 attacks detected (100%)**.
  - `examples/fixed-shop` (`--web`): **Grade A (100/100, 0 findings)**.
  - `cargo test --lib startup_tests` (in `desktop/src-tauri`): **5/5 passed**.
  - `examples/vulnerable-shop` (`--web --format gate`): **Grade D (50/100, `passed: false`, 14 blockers, 9 warnings)**.
- **What is built (new since 2026-12-12 in `4bfda78`):**
  - **10-Round Purple Team defenses (`src/rules/purple-team.ts`, `tests/purple-team/purple-team-10-rounds.test.ts`):** 11 hardened rules with fast O(n) pre-checks (Prototype Pollution, obfuscated `eval`/`vm`, JWT `decode`/`none`, NoSQL injection, SSRF decimal/hex/IPv6 evasion, Base64 secret smuggling, Trojan Source BiDi/Unicode Tag smuggling, stealth PowerShell `-enc`/`${IFS}` hooks, disabled TLS, timing-unsafe `===`, OS command injection).
  - **Noise filter, `.cyberwardenignore` & `--format gate` (`src/gate/index.ts`, `src/index.ts`):** Drops lockfile wildcard noise, `node_modules/`, `dist/`, `examples/`, test files, and custom `.cyberwardenignore` patterns; emits Orichestra JSON (`schemaVersion: "1.0"`, `passed`, `grade`, `score`, `blockerCount`, `warningCount`, `filteredNoiseCount`, `blockers[]`, `warnings[]`, `coReviewPrompt`).
  - **Crash-safe Orichestra pre-publish gate runner (`integrations/arizen/orichestra-gate.ts`):** Read-only out-of-process wrapper (`shell: false`, 30s timeout, never runs `--fix`); fails open gracefully if CyberWarden is missing/errors.
  - **White-label client report branding & local tier check (`src/reporter/dashboard.ts`, `src/entitlement/index.ts`):** `--client-name` and `--agency-name` flags for offline dashboards; offline `free` / `pro` / `owner` entitlement keeping Dozen's personal/dev builds unlocked.
- **Previously built on this branch:**
  1. **Self-contained CLI bundle (`dist/cli.cjs`):** Built via `tsup.config.ts`, bundled with `node.exe` inside Tauri resources via `desktop/scripts/stage-engine.mjs` so end users need zero Node.js installed.
  2. **Local stdio MCP server (`cyberwarden mcp` in `src/mcp/server.ts`):** Exposes `scan_folder`, `scan_web`, `generate_dashboard` for Arizen Desktop & Oriana (`C:\dev\orikella`). Integration kit is in `integrations/arizen/`.
  3. **Tauri v2 Windows Desktop App (`desktop/`):**
     - **4 separate tabs** (`desktop/index.html`, `desktop/src/main.ts`, `desktop/src/styles.css`, `desktop/src-tauri/src/lib.rs`):
       1. **Project & File Scan:** Native Choose Folder + Choose File, `--web` toggle, minimum severity filter, embedded offline dashboard (CSP fixed so theme/PDF/JSON all work), native Export HTML & Export JSON, Windows Defender file/folder check + SHA-256 VirusTotal lookup, 0-files warning banner.
       2. **Virus & Malware Scan:** Fast Hotspot Scan (~30–60s: Downloads, Desktop, Startup, `%TEMP%`), Quick System Scan (`-ScanType 1`), Deep Full-PC Scan (`-ScanType 2`), live elapsed timer, Quarantine / Delete / Windows Defender Remediation buttons, Save PDF Report & Export AI Report (`.md`).
       3. **RAM, GPU & Cache:** Live RAM display, grouped running apps (`Memory Compression` & Windows core processes excluded), Close Selected / Close All Heavy Apps, collapsible Safe PC & Browser Cache Cleaner (Temp, Chrome, Edge, Brave, Discord) with expandable file preview before deleting.
       4. **Privacy & Spyware:** Active remote-access detection (AnyDesk, TeamViewer, RDP, etc.) with **Stop Process** + automatic **Stop as Admin** (UAC) fallback when Windows returns `Access is denied`, active Camera/Mic check, and collapsible Startup Programs list covering HKCU Run, HKLM Run + Run32, both Startup folders and logon/boot Scheduled Tasks. **Disable Startup** writes Task Manager's `StartupApproved` "off" flag (or `schtasks /DISABLE`) so apps like Riot Client can't re-enable themselves; machine-wide items switch to **Disable as Admin** (UAC). `SecurityHealth` and `\Microsoft\` tasks are protected.
     - **Full-screen startup scan beam** (respects `prefers-reduced-motion`).
     - **Global Settings modal (`⚙ Settings`):** Saves Theme (synced to both app & embedded dashboard), Default Severity, `--web`, Malware Scan, Auto-open Export, Auto-check Updates, Check Now, Clear History.
     - **Built-in Auto-Updater (`@tauri-apps/plugin-updater` + `@tauri-apps/plugin-process`):** Points to `https://github.com/ijioku/cyberwarden/releases/latest/download/latest.json` (`installMode: "passive"`). Public key is in `desktop/src-tauri/tauri.conf.json`; private key is on Dozen's PC at `%USERPROFILE%\.tauri\cyberwarden.key` (NEVER commit it).
  4. **Windows CI workflow (`.github/workflows/desktop-build.yml`):** Builds `.exe` on PRs; on `v*` tags signs the `.exe`, generates `latest.json`, and attaches both to GitHub Releases when `TAURI_SIGNING_PRIVATE_KEY` secret is set.

---

## Next Atomic Steps (In Order)

1. **Smoke-test the 4-tab installer (built 2026-12-22 20:01, 25.26 MiB):**
   - Run `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`.
   - Verify: full-screen startup scan beam, all 4 tabs (`Project & File Scan`, `Virus & Malware Scan`, `RAM, GPU & Cache`, `Privacy & Spyware`), Virus scan buttons are not clipped, dropdown cards expand with scroll bars and say "Click to collapse", Chrome is grouped without `Memory Compression`, Cache Cleaner previews files, `Stop as Admin` works on AnyDesk.
   - Startup list: shows a "where" label per item (registry / Startup folder / Scheduled Task); an HKLM item (e.g. `RtkAudUService` or `HPNotifications`) turns into **Disable as Admin** and works after UAC; after a reboot the disabled item stays off (also shows "Disabled" in Task Manager > Startup apps).
2. **One-time GitHub Secret + merge PR #1 + verify live auto-update (Dozen):**
   - Copy `%USERPROFILE%\.tauri\cyberwarden.key` to GitHub secret `TAURI_SIGNING_PRIVATE_KEY` at `https://github.com/ijioku/cyberwarden/settings/secrets/actions`.
   - Merge PR #1 (`https://github.com/ijioku/cyberwarden/pull/1`).
   - Bump version to `1.7.1` (in `package.json`, `desktop/package.json`, `desktop/src-tauri/Cargo.toml`, `desktop/src-tauri/tauri.conf.json`) and push tag `v1.7.1` so GitHub Actions publishes `latest.json` + signed `.exe` and Dozen can verify one-click in-app auto-updating.
3. **Connect to Arizen Desktop & Oriana (`C:\dev\orikella`):**
   - Paste `integrations/arizen/mcp-connector.json` into **Arizen → Settings → Connectors → Import JSON** and copy `skills/cyberwarden-security-scan/SKILL.md` into **Settings → Skills**.
   - Optionally wire `integrations/arizen/origuard_tool.py` into `C:\dev\orikella\v15.2` with `.zen` rules (`never_do: cyberwarden_scan = allow`, `never_do: cyberwarden_fix = ask`).
4. **Optional — Cancel Scan button & Incremental Deep Scan Cache:**
   - Store the active `MpCmdRun.exe` child PID in Tauri state in `desktop/src-tauri/src/lib.rs` and add a **Cancel Scan** button to the Virus & Malware tab.
   - Add a local incremental scan cache (path + size + mtime) to make repeat Deep Full-PC Scans 5x–10x faster.
5. **Optional — Separate Standalone PC Guard App (New Repo `C:\dev\cyberwarden-guard`):**
   - Spin out the Full-PC Virus, Spyware ("Who's Watching Me?"), RAM/GPU Booster, and Safe Cache Cleaner into its own standalone Windows `.exe` app (personal use first, potential standalone product + CyberWarden Pro bundle). Start in a dedicated repo after PR #1 merges.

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
- **Root verify:** `npm run typecheck && npm run build && npm run corpus:gate && npx vitest run tests/gate/gate.test.ts tests/purple-team/purple-team-10-rounds.test.ts tests/mcp/server.test.ts tests/action.test.ts`
- **Desktop Rust tests:** `cd desktop/src-tauri; cargo test --lib startup_tests`
- **Desktop typecheck:** `npx --prefix desktop tsc --noEmit`
- **Desktop `.exe` build:** `npm --prefix desktop run tauri -- build`
- **Installer output:** `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`
- **Updater signing key (local, private, never commit):** `%USERPROFILE%\.tauri\cyberwarden.key`

## Ready-to-Run Commands & Output Locations (PowerShell Normal)

- `cd C:\dev\cyberwarden`
- **Orichestra pre-publish gate (prints JSON to terminal; add `-o gate.json` to save):**
  `node dist/cli.cjs scan --path examples/vulnerable-shop --web --format gate`
- **Branded client report (read-only HTML report — lands at `C:\dev\cyberwarden\client-report.html`):**
  `node dist/cli.cjs scan --path examples/fixed-shop --web --format dashboard --client-name "Lagos Bistro" --agency-name "Dozen Digital" -o client-report.html`
- **Open the HTML report:** `start C:\dev\cyberwarden\client-report.html`
- **Broken sample HTML report with real Fix plan (lands at `C:\dev\cyberwarden\vuln-report.html`):**
  `node dist/cli.cjs scan --path examples/vulnerable-shop --web --format dashboard --client-name "Demo Broken Shop" --agency-name "Dozen Digital" -o vuln-report.html`
- **Real antivirus/malware scan & Quarantine/Delete fixes:** ONLY inside the **CyberWarden Desktop `.exe` app** (`Tab 2: Virus & Malware Scan`), never inside the read-only HTML browser report.
