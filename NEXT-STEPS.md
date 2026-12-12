# NEXT STEPS: CyberWarden Windows Desktop App + Arizen / Oriana Integration

Updated 2026-12-12. Branch: `feat/windows-desktop-app` (Pull Request to `main`).

---

## Remaining / Optional Tasks

- [ ] **Manual UI smoke test on Windows:** Run `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`, scan `examples/vulnerable-shop` (expect Grade D) and `examples/fixed-shop` (expect Grade A), and test **Export Offline HTML Report** and the **System / Dark / Light** theme switch.
- [ ] **Connect to Arizen Desktop (`C:\dev\orikella`):** Paste `integrations/arizen/mcp-connector.json` into **Arizen → Settings → Connectors → Import JSON**, and copy `skills/cyberwarden-security-scan/SKILL.md` into **Settings → Skills**.
- [ ] **Optional — Code signing:** When distributing the `.exe` publicly, sign it with a Windows code-signing certificate (e.g., Azure Trusted Signing) to remove SmartScreen's "Unknown publisher" prompt.

---

## Completed on `feat/windows-desktop-app` (unconfirmed by manual install)

- ✅ Added self-contained `dist/cli.cjs` bundle target in `tsup.config.ts` (keeping `action.yml` and `dist/action.js` intact; 28/28 `tests/action.test.ts` pass).
- ✅ Added `cyberwarden mcp` stdio JSON-RPC server (`src/mcp/server.ts`, 6/6 `tests/mcp/server.test.ts` pass) exposing `scan_folder`, `scan_web`, and `generate_dashboard`.
- ✅ Built Tauri v2 Windows desktop app in `desktop/` with bundled Node runtime + `cli.cjs` sidecar, native folder picker, System/Dark/Light theme switch, embedded offline dashboard, and one-click HTML export.
- ✅ Built Windows NSIS installer: `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe` (24.36 MiB, `currentUser` install).
- ✅ Added Windows CI build workflow (`.github/workflows/desktop-build.yml`) and Arizen/Oriana integration kit (`integrations/arizen/`).

---

## Reference

- Repo: `C:\dev\cyberwarden` (`https://github.com/ijioku/cyberwarden`)
- Arizen / Oriana repo: `C:\dev\orikella` (`https://github.com/ijioku/arizen`, private)
- Build CLI & Action bundles: `npm run build`
- Build Windows `.exe` installer: `npm --prefix desktop run tauri -- build`
- Installer output: `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`
- Arizen MCP connector JSON: `integrations/arizen/mcp-connector.json`
- Python OriGuard wrapper: `integrations/arizen/origuard_tool.py`
