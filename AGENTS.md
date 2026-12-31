# Rules for AI tools in this repo

Dozen's rules and skills for AI tools live in his private repo ijioku/ori-kit (RULES.md). Read them there before you start. If you can't open it, say so and follow this file. This repo is public, so never copy the private rules here.

Then read `HANDOFF.md`, `NEXT-STEPS.md` and `docs/STATUS.md`.

Before each work round, also read `docs/FAILURES-LOG.md` (how and why past work failed) and `docs/SUCCESSES-LOG.md` (how and why past work succeeded, and the success and failure rates per round). Keep a change only if the success rates go up or stay at 100% and failures and false alarms don't go up. At the end of each round, add any new failures and successes, plus a row of real numbers to the rate table.

## What this project is

CyberWarden is a security scanner for AI coding setups and web apps. It finds common mistakes, explains them in plain English, suggests fixes and gives a grade from A to F. It is built on AgentShield by Affaan M (MIT).

| Part | Location | Job |
|---|---|---|
| Scanner and command line | `src/`, built into `dist/` | 285 built-in rules, reports, `--web`, `--format gate` |
| GitHub Action | `action.yml`, `dist/action.js` | Scans other people's repos on push and pull request |
| MCP server | `src/mcp/server.ts` | `scan_folder`, `scan_web`, `generate_dashboard` for AI tools |
| Windows app | `desktop/` (Tauri v2, Rust, TypeScript, Vite) | 4 tabs: project scan, virus scan, RAM and cache, privacy and startup |
| Arizen / Oriana kit | `integrations/arizen/` | MCP config, OriGuard wrapper, Orichestra gate |

## Run

Use PowerShell (Normal). Needs Node 20 or newer; the Windows app also needs Rust.

```powershell
cd C:\dev\cyberwarden
npm ci --ignore-scripts
npm run build
node dist/cli.cjs scan --path examples/vulnerable-shop --web
npm --prefix desktop install
npm --prefix desktop run tauri -- dev
```

## Test

```powershell
npm run typecheck
npm test
npm run corpus:gate
npx --prefix desktop tsc --noEmit -p desktop
cargo test --lib --manifest-path desktop/src-tauri/Cargo.toml
```

## Build the Windows installer

Close CyberWarden first, or the build can fail with "Access is denied". It takes about 3 to 4 minutes.

```powershell
npm run build
npm --prefix desktop run tauri -- build
```

Output: `desktop/src-tauri/target/release/bundle/nsis/CyberWarden_1.7.0_x64-setup.exe`

## Release

Do not push a version tag yet: the desktop workflow is broken (see `NEXT-STEPS.md`). Once it is fixed:

1. Merge PR #1 after Dozen approves.
2. Set the same version in `package.json`, `desktop/package.json`, `desktop/src-tauri/Cargo.toml` and `desktop/src-tauri/tauri.conf.json`, and refresh the lock files.
3. Run `npm run build` and commit `dist/`. The release check fails if `dist/` is out of date.
4. Push the matching tag, for example `v1.7.1`. **This starts two workflows:** `desktop-build.yml` (installer and `latest.json`) and `release.yml` (publishes publicly to npm, then makes a GitHub release).

## Dozen's decisions

- Work on `feat/windows-desktop-app` (PR #1). Never push straight to `main`.
- No AI credit in commits, pull requests, branches, code or docs. Commits are by `ijioku`.
- Every commit says in plain English what changed.
- Put a short plain-English comment above each line or small group of lines you write.
- Startup apps are switched off with the same flag Task Manager uses, not deleted, so they stay off and can be turned back on.
- Virus scanning and removal happen only in the Windows app, never in the HTML report.
- The app updates itself after one click. Users never visit GitHub or close the app by hand.
- Follow the device's light/dark theme, with a System / Dark / Light switch.
- Only one AI edits a file at a time. If a file changes under you, stop and ask.
- Ask Dozen before releases, deletions, licence changes, spending money or touching secrets.

## Do not touch

- `action.yml` and `dist/action.js` behaviour: the GitHub Action is public. `tests/action.test.ts` must pass 28/28.
- The AgentShield copyright in `LICENSE`.
- The updater public key in `tauri.conf.json`, and the private key at `%USERPROFILE%\.tauri\cyberwarden.key`. Never print, commit or replace it.
- `client-report.html` and `gate.json`: local demo output, do not commit.
- `examples/vulnerable*`: broken on purpose.
- Never put secret-shaped text in tests. Build fake keys at runtime, or GitHub blocks the push.
