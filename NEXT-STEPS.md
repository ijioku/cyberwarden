# Next steps: CyberWarden

Updated 2026-12-23. Read `AGENTS.md` first for the rules and commands.

## Done and tested (run on 2026-12-23)

- Full scanner test suite: 2,482 passed, 54 skipped, 0 failed
- Attack sample check: 100% detected
- Type checks for the scanner and the Windows app: no errors
- Startup-app Rust tests: 5/5 passed. They check the commands it would run, not a real PC
- `npm audit --omit=dev`: 0 vulnerabilities in the scanner's own libraries
- `examples/fixed-shop`: Grade A, 100/100
- The scanner inside the app matches the latest `dist/cli.cjs`

## Done but not tested

- **The 22 December installer.** It built without errors, but there is no record of anyone running it. The installed copy is from 19 December.
- **Startup fix on a real PC**, including "Disable as Admin" and staying off after a restart.
- **Virus scan, quarantine, cache cleaner and Stop as Admin** in the newest build.
- **In-app update.** It can't work until a release with `latest.json` exists.
- **Arizen and Oriana connection.** Not sure if it has been connected.
- **AgentShield scan of the latest changes on this PC.** Not sure. GitHub's own self-scan passed on `64a6fc2`.

## Broken

- **`.github/workflows/desktop-build.yml`, line 65:** GitHub rejects the file ("Unrecognized named-value: 'secrets'"), so it has never built an installer in the runs checked.
- **CI on PR #1 shows failed:** GitHub had no Mac machine free. Linux and Windows passed. Re-run it.
- **README is out of date:** it says 274 checks, the real number is 285.

## What comes next, in order

1. Fix line 65 of `desktop-build.yml`: pass the secret in as an environment variable and check that instead. Confirm the workflow builds on PR #1.
2. Fix anything Dozen's smoke test finds (see below).
3. Re-run the macOS check and get PR #1 green.
4. Update the check count in the README.
5. Before any tag, settle whether `release.yml` should publish to npm. If not, turn that step off.
6. After PR #1 is merged: release 1.7.1 using the steps in `AGENTS.md`, then test the one-click update.
7. Connect Arizen and Oriana using `integrations/arizen/README.md`.
8. Optional: Cancel Scan button, and a faster repeat Deep Scan.
9. Optional: a separate PC Guard app in its own repo, after PR #1 is merged.

## Waits on Dozen

1. **Smoke test.** Close CyberWarden, then in PowerShell (Normal):
   ```powershell
   Start-Process C:\dev\cyberwarden\desktop\src-tauri\target\release\bundle\nsis\CyberWarden_1.7.0_x64-setup.exe
   ```
   Check: all 4 tabs open, no buttons are cut off, dropdowns open and scroll, cache files preview before deleting, and Stop as Admin works. Then disable Riot Client, restart the PC and confirm it stays off.
2. **Add the signing key to GitHub** at https://github.com/ijioku/cyberwarden/settings/secrets/actions > New repository secret.
   - Name: `TAURI_SIGNING_PRIVATE_KEY`
   - Value: the full contents of `%USERPROFILE%\.tauri\cyberwarden.key`. Never paste it in a chat.
   - If the key has a password, also add `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`. Not sure if it has one.
3. **Decide:** should CyberWarden be published on npm?
4. **Decide:** should this repo stay public and MIT?
5. **Approve merging PR #1.**
