# Handoff: CyberWarden

Checked against the files, tests and GitHub on 2026-12-23. The PR #4 sections below were updated on 2026-12-30.

**In short:** the scanner works and all its tests pass. The Windows app builds on Dozen's PC, but its newest version has not been tried by a person, and the GitHub workflow that should build and publish it is broken.

- **Repo:** https://github.com/ijioku/cyberwarden (public, MIT). Folder: `C:\dev\cyberwarden`
- **Branch:** `feat/windows-desktop-app`, open as [PR #1](https://github.com/ijioku/cyberwarden/pull/1), not merged
- **Version:** 1.7.0 in the code. The only GitHub release is v1.0.0. Not on npm.

## What was built on this branch

- One-file scanner (`dist/cli.cjs`) that ships inside the app, so users don't need Node.js
- MCP server and the Arizen / Oriana kit
- Windows app with 4 tabs, settings and an updater
- 11 extra "Purple Team" rules, making 285 in total
- `--format gate`: a pass/fail result for Orichestra. Its wrapper lets publishing continue if CyberWarden is missing or crashes
- Client and agency names on dashboard reports
- Startup app control for registry Run keys, Startup folders and Scheduled Tasks (`86aec15`)

## Traps

- The copy installed on Dozen's PC is from 19 December. It lacks the startup fix, so run the 22 December installer before testing.
- `desktop-build.yml` line 65 uses `secrets` inside an `if:`, which GitHub does not allow. Every push shows a failed 0-second run.
- A version tag also starts `release.yml`, which publishes to npm. No repo secrets are set, so that step would fail today.
- The macOS check failed on the last two CI runs because GitHub had no free Mac machine, not because a test failed.
- The README still says 274 checks. The real count is 285.
- Write files as UTF-8 without BOM.
- Some miniclaw tests write to `C:\tmp` and can fail inside a strict sandbox.

## Open work: PR #4 (hardening round)

- **Branch:** `harden-rust-python-scan`, made from `feat/windows-desktop-app` at `c344bc8`.
- **PR:** [PR #4](https://github.com/ijioku/cyberwarden/pull/4), a draft into `feat/windows-desktop-app`. **Do not merge** until Dozen tests it on his Windows PC and says y.
- **Done (round 1, 2026-12-29):**
  - Python, Rust and package-list checks for `--web`: 23 new rules.
  - `scan --packages` checks lock files against the free OSV.dev list.
  - 163 new red, blue and purple team tests, plus a second review whose 12 fixes are in.
  - `npm test` 2,712 passed, 0 failed (Linux cloud machine).
  - Details: `docs/HARDENING-2026-12-29.md`, `docs/FAILURES-LOG.md`, `docs/SUCCESSES-LOG.md`.
- **Round 2 (2026-12-30), in progress:**
  1. Let the MCP tools run the package check.
  2. Check Ruby (`.rb`) as app code, plus `Gemfile` and `Gemfile.lock` packages.
  3. Keep the public GitHub Action's `web: "true"` scans exactly as before unless a new input opts in.
  - Status of each step: see the "Round 2 progress" line below.
- **Round 2 progress:** steps 1 to 3 done (MCP `packages` option; 11 Ruby rules with Gemfile and Gemfile.lock checks; the public Action keeps `web: "true"` as before, with a new `web-more-languages` input to opt in). Next: full tests, second review, logs.
- **Not to do without Dozen's yes:** changing the MIT licence in `package.json` (his licence decision), and the "false-alarm scorer" idea (not approved).
- **Other AI sessions:** a Claude Code session on Dozen's PC works on `feat/windows-desktop-app`. Don't push to that branch from here, and keep PR #4's changes on its own branch.

## Waits on Dozen's PC

These steps can't be done from the cloud.

1. **Test PR #4 and reply y or n.** Use a separate folder so the PC session's folder isn't touched:
   ```powershell
   git -C C:\dev\cyberwarden fetch origin harden-rust-python-scan
   git -C C:\dev\cyberwarden worktree add C:\dev\cyberwarden-harden harden-rust-python-scan
   cd C:\dev\cyberwarden-harden
   npm ci --ignore-scripts
   npm test
   node C:\dev\cyberwarden-harden\dist\cli.cjs scan --path C:\dev\cyberwarden-harden\desktop\src-tauri --web --packages
   ```
   If the worktree already exists, update it instead: `git -C C:\dev\cyberwarden-harden pull`.
2. **Live OSV.dev check.** The last command above should print "Package check: … package versions checked on OSV.dev". The cloud machine is not allowed to reach OSV.dev, so this has only been tested with a fake server.
3. **Startup restart test.** Install the 22 December build, disable Riot Client in the app, restart the PC, and confirm it stays off (`NEXT-STEPS.md`, "Waits on Dozen" step 1).
4. **Signing key secret, npm and licence decisions:** `NEXT-STEPS.md`, "Waits on Dozen" steps 2 to 4.

## Start here

Read `AGENTS.md` for rules and commands, then `docs/FAILURES-LOG.md` and `docs/SUCCESSES-LOG.md`. For PR #4, carry on from "Round 2 progress" above. For the Windows app, do the first task in `NEXT-STEPS.md`.
