# Handoff: CyberWarden

Checked against the files, tests and GitHub on 2026-12-23.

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

## Start here

Read `AGENTS.md` for rules and commands, then do the first task in `NEXT-STEPS.md`.
