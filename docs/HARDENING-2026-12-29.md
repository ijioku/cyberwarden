<!-- Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved -->

# Hardening round, 29 December 2026

Branch `harden-rust-python-scan`, made from `feat/windows-desktop-app`.

## What changed

- `scan --web` now reads Python (`.py`) and Rust (`.rs`) code, plus package lists:
  `Cargo.toml`, `Cargo.lock`, `requirements*.txt`, `requirements/*.txt`, `pyproject.toml`,
  `poetry.lock`, `uv.lock`, `Pipfile`, `Pipfile.lock` and `package-lock.json`.
- 23 new checks: 13 for Python, 8 for Rust and 2 for package lists (see below).
- The hardcoded-secret check now runs on Python and Rust files too.
- New `scan --packages`. It checks exact package versions against OSV.dev, a free public
  list of known security problems, and turns on `--web`. With no internet it prints
  "Package check skipped" and the rest of the scan still finishes.
- Comments, Python docstrings and Rust `#[cfg(test)]` modules are ignored.
- Virtual environments, `site-packages`, `target/` and Python test files are skipped.
- `tests/purple-team/` now runs as part of `npm test`. Before this round it was in no test batch.

## New checks

| Language | Checks |
|---|---|
| Python | eval/exec, pickle and other unsafe loading (dill, marshal, shelve, joblib, jsonpickle, read_pickle, torch.load, numpy allow_pickle), yaml.load, shell commands, SQL built from strings, HTTPS checks off, JWT not verified, debug mode, weak hashing and random, file paths from the request plus tar extraction, server fetching a visitor's URL (SSRF), template injection, mktemp and XML that can read files (XXE) |
| Rust | unsafe blocks (rated higher with raw memory tricks, lower with a `// SAFETY:` note), unwrap/expect on outside data, shell commands built from changing text, SQL built with `format!`, HTTPS checks off, weak hashing and predictable random, `static mut`, file paths from the request |
| Packages | extra or plain-http package indexes and `--trusted-host`; git sources without a fixed commit, and `"*"` versions |

## Test numbers (run in a Linux cloud machine, 29 Dec 2026)

- `npm test`: 2,712 passed, 0 failed. This includes 10 purple-team tests that npm test never ran before.
- New tests: 163, covering red team (attacks), blue team (clean code) and purple team
  (aliases, hidden calls, odd spacing, SQL built earlier, hostile or slow OSV answers, big files).
- `npm run typecheck` and `npm run lint`: clean.
- The OSV network call was only tested with a fake OSV server. The cloud machine is not allowed
  to reach api.osv.dev. The real call has to be tested on Dozen's PC.
- GitHub Actions were not used.

## Second review

A second Claude review found 12 problems. All are fixed and have tests:

- a test module with `"{"` could hide the rest of a Rust file
- multi-line SQL in `"""` strings was missed
- a 400 KB one-line file took 7 seconds
- OSV fix versions could be a git hash or an older version
- RustSec "unmaintained" notes were rated high
- hash-pinned requirements were skipped
- `/bin/sh` was missed
- another command's arguments were mixed in
- shell text built with `format!` earlier was rated too low
- `"...".to_string() + x` SQL was missed
- slow line numbers on files with many findings
- OSV: one finding per file, an overall time limit, and no "info" finding when offline

## Other weak spots found (not fixed in this round)

1. **CyberWarden's own app.** The new Rust check flags 3 PowerShell `-Command` calls in
   `desktop/src-tauri/src/lib.rs` (lines 244, 847, 1009). I read them: the PIDs are numbers and
   startup names refuse quotes, `$ ; | & < > %` and the backtick, so they look safe today. They
   stay "high" so any future change to those inputs gets looked at.
2. The 20 MB limit on OSV answers is checked after the answer is read, not while it downloads.
3. The MCP server's `scan_web` tool has no `packages` option yet.
4. Ruby (`.rb`) is still read only as an AI hook script, not as app code.
5. The GitHub Action with `web: "true"` now also checks Python and Rust in other people's
   repos. That is a change people will see in the public Action.
6. `package.json` still says MIT and the original author. This waits on Dozen's licence decision
   in `NEXT-STEPS.md`.
