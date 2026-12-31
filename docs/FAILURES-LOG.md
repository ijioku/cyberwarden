<!-- Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved -->

# Failures log

Read this and `docs/SUCCESSES-LOG.md` before every work round. This is how the build learns. Each entry says **how** it failed (what actually went wrong, step by step), **why** it failed (the root cause), the fix, and the test that now guards it. Add a new entry whenever something fails.

"Missing" means no record was found in git, notes or CI logs, so the detail is unknown.

## Scanner

| Date | What failed | How it failed | Why it failed | Fix | Test added |
|---|---|---|---|---|---|
| 2026-11-23 to 2026-12-28 | `--web` read only JavaScript/TypeScript. Python (except AI hook scripts), Rust and package lists were never checked. | The file finder dropped `.py`, `.rs` and lock files without a warning, so a Python app looked clean. | The scan was built for JS/TS web apps, and no test checked which file types it really read. | 13 Python, 8 Rust and 2 package-list checks, plus `scan --packages` (PR #4) | `tests/rules/python-rust.test.ts`, `tests/scanner/web-discovery-langs.test.ts` |
| until 2026-12-29 | `tests/purple-team/` never ran in `npm test`. | `npm test` showed all green while 10 tests were skipped silently. | `scripts/test-batch.mjs` lists folders by hand, and nobody compared its list with the test folders. | Added to the misc batch (PR #4) | The 10 purple-team tests now run every time. Lesson: after adding a test folder, check that `npm test` really runs it. |
| 2026-11-24 to 2026-11-29 | Tests failed on GitHub's Windows machine. | Text compares failed because each line ended in an extra `\r`. | Windows line endings (`\r\n`) and tests written only on Linux. | 363b0a5, e24460b, 11449b6, plus `.gitattributes` | `tests/action.test.ts` now accepts both |

## PR #4 review findings (2026-12-29)

All fixed in commit 5910c8a, with tests in `tests/rules/python-rust.test.ts` and `tests/supply-chain/osv.test.ts`.

| What failed (how) | Why it failed | Fix |
|---|---|---|
| A Rust test module with `"{"` or `'{'` hid the rest of the file. | Brace matching counted braces inside strings. | Strings and char literals are skipped. A module that never closes hides nothing. |
| A Rust test module with an extra `#[allow]` line wasn't ignored. | The header pattern allowed no other attributes. | Extra attributes are allowed. |
| Multi-line SQL in `"""` strings inside a call was missed. | It was mistaken for a docstring. | A string counts as a docstring only outside brackets and alone on its line. |
| SQL joined in brackets, like `("SELECT " f"{x}")`, was missed. | Only one line was read. | The whole bracketed value is read. |
| A 400 KB one-line file took 7 seconds. | The masking was O(n²). | The line check only runs for triple quotes, and line numbers use a cached table. |
| Many findings in one file were slow. | Line numbers were counted from the start each time. | Binary search in a line table. |
| The OSV fix version could be a git hash or an older version. | It took the first `fixed` event of any range. | Only ECOSYSTEM/SEMVER ranges, nearest version above the one in use. |
| RustSec "unmaintained" notes were rated high. | Unknown levels defaulted to high. | Informational is low, CVSS is read, unknown is medium. |
| Hash-pinned requirements were skipped. | `--hash` continuation lines broke the pattern. | Lines are joined and hashes stripped first. |
| `/bin/sh` wasn't seen as a shell, and the next command's arguments were mixed in. | The pattern took bare names only, and the read window was too wide. | Full paths are allowed, and the window stops at the next `Command::new`. |
| Shell text built with `format!` earlier was rated high, not critical. | Variables weren't traced. | `let x = format!` is traced. |
| `"SELECT ...".to_string() + x` SQL was missed. | Only `format!` was traced. | Joining is traced too. |
| The package check: one finding for two lock files, no total time limit, and an info finding when offline. | Design gaps. | Each file gets its own finding, a 45 s limit on detail downloads, and a message only when offline. |

## Round 2 (2026-12-30 to 31): Ruby, MCP, GitHub Action

All fixed in commit d91b4db, with tests in `tests/rules/ruby.test.ts` and `tests/mcp/server-packages.test.ts`.

| What failed (how) | Why it failed | Fix |
|---|---|---|
| A file full of unclosed heredocs took 8.7 s (SQL check) and 11.4 s (shell check). | Each call copied and searched the rest of the file again (O(n²)). | Heredocs are read once per file into a table. Now 71 ms and 63 ms. |
| `/#/`, `%r{#}` or `?#` before bad code hid that code from every check. | The masker didn't know regex literals or `?x` characters, so it took `#` as a comment. | Regex literals, `%r` and `?x` are read like strings. |
| `/'/` turned a comment after it into "code" (a false alarm). | Same cause: the `'` looked like a string start. | Same fix. |
| 15 common Rails attacks were missed: array-form SQL, `render inline:`/`file:`, `const_get`, `URI.open`/`Net::HTTP` to a visitor's address, `system("sh","-c",x)`, `ssl: { verify: false }`, interpolated `redirect_to`, `redirect_back`, `Arel.sql`. | The first version only covered the textbook forms. | Each one added, plus a new SSRF rule (12th Ruby rule). |
| `"#{h(x)}".html_safe` was flagged as XSS. | Escaped values weren't recognised. | Values wrapped in `h()`, `sanitize()` and similar are skipped. |
| `system "echo #{Rails.env}"` was rated critical. | Any built command was treated as visitor input. | Critical only with request values, high otherwise. |
| The MCP server crashed on a line that was just `null`. | The error handler read `.id` from null. | Non-object lines get an "invalid request" answer. |
| `list<<item` was read as a heredoc, `__END__` data was scanned, and a Gemfile `source` line with a comment was missed. | Pattern gaps. | `<<` only counts after a space, bracket, comma or `=`; `__END__` ends the scan; comments are allowed. |
| tests/mcp and tests/gate never ran in `npm test`. | They were missing from `scripts/test-batch.mjs`, the same cause as the purple-team folder in round 1. | Added. A one-line check now lists any test folder that isn't in a batch (see `docs/SUCCESSES-LOG.md`). |

**Known gaps, not fixed:**
- A value set on one line and used on the next (`t = params[:type]` then `t.constantize`) isn't followed.
- `"#{h["}"]}"` can confuse the masker.
- `.erb` templates aren't read.
- The Action's `web-more-languages` only accepts lower-case `true`.
- Private gem names in a Gemfile.lock are sent to OSV.dev with `--packages`.

## Desktop app and CI

| Date | What failed (how) | Why it failed | Fix | Test added |
|---|---|---|---|---|
| 2026-12-22 | Startup items came back on after a restart (for example Riot Client). | The original method didn't use Task Manager's StartupApproved flag (details missing). | 64a6fc2 uses the StartupApproved flag | Rust unit tests check the commands. **Not confirmed on a real PC after a restart:** that's Dozen's smoke test. |
| missing | `.github/workflows/desktop-build.yml` line 65 is rejected by GitHub ("Unrecognized named-value: 'secrets'"). | `secrets` can't be used in that `if:`. | Not fixed yet (`NEXT-STEPS.md` step 1) | None yet |
| missing | PR #1 CI failed on macOS. | GitHub had no Mac machine free. | Re-run needed | None |
| 2026-12 (exact dates missing) | GitHub Actions runs are blocked by billing. | Account billing limit. | Tests are run locally or in a cloud machine and reported as such. | None |
| 2026-12-22 | The 22 Dec installer was built, but nobody ran it. | No record of a test run. | Waits on Dozen's smoke test | None |
| missing | README said 274 checks when the real number was 285. | Counts are updated by hand. | Not fixed yet | None. Idea: a test that compares the README count with the rule list. |

## Patterns behind these failures

- **The code was never checked against what it claimed.** The scan "checked web apps" but nobody listed the file types it read, and `npm test` was "all tests" without the purple-team folder. Next time, write a test that checks the claim itself, such as which file types are read or which folders run.
- **Edge cases were only found by a second reader.** All 12 review findings were inputs the first author didn't try. Next time, run the second review before the PR, not after.
- **Platform gaps.** Windows line endings, a busy Mac runner and blocked CI. Next time, test on all three systems before calling it done.
- **The same mistake twice.** Test folders were left out of `npm test` in round 1 (purple-team) and again found in round 2 (mcp, gate). Next time, run the folder check below before each PR.

## Records not found

- No reverted commits were found in the last 257 commits of `feat/windows-desktop-app`.
- No CI failure logs were read. GitHub Actions history wasn't checked in this round.
- Older fixes before 2026-11-23 come from the original AgentShield project and aren't listed here.
