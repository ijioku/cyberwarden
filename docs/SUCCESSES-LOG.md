<!-- Copyright 2026 Amarachukwu Chikwekwem, All Rights Reserved -->

# Successes log

Read this together with `docs/FAILURES-LOG.md` before every work round. Failures say what to avoid. This file says what worked, **why** it worked and **how**, so the next round can do more of it. The round table at the bottom tracks success and failure rates over time.

## What worked and why

| Round | What worked | How it worked | Why it worked | Keep doing |
|---|---|---|---|---|
| 2026-12-29 | Purple team tests found real gaps | Each check got harder versions of the same attack: aliases (`import pickle as pk`), hidden calls (`getattr(__builtins__, "eval")`), odd spacing, and SQL built on an earlier line. | Attackers and sloppy code rarely use the textbook form. Testing only the textbook form gives false confidence. | Write at least one purple case for every new check. |
| 2026-12-29 | Blue team tests kept false alarms at 0 | Every check also got normal safe code that looks similar: `model.eval()`, md5 for file checksums, parameterised SQL, `yaml.safe_load`. | A scanner that cries wolf gets ignored, so safe look-alikes were tested on purpose. | Pair every red case with a safe look-alike. |
| 2026-12-29 | The second review caught 12 problems | A separate Claude reviewer ran its own attack samples, timed 400 KB files and sent hostile OSV answers. | A second reader tries inputs the author didn't think of. | Run the review before opening the PR, and turn each finding into a test. |
| 2026-12-29 | The package check never breaks the scan | Every network call has a time limit. A bad, slow or missing answer means "skipped", never "all clean". | Treating "no answer" as "safe" would hide real problems. | Any network feature must work offline and say clearly when it skipped. |
| 2026-12-29 | Comment masking stopped false alarms in comments and tests | Comments, docstrings and Rust `#[cfg(test)]` code are replaced with spaces of the same length before checking. | Same length means line numbers stay right while dead text can't trigger a check. | Reuse `src/rules/lang-source.ts` for any new language. |
| 2026-12-29 | Dogfooding found real things to check | The new Rust checks were run on CyberWarden's own Windows app and flagged 3 PowerShell calls. Reading them showed the inputs are already validated. | Running the tool on real code shows whether its alerts are useful or noise. | Scan CyberWarden's own code every round. |
| 2026-12-31 | Measuring before and after | The heredoc speed problem was timed before (8.7 s and 11.4 s) and after (71 ms and 63 ms), and kept because nothing else got slower: a normal 400 KB Rails file takes 128 ms. | A change is only an improvement if a number shows it. | Time any speed fix before and after, and put both numbers in the commit. |
| 2026-12-31 | Opt-in for the public Action | A new `web-more-languages` input. The reviewer scanned one mixed folder with the old branch and the new one: the same 19 findings, none missing and none added. | People using the Action never asked for new findings, so they shouldn't get them by surprise. | Make new checks opt-in for tools other people already rely on, and prove nothing changed for them. |
| 2026-12-31 | The checklist handoff | Done, started, to do and waits-on-Dozen items at the top of HANDOFF.md, with commits and test results. | Another AI can see what's finished and won't redo it. | Mark [~] before coding and [x] in the same commit as the work. |
| 2026-11-29 | The Windows CI fix stayed fixed | `.gitattributes` forces `\n` line endings, and the tests accept both. | The cause was fixed (line endings), not just the one test. | Fix the root cause, then add a test for it. |
| 2026-12-22 | Startup items are switched off with Task Manager's own flag | It writes the StartupApproved flag instead of deleting the entry, and the Rust tests check the exact command. | The Windows mechanism apps can't undo by themselves is the one Task Manager uses. A restart test on a real PC is still missing. | Copy how Windows itself does it when possible. |

## Rate per round

**Attack catch rate** = attacks caught ÷ attack tests (red + purple). **False alarm rate** = safe samples flagged ÷ blue tests.

| Round | Tests passed / failed | Attacks caught / missed | False alarms | Notes |
|---|---|---|---|---|
| 2026-12-23 | 2,482 passed / 0 failed (54 skipped) | Attack sample check: 100% detected (how many samples isn't recorded) | Not recorded | Python and Rust weren't checked at all, so the 100% only covered JS/TS. |
| 2026-12-29, before review | 2,689 passed / 0 failed | Our own tests: 77/77 caught (29 Python red, 20 Python purple, 17 Rust red, 11 Rust purple). The reviewer's new samples: 6 missed, 1 rated too low. | 0 of 43 own safe samples, but the reviewer found 2 false alarms | All green looked done, but the reviewer still found 12 problems. Passing your own tests isn't enough. |
| 2026-12-29, after review | 2,712 passed / 0 failed (purple-team folder now included) | 88/88 caught (the 77 above plus 11 review samples) | 0 of 45 safe samples (27 Python, 16 Rust, plus the 2 review false alarms, now fixed) | The real OSV call is not tested yet (cloud blocked). Windows and Mac aren't tested yet. |
| 2026-12-30, Ruby before review | 2,809 passed / 0 failed | Our own Ruby tests: 43/43 caught (27 red, 16 purple). The reviewer's new samples: 15 missed. | 0 of 23 own safe samples, but the reviewer found 2 false alarms | The first version again covered only textbook forms, the same lesson as round 1. |
| 2026-12-31, after review | 2,831 passed / 0 failed (mcp and gate folders now included) | Ruby 58/58 (27 red, 16 purple, 15 review). Round 1's 88/88 still pass. | 0 of 27 Ruby safe samples, 0 of 45 Python/Rust | Worst-case Ruby file: 11.4 s → 63 ms. The public Action gives the same 19 findings as before on a mixed test folder. |

## Check before each PR: is every test folder really run?

```bash
for d in tests/*/; do d=${d#tests/}; d=${d%/}; grep -q "tests/$d/" scripts/test-batch.mjs || echo "NOT RUN: $d"; done
```

It should print nothing. It found `mcp` and `gate` in round 2.

## Rule for every round

Keep a change only if the attack catch rate goes up or stays at 100%, the false alarm rate doesn't go up, and no test that passed before now fails. If a change makes any of these worse, fix it or undo it before the PR. Add a row to the table above at the end of every round, with real numbers only.
