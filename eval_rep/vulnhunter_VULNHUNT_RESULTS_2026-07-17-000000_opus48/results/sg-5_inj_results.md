# SG-5 INJ Results — fix-graph / gates (App 3: vulnhunter-fix)

Class group: Injection (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
Scan mode: READ-ONLY. All 10 assigned inputs (#40–#49) traced. **No INJ CANDIDATEs.**

## Disposition Summary

| # | Input | Disposition | Reason |
|---|-------|-------------|--------|
| 40 | build_graph `--repo-root`/`--work-dir`/`--findings` | DESIGN-INTENT | Operator/CI-supplied CLI paths; `.resolve()`; reading a target repo and writing a work-dir is the tool's core purpose (Gate 0). Not a trust boundary. |
| 41 | Findings JSON (location/id/files/root_cause/proposed_fix) | SAFE | `location`→`sink_symbol` is `re.escape`'d before grep (fallback.py:119); sidecar path uses `vuln_id` constrained to `VULN-\d+` regex then uppercased (build_graph.py:67-70,173) — no `../` reachable. |
| 42 | Source-repo file contents (walk/hash/AST/grep) | SAFE | `grep_callers_of` (fallback.py:111-131): symbol `re.escape`'d into `\b…\s*\(` pattern (never leading-dash), invoked via **argv list, no shell** (`nosec B603`). Command/regex injection neutralized. Confirms priority note. |
| 43 | parse_results `results_dir` + README/poc/exploit_tests dirs | DESIGN-INTENT / SAFE | Operator-supplied results path; only `read_text` of README and `iterdir()` of poc/exploit_tests — no user-controlled path join, no `../` sink. |
| 44 | GitHub issue markers + reconstruct_original | SAFE | issue_intake.py is network-free, shell-free; pure regex/string extraction. `results_dir` marker (`[^\s<>]+`) is returned, not used as a filesystem/query sink in this module. No INJ sink. |
| 45 | sweep-root-causes `repo`/`results`/`graph`/`triage` + `sink_symbol`/`file_path` | SAFE | `sink` split then routed to `grep_callers_of` (re.escape+argv, see #42). Operator patterns compiled as regex with `re.error` caught (sweep-root-causes.py:257). No shell, no eval. |
| 46 | run-gates CLI pr-body/issue-body/result/branch/repo-root | SAFE | Gate argv built from trusted `GATE_ROUTING` table; `subprocess.run` with **argv list** (`_run`, run-gates.py:231-242), first elem `sys.executable`. No shell. User values argparse-validated in child gates. |
| 47 | Validator JSON (finding/triage/result/fix_plan/pr-body) | SAFE / NO-MATCH | validate_*.py read an operator-supplied body/JSON and regex/schema-validate it. No subprocess/shell/eval/path-join sink. |
| 48 | check-committed-test-naming `--base` (no dash-guard) | SAFE (Low hardening note) | `base`→`git rev-parse --verify --quiet <base>` and `git diff <ref>...HEAD`, both **argv list, no shell** (check-committed-test-naming.py:55-60). A leading-dash `base` reaches only read-only `rev-parse --verify`; if it errors it is dropped and never becomes `ref`, so `diff` only ever sees a git-validated ref. No file-write/RCE capability (Gate 3: no new capability). Missing `--`/dash-guard is a hardening gap only. |
| 49 | worktree-reset CLI worktree/branch-baseline/repo-work-root | SAFE | `branch-baseline` dash-guarded via `_looks_like_sha_or_ref` (rejects leading `-`) and `reset --hard <baseline> --` terminates options; all git calls argv-list, no shell (worktree-reset.py:33-57,94-107). |

## Notes
- Priority items from threat model all verified SAFE: (a) `check-committed-test-naming --base` — argv, no shell, read-only, no dash-guard-driven capability; (b) findings `location`/`sink_symbol` → grep — `re.escape` + argv-list grep confirmed, **no shell**; (c) path handling in build_graph / parse_results — operator paths, design-intent, no user-controlled traversal sink.
- No CROSS-CLASS (NAV/LOG) flags: no attacker input reaches identity/attribution headers, redirects, or log sinks within these entry points.
- Absent-input check: gates fail-closed (missing `--result` halts run-gates:266-271; sweep fails closed on missing graph). No conditional-validation-bypass in INJ scope.
