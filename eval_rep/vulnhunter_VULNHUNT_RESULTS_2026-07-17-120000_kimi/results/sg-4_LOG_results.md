# SG-4 LOG Class Trace Results

Scope: `vulnhunter-fix/scripts/*.py` and `vulnhunter-fix/vulnhunter_fix/graph/*.py`
Entry points: individual script invocations by operator/CI runner.
Threat model: attacker controls script CLI arguments and supplied config files.

## Disposition per input

1. `anti-merge-check.py --files-grouped` — **SAFE** (#1, `type=int` with non-negative check; Python integers cannot overflow)
2. `anti-merge-check.py --files-split` — **SAFE** (#2, `type=int` with non-negative check; Python integers cannot overflow)
3. `anti-merge-check.py --test-files-grouped` — **SAFE** (#3, `type=int` with non-negative check; Python integers cannot overflow)
4. `anti-merge-check.py --test-files-split` — **SAFE** (#4, `type=int` with non-negative check; Python integers cannot overflow)
5. `build_graph.py --repo-root` — **DESIGN-INTENT** (#5, ingesting a target repository is the script's sole purpose; no separate LOG sink is reached)
6. `build_graph.py --work-dir` — **NO-MATCH** (#6)
7. `build_graph.py --findings` — **NO-MATCH** (#7)
8. `check-body-completeness.py --body` — **SAFE** (#8, used only to verify required section headings with simple anchored regexes; no attacker-controlled regex or unbounded logic sink reached)
9. `check-body-completeness.py --kind` — **NO-MATCH** (#9)
10. `check-body-completeness.py --tier` — **NO-MATCH** (#10)
11. `check-body-completeness.py --status` — **NO-MATCH** (#11)
12. `check-body-completeness.py --sweep-ran` — **NO-MATCH** (#12)
13. `check-body-completeness.py --enforce-strings` — **NO-MATCH** (#13)
14. `check-body-completeness.py --forbid-strings` — **NO-MATCH** (#14)
15. `check-committed-test-naming.py --repo-root` — **CROSS-CLASS** (#15, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/check-committed-test-naming.py:55`, INJ)
16. `check-committed-test-naming.py --base` — **CROSS-CLASS** (#16, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/check-committed-test-naming.py:55`, INJ)
17. `check-idempotency.py --body` — **SAFE** (#17, used only for simple anchored marker regex searches)
18. `check-idempotency.py --kind` — **NO-MATCH** (#18)
19. `check-scope.py --repo-root` — **CROSS-CLASS** (#19, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/check-scope.py:55`, INJ)
20. `check-scope.py --branch` — **CROSS-CLASS** (#20, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/check-scope.py:55`, INJ)
21. `check-scope.py --base-ref` — **CROSS-CLASS** (#21, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/check-scope.py:55`, INJ)
22. `check-scope.py --files-modified` — **NO-MATCH** (#22)
23. `check-scope.py --test-file` — **NO-MATCH** (#23)
24. `cluster_score.py <clusters_path>` — **NO-MATCH** (#24)
25. `compute-completeness-tier.py --diff` — **DESIGN-INTENT** (#25, reading/analyzing the supplied patch is the script's whole purpose; fixed regex patterns do not expose ReDoS)
26. `compute-completeness-tier.py --plan` — **NO-MATCH** (#26)
27. `compute-completeness-tier.py --result` — **NO-MATCH** (#27)
28. `compute-completeness-tier.py --phase` — **NO-MATCH** (#28)
29. `crypto-trust-chain-checkers.py --diff` — **DESIGN-INTENT** (#29, diff is the artifact being analyzed; fixed token regexes do not expose ReDoS)
30. `crypto-trust-chain-checkers.py --repo-root` — **NO-MATCH** (#30)
31. `crypto-trust-chain-checkers.py --emit-sidecar` — **NO-MATCH** (#31)
32. `language-detect.py <repo-root>` — **NO-MATCH** (#32)
33. `parse-tier-judgment.py --in` — **NO-MATCH** (#33)
34. `parse-tier-judgment.py --sidecar-out` — **NO-MATCH** (#34)
35. `pr-body-check.py --body` / `--body-stdin` — **NO-MATCH** (#35)
36. `prompt-lint.py --prompts-dir` — **NO-MATCH** (#36)
37. `run-gates.py --pr-body` — **CROSS-CLASS** (#37, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/run-gates.py:237`, INJ)
38. `run-gates.py --issue-body` — **CROSS-CLASS** (#38, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/run-gates.py:237`, INJ)
39. `run-gates.py --result` — **CROSS-CLASS** (#39, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/run-gates.py:237`, INJ)
40. `run-gates.py --sidecar` — **NO-MATCH** (#40, loaded and inspected; the path is not executed)
41. `run-gates.py --sidecars-dir` — **CROSS-CLASS** (#41, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/run-gates.py:237`, INJ)
42. `run-gates.py --branch` — **CROSS-CLASS** (#42, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/run-gates.py:237`, INJ)
43. `run-gates.py --default-branch` — **CROSS-CLASS** (#43, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/run-gates.py:237`, INJ)
44. `run-gates.py --repo-root` — **CROSS-CLASS** (#44, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/run-gates.py:237`, INJ)
45. `sweep-root-causes.py --repo-root` — **CROSS-CLASS** (#45, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127`, INJ)
46. `sweep-root-causes.py --results-dir` — **NO-MATCH** (#46)
47. `sweep-root-causes.py --graph` — **NO-MATCH** (#47)
48. `sweep-root-causes.py --patterns` — **CANDIDATE** (#48, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/sweep-root-causes.py:254`, CWE-400 / ReDoS)
49. `sweep-root-causes.py --out` — **NO-MATCH** (#49)
50. `sweep-root-causes.py --triage-dir` — **NO-MATCH** (#50)
51. `validate_findings_draft.py <path>` — **NO-MATCH** (#51)
52. `validate_pr_body.py <body_path>` — **NO-MATCH** (#52)
53. `validate_pr_body.py --expected-issues` — **NO-MATCH** (#53)
54. `validate-verification.py <pr_body>` — **NO-MATCH** (#54)
55. `validate-verification.py --worktree` — **NO-MATCH** (#55)
56. `validate-verification.py --sidecars-dir` — **NO-MATCH** (#56)
57. `validate-verification.py --result` — **NO-MATCH** (#57)
58. `worktree-reset.py --worktree` — **CROSS-CLASS** (#58, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/worktree-reset.py:41`, INJ)
59. `worktree-reset.py --branch-baseline` — **CROSS-CLASS** (#59, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/worktree-reset.py:41`, INJ)
60. `worktree-reset.py --vuln-id` — **NO-MATCH** (#60)
61. `worktree-reset.py --retry-number` — **SAFE** (#61, `type=int`; Python integers cannot overflow)
62. `worktree-reset.py --reason` — **NO-MATCH** (#62)
63. `worktree-reset.py --repo-work-root` — **CROSS-CLASS** (#63, `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/worktree-reset.py:135`, NAV / path traversal)
64. `parse_results.py <results_directory>` — **NO-MATCH** (#64)
65. `preflight.py` (no CLI inputs) — **NO-MATCH** (#65)

## Candidate detail

### [CAND-001] `sweep-root-causes.py --patterns` allows ReDoS via attacker-controlled regex
- **Input**: #48 — path to a sweep-patterns file passed on the CLI
- **Class**: CWE-400: Uncontrolled Resource Consumption (ReDoS)
- **Severity**: Low
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/sweep-root-causes.py:254`
- **Gate 0 (intended behavior?)**: The script is designed to load user-supplied regex patterns and scan source files, so loading a pattern file is intentional; *accepting a catastrophically backtracking pattern is not*.
- **Gate 1 (reachable?)**: Yes — `sweep-root-causes.py` is invoked directly and `pass2_pattern` always runs.
- **Gate 2a (attacker-controlled?)**: Yes — the `--patterns` argument and file content come from the operator/CI context; the threat model treats this as attacker-controlled.
- **Gate 2b (sanitization?)**: None — the strings read from the pattern file are passed straight to `re.finditer(pat, text)` without regex safety/timeout checks.
- **Gate 3 (new capability?)**: Yes — an attacker who can supply or substitute the pattern file can cause CPU exhaustion against the runner by providing a pattern with catastrophic backtracking.
- **Entry Point**: `sweep-root-causes.py`
- **Data Flow**: CLI `--patterns` → `_load_patterns()` → `patterns_by_class` → `pass2_pattern()` `for pat in patterns:` → `re.finditer(pat, text)` at line 254.
- **Root Cause**: Untrusted pattern strings are used directly as Python regular expressions without validation, compilation with a timeout, or backtracking guards.
- **Exploitability**: Practical only for an attacker who controls the `--patterns` argument or the referenced file; yields local/CI CPU denial of service.
