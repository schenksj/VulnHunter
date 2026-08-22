# SG-4 INJ Trace Results

**Class group:** INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)  
**Scope:** `vulnhunter-fix/scripts/*.py`, `vulnhunter-fix/vulnhunter_fix/graph/*.py`  
**Date:** 2026-07-17

## Summary

- **INJ candidates:** 0
- **INJ SAFE findings:** 0
- **DESIGN-INTENT:** 63
- **NO-MATCH:** 11
- **CROSS-CLASS:** 3 (LOG)

No INJ-class sink is reached by a user-controlled value in a way that creates a new attacker capability beyond the operator/CI-runner privileges already assumed by the partition threat model.

## Per-Input Dispositions

| # | Script / input | Disposition | Notes |
|---|----------------|-------------|-------|
| 1 | `anti-merge-check.py --files-grouped` | NO-MATCH | Integer used only in arithmetic. |
| 2 | `anti-merge-check.py --files-split` | NO-MATCH | Integer used only in arithmetic. |
| 3 | `anti-merge-check.py --test-files-grouped` | NO-MATCH | Integer used only in arithmetic. |
| 4 | `anti-merge-check.py --test-files-split` | NO-MATCH | Integer used only in arithmetic. |
| 5 | `anti-merge-check.py --strict` | NO-MATCH | Boolean dispatch only. |
| 6 | `build_graph.py --repo-root` | DESIGN-INTENT | Source tree chosen by operator for scanning. |
| 7 | `build_graph.py --work-dir` | DESIGN-INTENT | Output directory chosen by operator. |
| 8 | `build_graph.py --findings` | DESIGN-INTENT | Pipeline artifact read to build sidecars; `vuln_id` constrained to `VULN-\d+` regex before path construction. |
| 9 | `check-body-completeness.py --body` | DESIGN-INTENT | PR/issue body read and structurally checked. |
| 10 | `check-body-completeness.py --kind` | NO-MATCH | Choice enum only. |
| 11 | `check-body-completeness.py --tier` | NO-MATCH | Choice enum only. |
| 12 | `check-body-completeness.py --status` | NO-MATCH | String used only for required-section selection. |
| 13 | `check-body-completeness.py --sweep-ran` | NO-MATCH | Choice enum only. |
| 14 | `check-body-completeness.py --enforce-strings` | NO-MATCH | Literal substring checks only. |
| 15 | `check-body-completeness.py --forbid-strings` | NO-MATCH | Literal substring checks only. |
| 16 | `check-committed-test-naming.py --repo-root` | DESIGN-INTENT | Operator-selected repo for git scope. |
| 17 | `check-committed-test-naming.py --base` | DESIGN-INTENT | Branch/ref passed to git; operator-controlled. |
| 18 | `check-idempotency.py --body` | DESIGN-INTENT | Body read and checked for markers. |
| 19 | `check-idempotency.py --kind` | NO-MATCH | Choice enum only. |
| 20 | `check-scope.py --repo-root` | DESIGN-INTENT | Operator-selected repo for diff. |
| 21 | `check-scope.py --branch` | DESIGN-INTENT | Git ref passed as single argv element; leading `-` rejected by `_looks_like_ref`. |
| 22 | `check-scope.py --base-ref` | DESIGN-INTENT | Git ref passed as single argv element; same validation as above. |
| 23 | `check-scope.py --files-modified` | NO-MATCH | Used only in set comparison. |
| 24 | `check-scope.py --test-file` | NO-MATCH | Used only in set comparison. |
| 25 | `check-severity-mask.py <path>` | DESIGN-INTENT | File(s) chosen by operator for severity scan. |
| 26 | `cluster_score.py <clusters_path>` | DESIGN-INTENT | Operator-selected file read for scoring. |
| 27 | `compute-completeness-tier.py --diff` | DESIGN-INTENT | Diff text read from file/stdin. |
| 28 | `compute-completeness-tier.py --plan` | DESIGN-INTENT | JSON plan read. |
| 29 | `compute-completeness-tier.py --result` | DESIGN-INTENT | JSON result read. |
| 30 | `compute-completeness-tier.py --phase` | NO-MATCH | Choice enum only. |
| 31 | `crypto-trust-chain-checkers.py --diff` | DESIGN-INTENT | Diff text read. |
| 32 | `crypto-trust-chain-checkers.py --repo-root` | NO-MATCH | Currently unused. |
| 33 | `crypto-trust-chain-checkers.py --emit-sidecar` | NO-MATCH | String emitted only as JSON field value. |
| 34 | `heading-sync-lint.py` | NO-MATCH | No CLI inputs; reads hard-coded repository files. |
| 35 | `language-detect.py <repo-root>` | DESIGN-INTENT | Operator-selected repo walked for language detection. |
| 36 | `parse_results.py <results_directory>` | DESIGN-INTENT | Operator-selected results directory read. |
| 37 | `parse-tier-judgment.py --in` | DESIGN-INTENT | LLM output text read. |
| 38 | `parse-tier-judgment.py --sidecar-out` | DESIGN-INTENT | Output path chosen by operator. |
| 39 | `pr-body-check.py check --body / --body-stdin` | DESIGN-INTENT | PR body text read and checked against live pytest stats. |
| 40 | `prompt-lint.py --prompts-dir` | DESIGN-INTENT | Operator-selected directory walked for linting. |
| 41 | `run-gates.py --pr-body` | DESIGN-INTENT | Body file read. |
| 42 | `run-gates.py --issue-body` | DESIGN-INTENT | Body file read. |
| 43 | `run-gates.py --result` | DESIGN-INTENT | JSON result read. |
| 44 | `run-gates.py --sidecar` | DESIGN-INTENT | JSON sidecar read. |
| 45 | `run-gates.py --sidecars-dir` | DESIGN-INTENT | Directory used for sidecar lookup. |
| 46 | `run-gates.py --branch` | NO-MATCH | String forwarded to `check-scope.py` sink already traced. |
| 47 | `run-gates.py --default-branch` | NO-MATCH | String forwarded to `check-committed-test-naming.py` sink already traced. |
| 48 | `run-gates.py --repo-root` | NO-MATCH | Path forwarded to sub-gate sinks already traced. |
| 49 | `safe-phrase-sync-lint.py` | NO-MATCH | No CLI inputs; reads hard-coded repository files. |
| 50 | `sweep-root-causes.py --repo-root` | DESIGN-INTENT | Source tree read for regex pass-2 scan. |
| 51 | `sweep-root-causes.py --results-dir` | DESIGN-INTENT | Results directory JSON files read. |
| 52 | `sweep-root-causes.py --graph` | DESIGN-INTENT | Graph JSON read. |
| 53 | `sweep-root-causes.py --patterns` | DESIGN-INTENT | Regex pattern file read. |
| 54 | `sweep-root-causes.py --out` | DESIGN-INTENT | Output JSON path chosen by operator. |
| 55 | `sweep-root-causes.py --triage-dir` | DESIGN-INTENT | Triage sidecar directory used for lookup. |
| 56 | `validate-finding.py <path>` | DESIGN-INTENT | Operator-selected file read and validated. |
| 57 | `validate-fix-plan.py <path>` | DESIGN-INTENT | Operator-selected file read and validated. |
| 58 | `validate-result.py <path>` | DESIGN-INTENT | Operator-selected file read and validated. |
| 59 | `validate-triage.py <path>` | DESIGN-INTENT | Operator-selected file read and validated. |
| 60 | `validate-verification.py <pr_body>` | DESIGN-INTENT | Body read; citation file paths resolved under operator-selected worktree. |
| 61 | `validate-verification.py --worktree` | DESIGN-INTENT | Base path for citation lookup. |
| 62 | `validate-verification.py --sidecars-dir` | DESIGN-INTENT | Sidecar directory used for lookup. |
| 63 | `validate-verification.py --result` | DESIGN-INTENT | Result JSON read. |
| 64 | `validate_findings_draft.py <path>` | DESIGN-INTENT | Operator-selected file read and validated. |
| 65 | `validate_pr_body.py <body_path>` | DESIGN-INTENT | Body file read and checked. |
| 66 | `validate_pr_body.py --expected-issues` | NO-MATCH | Comma-separated integers only. |
| 67 | `worktree-reset.py --worktree` | DESIGN-INTENT | Operator-selected worktree; validated as linked worktree root. |
| 68 | `worktree-reset.py --branch-baseline` | DESIGN-INTENT | Git ref used for reset; leading `-` rejected by `_looks_like_sha_or_ref`. |
| 69 | `worktree-reset.py --vuln-id` | CROSS-CLASS (LOG) | Value written to `retry_log.jsonl` at `worktree-reset.py:135`. |
| 70 | `worktree-reset.py --retry-number` | CROSS-CLASS (LOG) | Value written to `retry_log.jsonl` at `worktree-reset.py:135`. |
| 71 | `worktree-reset.py --reason` | CROSS-CLASS (LOG) | Value written to `retry_log.jsonl` at `worktree-reset.py:135`. |
| 72 | `worktree-reset.py --repo-work-root` | DESIGN-INTENT | Directory used for retry log path. |
| 73 | `worker-preamble-sync-lint.py` | NO-MATCH | No CLI inputs; reads hard-coded repository files. |
| 74 | `preflight.py` | NO-MATCH | No CLI inputs; runs hard-coded local checks. |

## Gate-level notes on the closest INJ-like flows

### Command / argument-injection surfaces

- `check-scope.py:55` uses `subprocess.run` with a git argv list; `--branch` and `--base-ref` are interpolated into one argv element (`"{base_ref}...{args.branch}"`). `_looks_like_ref` rejects values starting with `-`; the remaining values are passed as a single git refspec operand, so no command or shell metacharacters are interpreted.
- `check-committed-test-naming.py:55/76/80/100/117` passes `--base` and `--repo-root` to git as discrete argv elements. `--repo-root` is a filesystem path; `--base` is used as a ref candidate. No shell is invoked and no option-injection path reaches execution of a different command.
- `worktree-reset.py:41/107/117` passes `--worktree` and `--branch-baseline` to git. `--branch-baseline` is validated against `_looks_like_sha_or_ref` (rejects leading `-`). `--worktree` is forced to be the root of a linked worktree before any destructive git command runs.
- `vulnhunter_fix/graph/fallback.py:127` runs `grep -E <pattern> <root>`. The pattern is built with `re.escape(symbol_name)`, which escapes a leading `-` to `\-`, so the resulting argv element cannot be parsed as a `grep` option. `root_abs` is a resolved absolute path and is always the trailing operand.

### Path-traversal surfaces

Many scripts read or write files at paths supplied by the operator (`--repo-root`, `--work-dir`, `--body`, `--findings`, etc.). These are feature parameters: the tool's purpose is to inspect or mutate the file(s) the operator names. None are constrained to a specific directory because the threat model grants the operator/CI runner shell-level file access and repo selection.

The only place where a path from file *content* rather than a CLI argument reaches a file-open is `validate-verification.py:99-106`, where parenthesized `file:line` citations from the PR body are resolved as `worktree / file`. Neither absolute paths nor `..` sequences are normalized or rejected, so a malicious PR body could reference files outside the worktree. Under the partition threat model, however, the same operator/CI runner can already read arbitrary files via the shell, so this does not grant a new capability; this routes the finding to the INJ class but is eliminated by Gate 3.

### Conditional-validation bypass (absent-input) check

No security-critical conditional block (authentication, authorization, session validation, CSRF check, rate limiting) was found in the scope. All gates fail on parse errors, missing required arguments, or missing files, so absent inputs either cause immediate script errors or are handled by argparse defaults and do not create a fail-open path.
