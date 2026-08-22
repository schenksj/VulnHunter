# SG-4 NAV Trace Results

**Class group:** NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)  
**Scope:** `vulnhunter-fix/scripts/*.py`, `vulnhunter-fix/vulnhunter_fix/graph/*.py`  
**Entry points:** Individual `vulnhunter-fix/scripts/*.py` invocations by operator/CI runner.  
**Date:** 2026-07-17

## Summary

- **NAV candidates:** 0
- **NAV SAFE findings:** 0
- **DESIGN-INTENT:** 46
- **NO-MATCH:** 25
- **CROSS-CLASS:** 3 (LOG)

No NAV-class sink is reached by any attacker-controlled input within the SG-4 scope. The partition threat model explicitly treats these scripts as operator/CI-driven with no application-layer authentication, caller identity binding, or per-resource authorization. Consequently, classes that depend on an authorization boundary (IDOR, auth bypass, CSRF, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution) have no trust boundary to violate. All fail-closed gates use `argparse` required arguments or explicit missing-file/missing-input handling, so no conditional validation bypass was found.

## Per-Input Dispositions

| # | Script / input | Disposition | Notes |
|---|----------------|-------------|-------|
| 1 | `anti-merge-check.py --files-grouped` | NO-MATCH | Integer used only in arithmetic; no NAV sink. |
| 2 | `anti-merge-check.py --files-split` | NO-MATCH | Integer used only in arithmetic; no NAV sink. |
| 3 | `anti-merge-check.py --test-files-grouped` | NO-MATCH | Integer used only in arithmetic; no NAV sink. |
| 4 | `anti-merge-check.py --test-files-split` | NO-MATCH | Integer used only in arithmetic; no NAV sink. |
| 5 | `anti-merge-check.py --strict` | NO-MATCH | Boolean dispatch only; no NAV sink. |
| 6 | `build_graph.py --repo-root` | DESIGN-INTENT | Source tree chosen by operator for scanning is the script's sole purpose. |
| 7 | `build_graph.py --work-dir` | DESIGN-INTENT | Output directory chosen by operator for artifact writing. |
| 8 | `build_graph.py --findings` | DESIGN-INTENT | Pipeline artifact read to build sidecars; `vuln_id` constrained by regex before path construction. Mass-assessment gate: same-field copy to sidecar is operator-intended. |
| 9 | `check-body-completeness.py --body` | DESIGN-INTENT | PR/issue body file chosen by operator for structural checking. |
| 10 | `check-body-completeness.py --kind` | NO-MATCH | Choice enum only; no NAV sink. |
| 11 | `check-body-completeness.py --tier` | NO-MATCH | Choice enum only; no NAV sink. |
| 12 | `check-body-completeness.py --status` | NO-MATCH | String used only for required-section selection; no NAV sink. |
| 13 | `check-body-completeness.py --sweep-ran` | NO-MATCH | Choice enum only; no NAV sink. |
| 14 | `check-body-completeness.py --enforce-strings` | NO-MATCH | Literal substring checks only; no NAV sink. |
| 15 | `check-body-completeness.py --forbid-strings` | NO-MATCH | Literal substring checks only; no NAV sink. |
| 16 | `check-committed-test-naming.py --repo-root` | DESIGN-INTENT | Operator-selected repo for git scope. |
| 17 | `check-committed-test-naming.py --base` | DESIGN-INTENT | Git ref chosen by operator; leading `-` rejected by `_looks_like_ref`. |
| 18 | `check-idempotency.py --body` | DESIGN-INTENT | Body file chosen by operator for marker checks. |
| 19 | `check-idempotency.py --kind` | NO-MATCH | Choice enum only; no NAV sink. |
| 20 | `check-scope.py --repo-root` | DESIGN-INTENT | Operator-selected repo for git diff. |
| 21 | `check-scope.py --branch` | DESIGN-INTENT | Git ref passed as single argv element; leading `-` rejected. |
| 22 | `check-scope.py --base-ref` | DESIGN-INTENT | Git ref passed as single argv element; leading `-` rejected. |
| 23 | `check-scope.py --files-modified` | NO-MATCH | Used only in set comparison; no NAV sink. |
| 24 | `check-scope.py --test-file` | NO-MATCH | Used only in set comparison; no NAV sink. |
| 25 | `check-severity-mask.py <path>` | DESIGN-INTENT | File(s) chosen by operator for severity scan. |
| 26 | `cluster_score.py <clusters_path>` | DESIGN-INTENT | Operator-selected JSON file read for scoring. |
| 27 | `compute-completeness-tier.py --diff` | DESIGN-INTENT | Diff text read from file/stdin for classification. |
| 28 | `compute-completeness-tier.py --plan` | DESIGN-INTENT | JSON plan artifact read. |
| 29 | `compute-completeness-tier.py --result` | DESIGN-INTENT | JSON result artifact read; absence in plan phase fails closed (tier cannot be FULL). |
| 30 | `compute-completeness-tier.py --phase` | NO-MATCH | Choice enum only; no NAV sink. |
| 31 | `crypto-trust-chain-checkers.py --diff` | DESIGN-INTENT | Diff text read for crypto-pattern analysis. |
| 32 | `crypto-trust-chain-checkers.py --repo-root` | NO-MATCH | Currently unused; no NAV sink. |
| 33 | `crypto-trust-chain-checkers.py --emit-sidecar` | NO-MATCH | String emitted only as a JSON field value; no NAV sink. |
| 34 | `heading-sync-lint.py` | NO-MATCH | No CLI inputs; reads hard-coded repository files. |
| 35 | `language-detect.py <repo-root>` | DESIGN-INTENT | Operator-selected repo walked for language detection. |
| 36 | `parse_results.py <results_directory>` | DESIGN-INTENT | Operator-selected results directory read. |
| 37 | `parse-tier-judgment.py --in` | DESIGN-INTENT | LLM output text read for parsing. |
| 38 | `parse-tier-judgment.py --sidecar-out` | DESIGN-INTENT | Output path chosen by operator. |
| 39 | `pr-body-check.py check --body / --body-stdin` | DESIGN-INTENT | PR body text read and compared against live pytest stats. |
| 40 | `prompt-lint.py --prompts-dir` | DESIGN-INTENT | Operator-selected directory walked for lint. |
| 41 | `run-gates.py --pr-body` | DESIGN-INTENT | Body file read and passed to sub-gates. |
| 42 | `run-gates.py --issue-body` | DESIGN-INTENT | Body file read and passed to sub-gates; optional. |
| 43 | `run-gates.py --result` | DESIGN-INTENT | JSON result artifact read and used to build sub-gate args. Missing/corrupt result fails closed. |
| 44 | `run-gates.py --sidecar` | DESIGN-INTENT | JSON sidecar artifact read; absent sidecar defaults to `{}`, which is legitimate by design. |
| 45 | `run-gates.py --sidecars-dir` | DESIGN-INTENT | Directory used for sidecar lookup. |
| 46 | `run-gates.py --branch` | NO-MATCH | String forwarded to `check-scope.py` sink already traced; no NAV sink. |
| 47 | `run-gates.py --default-branch` | NO-MATCH | String forwarded to `check-committed-test-naming.py` sink already traced; no NAV sink. |
| 48 | `run-gates.py --repo-root` | NO-MATCH | Path forwarded to sub-gate sinks already traced; no NAV sink. |
| 49 | `safe-phrase-sync-lint.py` | NO-MATCH | No CLI inputs; reads hard-coded repository files. |
| 50 | `sweep-root-causes.py --repo-root` | DESIGN-INTENT | Source tree read for regex pass-2 scan. |
| 51 | `sweep-root-causes.py --results-dir` | DESIGN-INTENT | Results directory JSON files read. |
| 52 | `sweep-root-causes.py --graph` | DESIGN-INTENT | Graph JSON read. |
| 53 | `sweep-root-causes.py --patterns` | DESIGN-INTENT | Regex pattern file read; patterns are operator-supplied by design. |
| 54 | `sweep-root-causes.py --out` | DESIGN-INTENT | Output JSON path chosen by operator. |
| 55 | `sweep-root-causes.py --triage-dir` | DESIGN-INTENT | Triage sidecar directory used for lookup. |
| 56 | `validate-finding.py <path>` | DESIGN-INTENT | Operator-selected file read and schema-validated. |
| 57 | `validate-fix-plan.py <path>` | DESIGN-INTENT | Operator-selected file read and schema-validated. |
| 58 | `validate-result.py <path>` | DESIGN-INTENT | Operator-selected file read and schema-validated. |
| 59 | `validate-triage.py <path>` | DESIGN-INTENT | Operator-selected file read and schema-validated. |
| 60 | `validate-verification.py <pr_body>` | DESIGN-INTENT | Body file read; citation file paths resolved under operator-selected worktree. |
| 61 | `validate-verification.py --worktree` | DESIGN-INTENT | Base path for citation lookup chosen by operator. |
| 62 | `validate-verification.py --sidecars-dir` | DESIGN-INTENT | Sidecar directory used for lookup. |
| 63 | `validate-verification.py --result` | DESIGN-INTENT | Result JSON read for caller-coverage verification. |
| 64 | `validate_findings_draft.py <path>` | DESIGN-INTENT | Operator-selected file read and validated. |
| 65 | `validate_pr_body.py <body_path>` | DESIGN-INTENT | Body file read and checked against expected issues. |
| 66 | `validate_pr_body.py --expected-issues` | NO-MATCH | Comma-separated integers only; no NAV sink. |
| 67 | `worktree-reset.py --worktree` | DESIGN-INTENT | Operator-selected worktree; validated as linked worktree root before destructive git commands. |
| 68 | `worktree-reset.py --branch-baseline` | DESIGN-INTENT | Git ref used for reset; leading `-` rejected by `_looks_like_sha_or_ref`. |
| 69 | `worktree-reset.py --vuln-id` | CROSS-CLASS (LOG) | Value written to `retry_log.jsonl` at `worktree-reset.py:135`. |
| 70 | `worktree-reset.py --retry-number` | CROSS-CLASS (LOG) | Value written to `retry_log.jsonl` at `worktree-reset.py:135`. |
| 71 | `worktree-reset.py --reason` | CROSS-CLASS (LOG) | Value written to `retry_log.jsonl` at `worktree-reset.py:135`. |
| 72 | `worktree-reset.py --repo-work-root` | DESIGN-INTENT | Directory used for retry log path; chosen by operator. |
| 73 | `worker-preamble-sync-lint.py` | NO-MATCH | No CLI inputs; reads hard-coded repository files. |
| 74 | `preflight.py` | NO-MATCH | No CLI inputs; runs hard-coded local environment checks. |

## Mandatory gate checks performed

### Request Body Gate (CWE-915 / mass assignment)

No HTTP request-body input exists in this partition; all deserialization is of operator-supplied JSON artifacts (`result.json`, `findings.json`, `fix_plan.json`, etc.) produced by earlier VulnHunter-Fix phases. Those artifacts are consumed in their entirety according to their published schemas, and there is no multi-role actor boundary that would make field suppression meaningful. Mass assignment is therefore not applicable.

### Resource ID Gate (CWE-639 / IDOR)

No resource identifier in this scope selects records belonging to distinct principals. Identifiers such as `--branch`, `--base-ref`, `--vuln-id`, and file paths are operator-controlled labels with no authorization decision attached. There is no per-resource ownership check to perform because there is no authenticated caller and no multi-user resource model.

### Conditional Validation Bypass (CWE-306)

Absent-input analysis found no security-critical conditional blocks (authentication, authorization, session validation, CSRF check, rate limiting). All required script arguments are enforced by `argparse`; missing required inputs produce immediate parse errors or explicit fail-closed diagnostics. Optional inputs either have safe defaults or cause their dependent gates to become no-ops in a legitimate way (e.g., `run-gates.py` `--issue-body` absent means only the PR body is checked).

## Notes on other class-group sinks

- `worktree-reset.py --vuln-id`, `--retry-number`, and `--reason` are written to `retry_log.jsonl` and are therefore flagged as **CROSS-CLASS (LOG)**. They do not reach any NAV sink.
- No CSRF, IDOR, authentication/authorization, identity-spoofing, confused-deputy, security-signal-spoofing, mass-assignment, or parameter-pollution sink was identified in any script or graph module.
