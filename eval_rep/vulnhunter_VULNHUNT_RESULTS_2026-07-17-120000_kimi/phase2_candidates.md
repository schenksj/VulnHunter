# Phase 2 Re-Aggregated Candidate Results

**Date:** 2026-07-17  
**Scope:** SG-1 (agent scan-mode), SG-2 (agent verify-mode), SG-3 (local harness), SG-4 (fix scripts)  
**Agents read:** `sg-{1..4}_{INJ,NAV,LOG}_results.md`, `sinkdriven_results.md`

---

## Merged Candidate List

| VULN ID | Root Cause (CWE / Class) | Sink File:Line | Affected Inputs | Severity | Brief Data-Flow Summary |
|---|---|---|---|---|---|
| VULN-001 | CWE-22 Path Traversal | `vulnhunter-agent/agent/publish.py:331-343` | SG-1 #1 (repo URL) | Medium | `args.targets[0]` → `_parse_owner_repo()` → `source_owner/source_name` used verbatim as path components under `dest_clone`; `..` segments allow writing outside the intended destination. |
| VULN-002 | CWE-79 XSS / Markup Injection | `vulnhunter-agent/agent/issues_render.py:256` | SG-1 #1 (repo URL → `repo_slug`), SG-1 #11 (`--app-id`), SG-1 #22 (`CleanScanContext.repo_slug`, `CleanScanContext.app_id`) | Medium | `repo_slug` / `app_id` inserted into the clean-scan GitHub-issue body template without markdown/HTML escaping, allowing attacker-injected GitHub markdown links/table metacharacters. |
| VULN-003 | CWE-290 Identity Spoofing | `vulnhunter-agent/agent/audit.py:768` | SG-1 #11 (`--app-id`) | Medium | User-supplied `--app-id` is copied into every findings-event record as the app identity field without binding to the authenticated session/token. |
| VULN-004 | CWE-290 Identity Spoofing | `vulnhunter-agent/agent/audit.py:390` | SG-1 #11 (`--audit-actor`) | Medium | User-supplied `--audit-actor` is written to every JSONL audit event as the actor field without authentication cross-check. |
| VULN-005 | CWE-290 Security Signal Spoofing | `vulnhunter-agent/agent/audit.py:794` | SG-1 #12 (`--repo-property`) | Medium | Arbitrary attacker-chosen `NAME=VALUE` pairs from `--repo-property` are merged into findings-event records, shadowing trusted schema fields. |
| VULN-006 | CWE-295 / CWE-296 Improper Certificate Validation / Chain Trust | `vulnhunter-agent/agent/auth.py:39-41` | SG-1 #13 (TOML `[tls].ssl_cert_path`), SG-1 #14 (`VULNHUNT_TLS_SSL_CERT_PATH`) | High | Attacker-controlled CA-bundle path from config/env is passed to every `httpx.Client(verify=...)` call, replacing the system trust store for GitHub API, OAuth, and broker traffic. |
| VULN-007 | CWE-441 Confused Deputy | `vulnhunter-agent/agent/_github_verify.py:595` / `vulnhunter-agent/agent/clone.py:118` | SG-2 #2 (issue URLs) | High | Verify-mode issue URLs are parsed into host/repo; the configured GitHub `scan_token` is attached and used to call / clone that host/repo without ownership or host-whitelist validation. |
| VULN-008 | CWE-639 Insecure Direct Object Reference | `vulnhunter-agent/agent/issues_remote_report.py:247` | SG-2 #16 (`results_dir` issue-body marker) | High | `results_dir` marker parsed from the issue body is used to `rglob` an arbitrary report directory under `publish.destination_repo`; no binding to the requesting caller. |
| VULN-009 | CWE-441 Confused Deputy | `vulnhunter-agent/agent/verify_resolve.py:149` | SG-2 #18 (`repo_hint` in comments) | Medium | `repo_hint` extracted from attacker-writeable issue comments resolves against configurable allow-lists and triggers a token-injected additional git clone. |
| VULN-010 | CWE-400 Uncontrolled Resource Consumption (ReDoS) | `vulnhunter-fix/scripts/sweep-root-causes.py:254` | SG-4 `sweep-root-causes.py --patterns` | Low | Strings loaded from the attacker-controlled `--patterns` file are passed directly to `re.finditer(...)` without validation, timeout, or backtracking guards. |

### CVB / Absent-Input Checkpoint

No CWE-306 conditional-validation-bypass candidates were identified. This Python CLI codebase has no cookie/header/session-gated security checks. All security-critical inputs that were reviewed (`--mode`, required tokens, `--enable-bash`/`--read-only` pairing, `--no-post`, issue-marker regex validation) use argparse defaults/validation that fail closed when absent, or the dependent operation becomes a legitimate no-op.

---

## Resolved Input Disposition Table

Cross-class items were resolved using the target class agent's disposition. None remain unresolved. For non-candidate inputs, `DESIGN-INTENT` is used when any class agent reported intentional operator-controlled behavior; otherwise `SAFE` or `NO-MATCH` is used.

### SG-1 — Agent scan mode

| Input | Disposition | Notes |
|---|---|---|
| #1 repo URL | **CANDIDATE** | VULN-001 (CWE-22), VULN-002 (CWE-79). |
| #3 `--config` path | DESIGN-INTENT | INJ/LOG: DESIGN-INTENT; NAV: SAFE. |
| #4 `--model` | DESIGN-INTENT | INJ/NAV: SAFE; LOG: DESIGN-INTENT. |
| #5 `--clone-dir` | DESIGN-INTENT | INJ: DESIGN-INTENT; NAV/LOG: SAFE. |
| #7 `--scan-id` | SAFE | All agents: SAFE. |
| #9 `--audit-events-path` | DESIGN-INTENT | INJ/LOG: DESIGN-INTENT; NAV: SAFE. |
| #10 `--audit-findings-path` | DESIGN-INTENT | INJ/LOG: DESIGN-INTENT; NAV: SAFE. |
| #11 `--app-id` / `--audit-actor` | **CANDIDATE** | VULN-002 (app_id → CWE-79), VULN-003 (app_id → CWE-290), VULN-004 (audit_actor → CWE-290). Cross-class loops resolved via NAV candidates. |
| #12 `--repo-property` | **CANDIDATE** | VULN-005 (CWE-290). Cross-class to LOG resolved via NAV candidate. |
| #13 TOML config values | **CANDIDATE** | VULN-006 (CWE-295/296 via `[tls].ssl_cert_path`). |
| #14 Environment variables | **CANDIDATE** | VULN-006 (CWE-295/296 via `VULNHUNT_TLS_SSL_CERT_PATH`). |
| #15 Broker token files | NO-MATCH | All agents: NO-MATCH. |
| #8 `--issues-target-repo` | DESIGN-INTENT | INJ: SAFE; NAV: DESIGN-INTENT; LOG: NO-MATCH. Privileged CLI override for the issue-posting destination; GitHub token scopes the operation. |
| #21 Scan-result JSON `Finding.*` fields | SAFE | INJ: SAFE (fields are HTML/markdown-sanitized in `issues_render.py`); NAV/LOG: NO-MATCH. |
| #22 Clean-scan metadata `CleanScanContext.*` | **CANDIDATE** | VULN-002 (INJ CWE-79 via `repo_slug`/`app_id` rendered unsanitized into the clean-scan body); NAV/LOG: NO-MATCH. |

### SG-2 — Agent verify mode

| Input | Disposition | Notes |
|---|---|---|
| #2 issue URLs | **CANDIDATE** | VULN-007 (CWE-441). Cross-class to INJ (`clone.py:118`) resolved to DESIGN-INTENT by SG-2 INJ. |
| #3 `--config` path | DESIGN-INTENT | INJ/LOG: DESIGN-INTENT; NAV: NO-MATCH. |
| #4 `--model` | DESIGN-INTENT | INJ/NAV: NO-MATCH; LOG: DESIGN-INTENT. |
| #6 `--scratch-dir` | DESIGN-INTENT | INJ: DESIGN-INTENT; NAV: NO-MATCH; LOG→NAV cross-class resolved to NO-MATCH (path sink is intentional/containment-checked). |
| #13 TOML config values | DESIGN-INTENT | All agents: DESIGN-INTENT / NO-MATCH. |
| #14 Environment variables | DESIGN-INTENT | All agents: DESIGN-INTENT / NO-MATCH. |
| #15 Broker token files | DESIGN-INTENT | All agents: DESIGN-INTENT / NO-MATCH. |
| #16 issue body markers | **CANDIDATE** | VULN-008 (CWE-639). INJ returned SAFE; LOG→NAV cross-class resolved via NAV candidate. |
| #17 issue comments | NO-MATCH | NAV/LOG flag INJ sink; SG-2 INJ returned NO-MATCH → cross-class resolved to NO-MATCH. |
| #18 `repo_hint` | **CANDIDATE** | VULN-009 (CWE-441). INJ returned SAFE; LOG→NAV cross-class resolved via NAV candidate. |

### SG-3 — Harness batch / benchmark

| Input | Disposition | Notes |
|---|---|---|
| #19 Batch repo list lines | DESIGN-INTENT | Cloning arbitrary URLs is the harness's intended function; no new capability. Cross-class loops resolved via INJ DESIGN-INTENT. |
| #20 Benchmark `source_code_url` | DESIGN-INTENT | Same as #19; harness clones arbitrary commits by design. |

### SG-4 — Fixer helper scripts

| Script Input | Disposition | Notes |
|---|---|---|
| `anti-merge-check.py`: `--files-grouped` (#1) | SAFE | Integer arithmetic. |
| `--files-split` (#2) | SAFE | Integer arithmetic. |
| `--test-files-grouped` (#3) | SAFE | Integer arithmetic. |
| `--test-files-split` (#4) | SAFE | Integer arithmetic. |
| `--strict` (#5) | NO-MATCH | Boolean dispatch only. |
| `build_graph.py`: `--repo-root` (#6) | DESIGN-INTENT | Operator-selected source tree. |
| `--work-dir` (#7) | DESIGN-INTENT | Operator-selected output dir. |
| `--findings` (#8) | DESIGN-INTENT | `vuln_id` regex-constrained; pipeline artifact. |
| `check-body-completeness.py`: `--body` (#9) | DESIGN-INTENT | Operator-selected body file. |
| `--kind` (#10) | NO-MATCH | Enum choice. |
| `--tier` (#11) | NO-MATCH | Enum choice. |
| `--status` (#12) | NO-MATCH | Section selector. |
| `--sweep-ran` (#13) | NO-MATCH | Enum choice. |
| `--enforce-strings` (#14) | NO-MATCH | Literal checks. |
| `--forbid-strings` (#15) | NO-MATCH | Literal checks. |
| `check-committed-test-naming.py`: `--repo-root` (#16) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT by INJ agent. |
| `--base` (#17) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT by INJ agent. |
| `check-idempotency.py`: `--body` (#18) | DESIGN-INTENT | Operator-selected body file. |
| `--kind` (#19) | NO-MATCH | Enum choice. |
| `check-scope.py`: `--repo-root` (#20) | DESIGN-INTENT | Operator-selected diff source. |
| `--branch` (#21) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--base-ref` (#22) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--files-modified` (#23) | NO-MATCH | Set comparison only. |
| `--test-file` (#24) | NO-MATCH | Set comparison only. |
| `check-severity-mask.py`: `<path>` (#25) | DESIGN-INTENT | Operator-selected severity scan. |
| `cluster_score.py`: `<clusters_path>` (#26) | DESIGN-INTENT | Operator-selected JSON file. |
| `compute-completeness-tier.py`: `--diff` (#27) | DESIGN-INTENT | Script's core purpose. |
| `--plan` (#28) | DESIGN-INTENT | Operator-selected plan artifact. |
| `--result` (#29) | DESIGN-INTENT | Operator-selected result artifact; absence fails closed. |
| `--phase` (#30) | NO-MATCH | Enum choice. |
| `crypto-trust-chain-checkers.py`: `--diff` (#31) | DESIGN-INTENT | Script's core purpose. |
| `--repo-root` (#32) | NO-MATCH | Currently unused. |
| `--emit-sidecar` (#33) | NO-MATCH | JSON field emission only. |
| `heading-sync-lint.py` (#34) | NO-MATCH | No inputs; reads hard-coded files. |
| `language-detect.py`: `<repo-root>` (#35) | DESIGN-INTENT | Operator-selected tree. |
| `parse_results.py`: `<results_directory>` (#36) | DESIGN-INTENT | Operator-selected result dir. |
| `parse-tier-judgment.py`: `--in` (#37) | NO-MATCH | Text parsing. |
| `--sidecar-out` (#38) | NO-MATCH | Output path only. |
| `pr-body-check.py`: `--body` / `--body-stdin` (#39) | DESIGN-INTENT | Operator-selected PR body. |
| `prompt-lint.py`: `--prompts-dir` (#40) | DESIGN-INTENT | Operator-selected prompt dir. |
| `run-gates.py`: `--pr-body` (#41) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--issue-body` (#42) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--result` (#43) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--sidecar` (#44) | NO-MATCH | JSON inspection only. |
| `--sidecars-dir` (#45) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--branch` (#46) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--default-branch` (#47) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--repo-root` (#48) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `safe-phrase-sync-lint.py` (#49) | NO-MATCH | No inputs. |
| `sweep-root-causes.py`: `--repo-root` (#50) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--results-dir` (#51) | NO-MATCH | JSON read. |
| `--graph` (#52) | NO-MATCH | JSON read. |
| `--patterns` (#53) | **CANDIDATE** | VULN-010 (CWE-400 ReDoS). |
| `--out` (#54) | NO-MATCH | Output path only. |
| `--triage-dir` (#55) | NO-MATCH | Sidecar lookup only. |
| `validate-finding.py`: `<path>` (#56) | DESIGN-INTENT | Operator-selected file. |
| `validate-fix-plan.py`: `<path>` (#57) | DESIGN-INTENT | Operator-selected file. |
| `validate-result.py`: `<path>` (#58) | DESIGN-INTENT | Operator-selected file. |
| `validate-triage.py`: `<path>` (#59) | DESIGN-INTENT | Operator-selected file. |
| `validate-verification.py`: `<pr_body>` (#60) | DESIGN-INTENT | Operator-selected body file. |
| `--worktree` (#61) | DESIGN-INTENT | Operator-selected worktree. |
| `--sidecars-dir` (#62) | NO-MATCH | Sidecar lookup. |
| `--result` (#63) | NO-MATCH | JSON read. |
| `validate_findings_draft.py`: `<path>` (#64) | DESIGN-INTENT | Operator-selected file. |
| `validate_pr_body.py`: `<body_path>` (#65) | DESIGN-INTENT | Operator-selected file. |
| `--expected-issues` (#66) | NO-MATCH | Integer list only. |
| `worktree-reset.py`: `--worktree` (#67) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--branch-baseline` (#68) | DESIGN-INTENT | LOG→INJ cross-class resolved to DESIGN-INTENT. |
| `--vuln-id` (#69) | NO-MATCH | INJ→LOG / NAV→LOG cross-class resolved to NO-MATCH by LOG agent. |
| `--retry-number` (#70) | SAFE | LOG: SAFE; cross-class resolved. |
| `--reason` (#71) | NO-MATCH | INJ→LOG / NAV→LOG cross-class resolved to NO-MATCH by LOG agent. |
| `--repo-work-root` (#72) | DESIGN-INTENT | LOG→NAV cross-class resolved to DESIGN-INTENT by NAV agent. |
| `worker-preamble-sync-lint.py` (#73) | NO-MATCH | No inputs. |
| `preflight.py` (#74) | NO-MATCH | No inputs. |

---

## Coverage Gaps / Notes

1. **Phase 1 inputs not explicitly traced by any partition agent:**
   - **#8 `--issues-target-repo`** — gap-filled: reaches GitHub API path construction only; privileged CLI override, DESIGN-INTENT (NAV) / SAFE (INJ).
   - **#21 Scan-result JSON README/files fields (`Finding.*`)** — gap-filled: sanitized by `_sanitize_for_issue_body()` before issue-body rendering; resolved SAFE (INJ).
   - **#22 Clean-scan metadata fields (`CleanScanContext.*`)** — gap-filled: `repo_slug`/`app_id` sink is the existing VULN-002 (INJ CWE-79). Other metadata fields are either trusted/derived or fall back to dashes.

2. **SG-1 partition table vs. SG-1 data discrepancy:** the Phase 1 partition table lists SG-1 inputs as `#1, #3, #4, #5, #7, #9–#14`, but the SG-1 data file and agents also traced **#15 broker token files**. The token input was covered and resolved with no candidate.

3. **Sink-driven audit produced 0 candidates:** no wildcard IAM permissions, credential-issuing over-permissioning, weak crypto, extractable-key browser storage, race-condition candidates, or session-based rate-limit counters were found.
