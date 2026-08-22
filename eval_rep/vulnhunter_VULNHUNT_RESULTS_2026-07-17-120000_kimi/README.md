# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-07-17-120000  
**Repository**: github.com/capitalone/vulnhunter  
**Audit Date**: 2026-07-17  
**Branch**: main [82153a0]  
**Model**: moonshotai/kimi-k2.7-code  
**Findings Summary**: 0 High+, 2 High, 7 Medium, 1 Low, 0 Informational  
**Total Confirmed Vulnerabilities**: 10

---

## Summary Table

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| [VULN-001](#vuln-001) | Path traversal in `publish.py` | CWE-22 | Medium | [Test](exploit_tests/test_vuln_001_publish_path_traversal.py) | Confirmed |
| [VULN-002](#vuln-002) | XSS / markup injection in clean-scan issue body | CWE-79 | Medium | [Test](exploit_tests/test_vuln_002_clean_scan_xss.py) | Confirmed |
| [VULN-003](#vuln-003) | Identity spoofing via `audit.app_id` | CWE-290 | Medium | [Test](exploit_tests/test_vuln_003_audit_app_id_spoofing.py) | Confirmed |
| [VULN-004](#vuln-004) | Identity spoofing via `audit.actor` | CWE-290 | Medium | [Test](exploit_tests/test_vuln_004_audit_actor_spoofing.py) | Confirmed |
| [VULN-005](#vuln-005) | Security-signal spoofing via `--repo-property` | CWE-290 | Medium | [Test](exploit_tests/test_vuln_005_repo_properties_shadow_fields.py) | Confirmed |
| [VULN-006](#vuln-006) | TLS trust-store replacement via `ssl_cert_path` | CWE-295 / CWE-296 | High | [Test](exploit_tests/test_vuln_006_tls_trust_store_replacement.py) | Confirmed |
| [VULN-007](#vuln-007) | Confused-deputy token leak in verify-mode GitHub client | CWE-441 | High | [Test](exploit_tests/test_vuln_007_verify_client_token_leak.py) | Confirmed |
| [VULN-008](#vuln-008) | IDOR in verify-mode named-report download | CWE-639 | Medium | [Test](exploit_tests/test_vuln_008_download_named_report_idor.py) | Confirmed |
| [VULN-009](#vuln-009) | Confused deputy via owner-only `allowed_token_path_prefixes` | CWE-441 | Medium | [Test](exploit_tests/test_vuln_009_clone_alias_token_leak.py) | Confirmed |
| [VULN-010](#vuln-010) | ReDoS in `sweep-root-causes.py` | CWE-400 | Low | [Test](exploit_tests/test_vuln_010_sweep_redos.py) | Confirmed |

---

## Detailed Findings

### VULN-001

| Field | Value |
|---|---|
| **Title** | Path traversal in `publish.py` |
| **Input** | SG-1 #1 — CLI positional repo URL (`args.targets[0]`) |
| **CWE** | CWE-22: Improper Limitation of a Pathname to a Restricted Directory |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/publish.py:331-343` |
| **Entry Point** | `python -m agent --mode=scan <repo-url>` with `--publish` / `publish.enabled=true` |
| **Data Flow** | `args.targets[0]` → `_parse_owner_repo()` → `source_owner`/`source_name` → `dest_clone / source_owner / source_name / ...` → `shutil.copytree(results_dir, target)` |
| **PoC** | [poc/VULN-001_publish_path_traversal.md](poc/VULN-001_publish_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001_publish_path_traversal.py](exploit_tests/test_vuln_001_publish_path_traversal.py) — PASS |
| **Fix** | Validate owner/repo segments as single path components; reject `.`, `..`, `/`, and path separators. Build target path with a safe join helper. |
| **Root Cause** | Path traversal via parsed `owner/repo` segments written to filesystem |
| **Status** | Confirmed |

### VULN-002

| Field | Value |
|---|---|
| **Title** | XSS / markup injection in clean-scan issue body |
| **Input** | SG-1 #1 repo URL (`repo_slug`) and SG-1 #11 `--app-id` |
| **CWE** | CWE-79: Improper Neutralization of Input During Web Page Generation |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_render.py:256` |
| **Entry Point** | `python -m agent --mode=scan ...` with `issues.notify_clean_scan=true` |
| **Data Flow** | `repo_slug` / `app_id` → `_render_clean_scan()` → literal `{REPO_SLUG}` / `{APP_ID}` replacement in `clean_scan_body.md` → unsanitized markdown |
| **PoC** | [poc/VULN-002_clean_scan_xss.md](poc/VULN-002_clean_scan_xss.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002_clean_scan_xss.py](exploit_tests/test_vuln_002_clean_scan_xss.py) — PASS |
| **Fix** | Run every attacker-influenced field through `_sanitize_for_issue_body()` before template substitution. |
| **Root Cause** | XSS/markup injection via literal `{KEY}` replacement into clean-scan markdown |
| **Status** | Confirmed |

### VULN-003

| Field | Value |
|---|---|
| **Title** | Identity spoofing via `audit.app_id` |
| **Input** | SG-1 #11 — `--app-id` / `VULNHUNT_AUDIT_APP_ID` |
| **CWE** | CWE-290: Authentication Bypass by Spoofing |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/audit.py:768` |
| **Entry Point** | Every scan/write to findings event stream |
| **Data Flow** | `config.audit.app_id` → `_common_scan_fields()` / `build_finding_event()` → copied verbatim into every findings event |
| **PoC** | [poc/VULN-003_audit_app_id_spoofing.md](poc/VULN-003_audit_app_id_spoofing.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003_audit_app_id_spoofing.py](exploit_tests/test_vuln_003_audit_app_id_spoofing.py) — PASS |
| **Fix** | Bind `app_id` to an authenticated orchestrator identity or restrict it to an operator-maintained allow-list. |
| **Root Cause** | Audit `app_id` spoofing (unverified config value emitted as authenticated identity) |
| **Status** | Confirmed |

### VULN-004

| Field | Value |
|---|---|
| **Title** | Identity spoofing via `audit.actor` |
| **Input** | SG-1 #11 — `--audit-actor` |
| **CWE** | CWE-290: Authentication Bypass by Spoofing |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/audit.py:390` |
| **Entry Point** | Every audit event write |
| **Data Flow** | `config.audit.actor` → `_common_scan_fields()` → copied verbatim into every audit event |
| **PoC** | [poc/VULN-004_audit_actor_spoofing.md](poc/VULN-004_audit_actor_spoofing.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004_audit_actor_spoofing.py](exploit_tests/test_vuln_004_audit_actor_spoofing.py) — PASS |
| **Fix** | Derive `actor` from the authenticated operator identity (SSO upn, service-account metadata, signed broker claim) or a restricted allow-list. |
| **Root Cause** | Audit `actor` spoofing (unverified config value emitted as authenticated identity) |
| **Status** | Confirmed |

### VULN-005

| Field | Value |
|---|---|
| **Title** | Security-signal spoofing via `--repo-property` |
| **Input** | SG-1 #12 — `--repo-property NAME=VALUE` |
| **CWE** | CWE-290: Authentication Bypass by Spoofing / CWE-20 |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/audit.py:794` |
| **Entry Point** | Scan mode with arbitrary `--repo-property` pairs |
| **Data Flow** | `args.repo_property` → `repo_properties` dict → `record[key] = value` in `build_finding_event()` |
| **PoC** | [poc/VULN-005_repo_properties_shadow_fields.md](poc/VULN-005_repo_properties_shadow_fields.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005_repo_properties_shadow_fields.py](exploit_tests/test_vuln_005_repo_properties_shadow_fields.py) — PASS |
| **Fix** | Maintain a reserved-key set of canonical finding fields; drop or reject any `repo_property` key that collides. |
| **Root Cause** | `repo_properties` overwriting canonical finding fields |
| **Status** | Confirmed |

### VULN-006

| Field | Value |
|---|---|
| **Title** | TLS trust-store replacement via `ssl_cert_path` |
| **Input** | SG-1 #13 `[tls].ssl_cert_path` / SG-1 #14 `VULNHUNT_TLS_SSL_CERT_PATH` |
| **CWE** | CWE-295: Improper Certificate Validation / CWE-296: Improper Following of a Certificate's Chain of Trust |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/auth.py:39-41` (`resolve_verify`) |
| **Entry Point** | Any mode that creates an `httpx` client (scan/publish/issues/verify/broker) |
| **Data Flow** | `config.tls.ssl_cert_path` → `resolve_verify()` → returned verbatim to every `httpx.Client(verify=...)` / `AsyncClient(verify=...)` call |
| **PoC** | [poc/VULN-006_tls_trust_store_replacement.md](poc/VULN-006_tls_trust_store_replacement.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006_tls_trust_store_replacement.py](exploit_tests/test_vuln_006_tls_trust_store_replacement.py) — PASS |
| **Fix** | Validate the bundle exists, is readable, and contains valid PEM CA certificates. Merge configured CAs with the system trust store unless an explicit opt-in is set. |
| **Root Cause** | Custom TLS CA bundle replaces system trust store |
| **Status** | Confirmed |

### VULN-007

| Field | Value |
|---|---|
| **Title** | Confused-deputy token leak in verify-mode GitHub client |
| **Input** | SG-2 #2 — CLI positional issue URLs |
| **CWE** | CWE-441: Unintended Proxy or Intermediary (Confused Deputy) |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/_github_verify.py:595` / `vulnhunter-agent/agent/clone.py:118` |
| **Entry Point** | `python -m agent --mode=verify <issue-url>` |
| **Data Flow** | `issue_url` → `parse_issue_url()` → `host` → `make_client(token=scan_token, ...)` → `Authorization: Bearer <token>` sent to attacker-controlled host; same host used for token-injected clone |
| **PoC** | [poc/VULN-007_verify_client_token_leak.md](poc/VULN-007_verify_client_token_leak.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007_verify_client_token_leak.py](exploit_tests/test_vuln_007_verify_client_token_leak.py) — PASS |
| **Fix** | Whitelist the GitHub host in `make_client` against `config.github.host`; do not attach the scan token if the issue URL resolves to a different host. |
| **Root Cause** | Verify-mode GitHub client sends scan token to non-configured host |
| **Status** | Confirmed |

### VULN-008

| Field | Value |
|---|---|
| **Title** | IDOR in verify-mode named-report download |
| **Input** | SG-2 #16 — issue-body `results_dir` marker |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key |
| **Severity** | Medium (downgraded from High) |
| **Location** | `vulnhunter-agent/agent/issues_remote_report.py:247` |
| **Entry Point** | `--mode=verify` downloads a named report from issue body markers |
| **Data Flow** | issue-body marker → `extract_markers().results_dir` → `owner_dir.rglob(results_dir_name)` → returns any matching directory under the parsed `owner/name` |
| **PoC** | [poc/VULN-008_download_named_report_idor.md](poc/VULN-008_download_named_report_idor.md) |
| **Exploit Test** | [exploit_tests/test_vuln_008_download_named_report_idor.py](exploit_tests/test_vuln_008_download_named_report_idor.py) — PASS |
| **Fix** | Bind the marker to the exact scan/issue provenance (owner/name/timestamp/commit path). Reject ambiguous multi-match cases instead of returning an arbitrary match. |
| **Root Cause** | IDOR in named-report download via unanchored `rglob(results_dir_name)` |
| **Status** | Confirmed (reduced scope/severity) |

### VULN-009

| Field | Value |
|---|---|
| **Title** | Confused deputy via owner-only `allowed_token_path_prefixes` |
| **Input** | SG-2 #18 — `repo_hint` extracted from issue comments |
| **CWE** | CWE-441: Unintended Proxy or Intermediary |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:149` |
| **Entry Point** | `--mode=verify` pre-flight cross-repo clone processing |
| **Data Flow** | issue comment → `extract_cross_repo_references()` → `resolve_repo_hint()` → alias/allowed-host check → `authorized_token_path_prefixes()` derives owner-only prefix → `inject_token()` attaches scan token to clone URL |
| **PoC** | [poc/VULN-009_clone_alias_token_leak.md](poc/VULN-009_clone_alias_token_leak.md) |
| **Exploit Test** | [exploit_tests/test_vuln_009_clone_alias_token_leak.py](exploit_tests/test_vuln_009_clone_alias_token_leak.py) — PASS |
| **Fix** | Derive a full `owner/repo` prefix from each alias instead of owner-only. Restrict token-bearing clones to repos explicitly named by the operator's alias configuration. |
| **Root Cause** | Confused deputy token leak via owner-only `allowed_token_path_prefixes` |
| **Status** | Confirmed |

### VULN-010

| Field | Value |
|---|---|
| **Title** | ReDoS in `sweep-root-causes.py` |
| **Input** | SG-4 `sweep-root-causes.py --patterns` file |
| **CWE** | CWE-400: Uncontrolled Resource Consumption |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/sweep-root-causes.py:254` |
| **Entry Point** | `python sweep-root-causes.py --patterns <file>` |
| **Data Flow** | `--patterns` file → `patterns_by_class` → `re.finditer(pat, text)` over repository file contents |
| **PoC** | [poc/VULN-010_sweep_redos.md](poc/VULN-010_sweep_redos.md) |
| **Exploit Test** | [exploit_tests/test_vuln_010_sweep_redos.py](exploit_tests/test_vuln_010_sweep_redos.py) — PASS |
| **Fix** | Use `re2`, run patterns in a subprocess with a strict CPU/wall-clock timeout, or add a pattern-complexity guard and cap total bytes processed. |
| **Root Cause** | User-supplied regex executed without timeout or backtracking guard |
| **Status** | Confirmed |

---

## Resolved Input Inventory

All 22 inputs from the Phase 1 inventory have a final disposition.

### SG-1 — Agent scan mode

| Input | Disposition | Notes |
|---|---|---|
| #1 repo URL | **CANDIDATE** | VULN-001 (CWE-22), VULN-002 (CWE-79) |
| #3 `--config` path | DESIGN-INTENT | Operator-controlled deployment knob |
| #4 `--model` | DESIGN-INTENT | Operational model selection |
| #5 `--clone-dir` | DESIGN-INTENT | Path intentionally scoped/config-checked |
| #7 `--scan-id` | SAFE | Opaque label only |
| #9 `--audit-events-path` | DESIGN-INTENT | Operator output path |
| #10 `--audit-findings-path` | DESIGN-INTENT | Operator output path |
| #11 `--app-id` / `--audit-actor` | **CANDIDATE** | VULN-002, VULN-003, VULN-004 |
| #12 `--repo-property` | **CANDIDATE** | VULN-005 |
| #13 TOML config values | **CANDIDATE** | VULN-006 via `[tls].ssl_cert_path` |
| #14 Environment variables | **CANDIDATE** | VULN-006 via `VULNHUNT_TLS_SSL_CERT_PATH` |
| #15 Broker token files | NO-MATCH | Operator token plumbing only |
| #8 `--issues-target-repo` | DESIGN-INTENT | Privileged CLI override; GitHub token scopes operation |
| #21 Scan-result JSON `Finding.*` fields | SAFE | Sanitized by `_sanitize_for_issue_body()` before rendering |
| #22 Clean-scan metadata | **CANDIDATE** | Same sink as VULN-002 (`repo_slug`/`app_id`) |

### SG-2 — Agent verify mode

| Input | Disposition | Notes |
|---|---|---|
| #2 issue URLs | **CANDIDATE** | VULN-007 |
| #3 `--config` path | DESIGN-INTENT | Operator-controlled |
| #4 `--model` | DESIGN-INTENT | Model selection |
| #6 `--scratch-dir` | DESIGN-INTENT | Containment-checked scratch path |
| #13 TOML config values | DESIGN-INTENT | Security policy knobs |
| #14 Environment variables | DESIGN-INTENT | Security policy knobs |
| #15 Broker token files | DESIGN-INTENT | Token plumbing |
| #16 issue body markers | **CANDIDATE** | VULN-008 |
| #17 issue comments | NO-MATCH | Cross-class resolved by INJ agent; no exploitable sink reached |
| #18 `repo_hint` | **CANDIDATE** | VULN-009 |

### SG-3 — Harness batch / benchmark

| Input | Disposition | Notes |
|---|---|---|
| #19 Batch repo list lines | DESIGN-INTENT | Cloning arbitrary URLs is the harness's intended function |
| #20 Benchmark `source_code_url` | DESIGN-INTENT | Same as #19 |

### SG-4 — Fixer helper scripts

Only script-specific CLI flags were in scope. One candidate arose:

| Input | Disposition | Notes |
|---|---|---|
| `sweep-root-causes.py --patterns` | **CANDIDATE** | VULN-010 |
| Remaining script flags | SAFE / DESIGN-INTENT / NO-MATCH | Path/enum/file inputs are operator-controlled or regex-constrained |

---

## Code Quality / Defense in Depth

These patterns were reviewed and are not exploitable under the current threat model, but would become findings if the listed conditions changed.

| Location | Pattern | Downgrade Reason | Risk if Conditions Change | Recommendation |
|---|---|---|---|---|
| `agent/issues_render.py:162-164` (`render_body`) | Attacker-influenced finding fields inserted into markdown | Mitigated by `_sanitize_for_issue_body()` (HTML + markdown link escape) | If the sanitizer is removed or bypassed for a new template field, this becomes CWE-79 | Keep sanitizer in the call path for every new field |
| `agent/issues_remote_report.py:106-137`, `209-254` | `source_owner/source_name` used in `git sparse-checkout` path | Sink is a git subprocess, not a filesystem write; git normalizes paths inside a temp workdir | If the code ever copies these strings to `Path(...)/copytree`, it becomes CWE-22 | Use the same validation helper planned for VULN-001 |
| `agent/issues_remote_report.py:140-152` (`download_latest_report`) | `rglob("*VULNHUNT_RESULTS*")` with `newest.name` selection | Pattern is a fixed constant; user cannot name an arbitrary directory | If the glob pattern becomes user-controlled, this becomes CWE-639 | Do not expose the glob pattern as CLI/config input |
| `vulnhunter-fix/scripts/heading-sync-lint.py:128` | `re.findall(r"<!--.*?-->"...)` | Constant, safe fixed regex with `re.DOTALL` | If user-supplied regex is substituted here, it becomes CWE-400 | Keep pattern hard-coded |
| Tests / fixtures (6 instances) | Hardcoded placeholder secrets | Values live exclusively in test code / PoC fixtures, never production | If copied into production config defaults, this becomes CWE-798 | Keep secrets out of production defaults |

---

## Not Found / Excluded

The following vulnerability classes were explicitly checked and either did not apply or were mitigated:

- **SQL injection**: No raw SQL sinks in production code.
- **OS command injection in agent/harness**: `subprocess.run([...])` uses fixed command lists; user input reaches URL/path arguments only, not shell strings; git itself processes the URL argument.
- **XXE / LDAP**: No XML or LDAP libraries used in production code.
- **Open redirect**: No redirect sinks in scope.
- **Prototype pollution**: Python JSON parsing does not suffer from JavaScript prototype-pollution semantics.
- **Race conditions**: Checked async dispatch patterns; no dependent synchronous operations on shared mutable state without locks or transactions.
- **Weak cryptography / extractable-key browser storage**: No crypto calls or browser storage APIs in production code.
- **Missing SameSite / security headers**: Python CLI; no HTTP route handlers audited.
- **Session-based rate-limit bypass**: No session-gated counters on unauthenticated endpoints.

---

## Sweep Verification Table

| Root Cause | Grep Pattern | Total Found | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|
| Path traversal via parsed `owner/repo` segments | `(source_owner\|source_name\|owner\|name)` in `Path(...)` / `copytree` in `*.py` | 5 | 4 | 0 | 0 |
| XSS/markup via literal `{KEY}` replacement in `issues_render.py` | `\.replace\("\{" \+ key \+ "\}", value\)` | 2 | 1 | 0 | 0 |
| Audit `app_id` spoofing | `config\.audit\.app_id` builders | 16 | 0 | 0 | 0 |
| Audit `actor` spoofing | `config\.audit\.actor` builders | 11 | 0 | 0 | 0 |
| `repo_properties` shadowing canonical fields | `record\[key\] = value` in `audit.py` | 1 | 0 | 0 | 0 |
| Custom TLS CA bundle replaces trust store | `resolve_verify\(config\.tls\)` + `ssl_cert_path` | 8 | 0 | 0 | 0 |
| Verify-mode token leak to non-configured host | `make_client\(` + `verify_ssl` | 2 | 0 | 0 | 0 |
| IDOR via unanchored `rglob(results_dir_name)` | `owner_dir\.rglob\(` | 2 | 1 | 0 | 0 |
| Owner-only `allowed_token_path_prefixes` | `authorized_token_path_prefixes\(` | 3 | 0 | 0 | 0 |
| ReDoS via user-supplied regex | `re\.finditer\(pat, text\)` | 2 | 1 | 0 | 0 |
| Hardcoded placeholder secrets in tests/fixtures | secret/token patterns | 6 | 0 | 6 | 0 |

**No remaining unaccounted instances.**

---

## Artifacts

| Path | Description |
|---|---|
| [metadata.md](metadata.md) | Scan metadata (branch, repo, mode) |
| [phase1_output.md](phase1_output.md) | Reconnaissance: input inventory, partitions, threat model |
| [phase2_candidates.md](phase2_candidates.md) | Merged Phase 2 candidate list |
| [phase2b_output.md](phase2b_output.md) | Adversarial verification verdicts |
| [phase3_output.md](phase3_output.md) | Exploit test results and fix strategies |
| [phase3d_output.md](phase3d_output.md) | Sweep verification table and per-instance triage |
| [partitions/](partitions) | Per-subgraph data files |
| [results/](results) | Trace-agent per-class results |
| [poc/](poc) | Static PoC files for each confirmed finding |
| [exploit_tests/](exploit_tests) | Executable exploit tests (all PASS) |
