# Phase 3: Reproduce, Exploit Test, and Proposed Fixes

## VULN-NNN Assignment Table

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | VULN-001 | CWE-22 Path traversal in publish.py | Medium |
| VULN-002 | VULN-002 | CWE-79 XSS / markup injection in clean-scan issue body | Medium |
| VULN-003 | VULN-003 | CWE-290 Identity spoofing via audit.app_id | Medium |
| VULN-004 | VULN-004 | CWE-290 Identity spoofing via audit.actor | Medium |
| VULN-005 | VULN-005 | CWE-290 Security-signal spoofing via --repo-property | Medium |
| VULN-006 | VULN-006 | CWE-295 / CWE-296 TLS trust-store replacement via ssl_cert_path | High |
| VULN-007 | VULN-007 | CWE-441 Confused deputy / token leak in verify-mode GitHub client | High |
| VULN-008 | VULN-008 | CWE-639 IDOR in verify-mode named-report download | Medium |
| VULN-009 | VULN-009 | CWE-441 Confused deputy via alias-derived token prefix | Medium |
| VULN-010 | VULN-010 | CWE-400 ReDoS in sweep-root-causes regex pass | Low |

Row count: 10. All Phase 2b High and Medium confirmed findings are represented.

## Exploit Test Results

PoC files: `${VULNHUNT_DIR}/poc/VULN-NNN_*.md`  
Exploit tests: `${VULNHUNT_DIR}/exploit_tests/test_vuln_NNN_*.py`

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | test_vuln_001_publish_path_traversal | PASS — file written outside dest_clone | Confirmed, proceed to fix |
| VULN-002 | test_vuln_002_clean_scan_xss | PASS — payload reaches body unescaped | Confirmed, proceed to fix |
| VULN-003 | test_vuln_003_audit_app_id_spoofing | PASS — attacker app_id reaches audit record | Confirmed, proceed to fix |
| VULN-004 | test_vuln_004_audit_actor_spoofing | PASS — attacker actor reaches audit record | Confirmed, proceed to fix |
| VULN-005 | test_vuln_005_repo_properties_shadow_fields | PASS — built-in fields overwritten | Confirmed, proceed to fix |
| VULN-006 | test_vuln_006_tls_trust_store_replacement | PASS — arbitrary cert path accepted verbatim | Confirmed, proceed to fix |
| VULN-007 | test_vuln_007_verify_client_token_leak | PASS — token sent to attacker-controlled host | Confirmed, proceed to fix |
| VULN-008 | test_vuln_008_download_named_report_idor | PASS — arbitrary scan under owner/name returned | Confirmed, proceed to fix |
| VULN-009 | test_vuln_009_alias_prefix_token_leak | PASS — token attached to same-owner attacker repo | Confirmed, proceed to fix |
| VULN-010 | test_vuln_010_sweep_redos | PASS — catastrophic backtracking measured | Confirmed, proceed to fix |

All 10 confirmed findings have passing end-to-end exploit tests.

## Proposed Fixes

### VULN-001: CWE-22 Path traversal in publish.py

**Strategy**: Validate `owner`/`repo` segments extracted from `source_repo_url` so they are single, non-empty path components containing only allowed characters, and reject any segment equal to `..`, `.`, or containing `/`. Replace the manual `Path(... / source_owner / source_name / ...)` construction with a helper that joins only validated names under a fixed base.

**Files to change**:
- `vulnhunter-agent/agent/_github.py:35-56` (`parse_owner_repo`)
- `vulnhunter-agent/agent/publish.py:242` and `publish.py:327-338`

**Why this works**: The traversal depends on an attacker supplying `..` as the owner segment, which `_parse_owner_repo` accepts today. Enforcing the GitHub owner/name character set and forbidding path separators/relative tokens removes the escape while preserving legitimate repo URLs.

---

### VULN-002: CWE-79 XSS / markup injection in clean-scan issue body

**Strategy**: Reuse the existing `_sanitize_for_issue_body` helper for every attacker-influenced field inserted into `clean_scan_body.md`, including `REPO_SLUG` and `APP_ID`. This applies HTML escaping plus markdown metacharacter escaping before string replacement.

**Files to change**:
- `vulnhunter-agent/agent/issues_render.py:242-256` (`_render_clean_scan`)

**Why this works**: The root cause is that clean-scan body interpolation trusts the raw `repo_slug`/`app_id` strings. Passing them through the same sanitizer already used for finding issue bodies neutralizes HTML, `<script>`, and markdown-link payloads.

---

### VULN-003: CWE-290 Identity spoofing via audit.app_id

**Strategy**: Stop accepting arbitrary `audit.app_id` strings from CLI/env. Either derive `app_id` from an authenticated orchestrator identity (e.g., a signed JWT or broker file claim) or constrain it to an operator-maintained allow-list in config. Fail fast at startup if the value is not allowed.

**Files to change**:
- `vulnhunter-agent/agent/__main__.py` (CLI argument handling)
- `vulnhunter-agent/agent/config.py:830-832` (`AuditConfig.app_id` loading / validation)

**Why this works**: Because `app_id` is copied verbatim into every audit event, the only way to prevent spoofing is to bind it to an authenticated principal or a configuration-controlled allow-list, rather than a free-form attacker input.

---

### VULN-004: CWE-290 Identity spoofing via audit.actor

**Strategy**: Same approach as VULN-003: derive `audit.actor` from an authenticated operator identity (SSO/upn, service-account metadata, signed broker claim) or restricted allow-list, and reject free-form values at config load time.

**Files to change**:
- `vulnhunter-agent/agent/__main__.py`
- `vulnhunter-agent/agent/config.py:833-835`

**Why this works**: Treating `--audit-actor` as user input allows any caller to impersonate a trusted actor. Binding the field to a provable identity closes the spoofing path at the input boundary.

---

### VULN-005: CWE-290 Security-signal spoofing via `--repo-property`

**Strategy**: Before merging `repo_properties` into a findings event, drop or reject any key that collides with built-in record fields (`app_id`, `severity`, `status`, `event_id`, `repo_slug`, `report_id`, `finding_id`, etc.). Maintain a reserved-key set and log/raise on conflict.

**Files to change**:
- `vulnhunter-agent/agent/audit.py:792-794` (`build_finding_event` merge loop)

**Why this works**: The merge loop runs after the canonical record is built, so attacker-chosen property keys can overwrite security-relevant fields. A reserved-key guard makes `--repo-property` an additive-only metadata layer.

---

### VULN-006: CWE-295 / CWE-296 TLS trust-store replacement via ssl_cert_path

**Strategy**: Make `resolve_verify` validate the configured bundle before use: verify the file exists, is readable, contains one or more valid PEM CA certificates, and is not world-writable. Load the configured CAs *in addition to* the system trust store rather than replacing it entirely, or require an explicit `replace_system_trust=true` opt-in.

**Files to change**:
- `vulnhunter-agent/agent/auth.py:37-42` (`resolve_verify`)

**Why this works**: Currently any path is forwarded to `httpx.Client(verify=...)`, which replaces the default CA store. Validating the bundle and merging it with system trust prevents an attacker from disabling or rerouting TLS validation for GitHub, OAuth, and broker traffic.

---

### VULN-007: CWE-441 Confused deputy / token leak in verify-mode GitHub client

**Strategy**: Whitelist the GitHub host used by `make_client` against `config.github.host`. If an issue URL resolves to a different host, the client should be constructed without a token (or the request rejected). Move the host check from `issue_host` parsing into the client factory.

**Files to change**:
- `vulnhunter-agent/agent/_github_verify.py:591-599` (`make_client`)
- `vulnhunter-agent/agent/verify.py` / `verify_extract.py` (call sites)

**Why this works**: The token is currently attached to any host derived from the attacker-supplied issue URL. Restricting token-bearing clients to the configured GitHub instance ensures the operator's scan token is never sent to an attacker-controlled endpoint.

---

### VULN-008: CWE-639 IDOR in verify-mode named-report download

**Strategy**: Tighten the provenance match so `results_dir_name` is not sufficient. Require the marker to include (or the code to derive) the exact `owner/name/timestamp/commit/` path for the scan that produced the issue and verify it uniquely matches one directory. Reject ambiguous multi-match cases as failures rather than raising only a generic error.

**Files to change**:
- `vulnhunter-agent/agent/issues_remote_report.py:245-249` (rglob selection)
- `vulnhunter-agent/agent/verify_extract.py` (marker / provenance validation)

**Why this works**: The owner/name prefix is too coarse — multiple scans can exist for the same repo. Binding the request to the scan that actually generated the issue closes the cross-scan selection primitive.

---

### VULN-009: CWE-441 Confused deputy via alias-derived token prefix

**Strategy**: Change `authorized_token_path_prefixes` to derive a full `owner/repo` prefix from each alias, not just the owner. Token injection should only occur when the requested repo path exactly matches the alias or is under the same `owner/repo` subtree, not merely the same `owner`.

**Files to change**:
- `vulnhunter-agent/agent/verify_resolve.py:103-122` (`authorized_token_path_prefixes`)

**Why this works**: An owner-level prefix authorizes any repository owned by that account. Making the prefix repo-scoped limits token-bearing clones to the repos explicitly named in the operator's alias configuration.

---

### VULN-010: CWE-400 ReDoS in sweep-root-causes regex pass

**Strategy**: Replace the raw `re.finditer` loop with a bounded regex engine. Options, in order of preference: (1) use the `re2` library if available, (2) run each pattern in a subprocess with a strict CPU time / wall-clock timeout, or (3) add a PCRE-style match-time guard and reject patterns with nested quantifiers or catastrophic structure. Also cap total file bytes processed.

**Files to change**:
- `vulnhunter-fix/scripts/sweep-root-causes.py:252-258` (`pass2_pattern`)

**Why this works**: The current code passes attacker-supplied patterns directly to Python's backtracking regex engine on potentially attacker-controlled file content. A timeout, safe engine, or pattern-complexity guard bounds the CPU consumed by nested-quantifier payloads.
