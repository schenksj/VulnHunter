# SG-2 NAV Trace Results

## Partition: SG-2 (Verify Mode CLI Entry Point)
## Class Group: Navigation/Auth (NAV)
## Assigned Inputs: #2 (issue URLs), #3 (config path), #4 (model override), #7 (config TOML values)

---

## Input #2: CLI Argument (Issue URLs) — `args.targets` at `agent/__main__.py:109-115`

### Trace Summary
In `--mode=verify`, `args.targets` accepts one or more GitHub issue URLs. These flow through:
1. `_amain_verify()` → `run_verify()` (verify.py:132)
2. `parse_issue_url()` extracts `owner`, `repo`, `number`, `kind`, `host` (_github_verify.py:123-182)
3. Host used for: GitHub API client (`make_client`), target repo URL construction, homogeneity check
4. Owner/repo/number used for: REST/GraphQL API calls, target repo clone
5. Issue body markers (`results_dir`, `vulnfix-key`, `finding_id`) extracted via `extract_markers()` (verify_extract.py:109-145)

---

### CANDIDATE (Input #2, sink: agent/verify.py:909, vuln class: CWE-441 Confused Deputy / CWE-918 SSRF)

**Title**: Implicit Host Trust Expansion for Cross-Repo Clones

**Gate 0 (Design Intent?)**: **FAIL** — The design (§8.3) states: "The agent never infers URLs by org guessing or path matching: resolution succeeds only when the hint is already a URL or maps exactly to an alias in verify.repo_aliases." and "A URL-shaped hint whose host is not allow-listed resolves to None — this is the SSRF guard (CWE-918)." However, `verify.py:909` implicitly adds the issue URL's host to `allowed_hosts`:
```python
allowed_hosts=(host, *config.verify.allowed_clone_hosts),
```
This expands the trust boundary beyond operator-configured `allowed_clone_hosts` to include whatever host the attacker chooses for the issue URL.

**Gate 1 (Reachable?)**: **YES** — `_preflight_clone_requests()` → `_process_clone_request()` → `resolve_repo_hint()` → `clone_additional_repo()` is the primary verify-mode flow for cross-repo references (verify.py:352, 901, verify_resolve.py:63, 125).

**Gate 2a (Attacker-Controlled?)**: **YES** — Attacker controls:
- Issue URL host (input #2) → becomes implicit `allowed_host`
- Issue comments (attacker-influenceable) → source of `repo_hint` strings extracted by LLM pre-flight
- Via input #7 (config), attacker can also populate `allowed_clone_hosts` and `repo_aliases`

**Gate 2b (Sanitization?)**: **PARTIAL/BYPASSED** — `resolve_repo_hint()` checks host against `allowed_hosts` (verify_resolve.py:89-98), but the allowlist is polluted by attacker-controlled `host`. The `authorized_token_path_prefixes` guard (verify_resolve.py:103-122) limits *token attachment* to operator-configured path prefixes, but does not prevent *cloning* of arbitrary repos on the allowed host (public repos cloned without token).

**Gate 3 (New Capability?)**: **YES** — Attacker gains:
1. **Confused Deputy (CWE-441)**: Cause operator's token to be attached to clones of any repo under `authorized_token_path_prefixes` (derived from operator's `repo_aliases`). If operator has alias `github.com/myorg/shared-lib`, attacker can craft comment hint `https://github.com/myorg/attacker-repo` and the tool will clone it WITH the operator's token.
2. **SSRF/Resource Exhaustion (CWE-918/CWE-400)**: Cause cloning of arbitrary public repos on the same host (e.g., `github.com/torvalds/linux`) without token, consuming disk/bandwidth in the scratch directory.

**Entry Point**: `--mode=verify <attacker-controlled-issue-url>`

**Data Flow**:
```
args.targets[0] (issue URL)
  → parse_issue_url() → host (e.g., "github.com")
  → run_verify() line 909: allowed_hosts = (host, *config.verify.allowed_clone_hosts)
  → _preflight_clone_requests() scans comments
  → LLM extracts repo_hint: "https://github.com/myorg/attacker-repo"
  → _process_clone_request() → resolve_repo_hint(hint, aliases, allowed_hosts)
  → resolve_repo_hint(): URL host "github.com" ∈ allowed_hosts → returns URL
  → clone_additional_repo() → shallow_clone() → inject_token()
  → inject_token(): host matches github_host, path "/myorg/attacker-repo" under authorized prefix "myorg" → token INJECTED
  → git clone with operator's token
```

**Root Cause**: The verify orchestrator implicitly trusts the issue URL's host for cross-repo clone resolution, violating the documented design that only operator-configured aliases and explicit `allowed_clone_hosts` are trusted.

**Exploitability**: Practical. Attacker creates a GitHub issue on `github.com` (or any host matching operator's `github.host` config), adds a comment referencing a target repo under an operator-configured alias prefix, runs `vulnhunter-agent --mode=verify <that-issue-url>`. The tool clones the target repo using the operator's token.

**Severity**: **High** — Authenticated attacker (local CLI user) achieves confused deputy: uses operator's GitHub token to clone/access private repos under authorized path prefixes that the attacker cannot directly access.

---

### CANDIDATE (Input #2, sink: agent/verify.py:307-314, vuln class: CWE-639 IDOR / Missing Authorization)

**Title**: Target Repo Cloned Without Per-Repo Authorization Check

**Gate 0 (Design Intent?)**: **PARTIAL** — Verify mode is designed to verify issues on operator-specified repos. The operator provides issue URLs. However, the tool uses the operator's `scan_token` (which may have broad org/admin scope) to clone the target repo, with no check that the token holder intended to authorize *this specific repo*.

**Gate 1 (Reachable?)**: **YES** — `clone_target_repo()` called unconditionally for every verify run (verify.py:307-314).

**Gate 2a (Attacker-Controlled?)**: **YES** — Attacker controls issue URL → controls `owner`, `repo`, `host` → controls target repo URL.

**Gate 2b (Sanitization?)**: **NONE** — No authorization check binds the operator's identity to the target repo. Token attached purely on host match (`inject_token` in clone.py:80-126).

**Gate 3 (New Capability?)**: **CONDITIONAL** — If the operator's `scan_token` has access to private repos the attacker cannot directly access, the attacker can cause the tool to clone those repos by specifying their issue URLs. However, the threat model defines the attacker as a local CLI user who *also controls the config file* (input #7), meaning they control the token itself. In a deployment where config is privileged (e.g., mounted secret) but issue URLs come from an untrusted source, this would be a confused deputy. **Per current threat model (attacker controls config), this is mitigated by attacker controlling the token.** → **DOWNGRADED to Medium** (design gap for privileged deployments).

**Entry Point**: `--mode=verify <issue-url-for-private-repo>`

**Data Flow**:
```
args.targets[0] → parse_issue_url() → owner, repo, host
  → _target_repo_url() → "https://{host}/{owner}/{repo}.git"
  → clone_target_repo(..., github_token=scan_token, github_host=host)
  → shallow_clone() → inject_token() → token injected (host matches)
  → git clone with operator's token
```

**Root Cause**: Missing per-resource authorization check (CWE-639). The tool assumes the operator's intent is proven by providing the issue URL, but does not validate that the token holder has explicitly authorized access to that specific repo (e.g., via a repo allowlist).

**Exploitability**: In privileged deployment scenarios where config (tokens) is protected but issue URLs are user-supplied (e.g., webhook-triggered verify), attacker can enumerate/access any private repo the token can reach.

**Severity**: **Medium** (High in privileged-deployment scenarios; Medium per current threat model where attacker controls token via config).

---

### CANDIDATE (Input #2, sink: agent/verify.py:767-779 → agent/verify.py:751-764, vuln class: CWE-22 Path Traversal)

**Title**: Scratch Directory Name Derived from Attacker-Controlled `results_dir` Marker

**Gate 0 (Design Intent?)**: **FAIL** — The `results_dir` marker is extracted from the issue body (attacker-influenceable) and used to construct the run directory name (`_make_run_id`). While `_contained_run_dir` performs a containment check via `resolve().is_relative_to()`, the run ID components (`repo`, `scan_short`, timestamp) are concatenated without path separators, so traversal via `scan_short` is blocked by the marker regex.

**Gate 1 (Reachable?)**: **YES** — Every verify run calls `_make_run_id()` → `_contained_run_dir()`.

**Gate 2a (Attacker-Controlled?)**: **PARTIAL** — `results_dir` comes from issue body marker. Regex `_RE_RESULTS_DIR` (verify_extract.py:88-92) allows `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+`. Forbidden tokens `..`, `/`, `\` explicitly checked (line 136). `scan_short` = last `_`-separated segment.

**Gate 2b (Sanitization?)**: **EFFECTIVE** — The regex forbids path separators. The explicit `..` check blocks directory traversal tokens. `_contained_run_dir` uses `Path.resolve()` + `is_relative_to()` which is a robust containment check.

**Gate 3 (New Capability?)**: **NO** — Path traversal is effectively blocked at marker extraction and at directory creation.

**Disposition**: **SAFE** — Input sanitized by regex + forbidden token check + `resolve().is_relative_to()` containment guard. No traversal possible.

---

### CANDIDATE (Input #2, sink: agent/verify.py:214, vuln class: CWE-639 IDOR on Results Directory)

**Title**: Attacker-Controlled `results_dir` Marker Selects Arbitrary Published Report

**Gate 0 (Design Intent?)**: **FAIL** — The `results_dir` marker in the issue body identifies which published scan report to verify. The tool downloads *exactly* that directory from the publish destination repo (verify_resolve.py:201-255). No check ensures the operator intended to verify that specific report.

**Gate 1 (Reachable?)**: **YES** — `stage_report()` called for every verify run (verify.py:323-334).

**Gate 2a (Attacker-Controlled?)**: **YES** — Attacker controls issue body → controls `results_dir` marker value (constrained only by regex).

**Gate 2b (Sanitization?)**: **NONE** — Regex validates format (`<prefix>_VULNHUNT_RESULTS_<timestamp>`), but does not restrict *which* published report is selected. Homogeneity check (verify.py:222-223) only ensures all issues in the run share the same `results_dir`.

**Gate 3 (New Capability?)**: **YES** — Attacker can:
1. Point verify at any published scan results directory in the destination repo (confusion: verify wrong finding)
2. Cause download of arbitrarily large results directories (resource exhaustion, CWE-400)
3. If destination repo contains results from multiple scans/orgs, attacker can select cross-tenant data (confidentiality)

**Entry Point**: `--mode=verify <issue-with-crafted-results-dir-marker>`

**Data Flow**:
```
Issue body marker: <!-- vulnhunt-results-dir: other-org_VULNHUNT_RESULTS_20240101_120000 -->
  → extract_markers() → results_dir = "other-org_VULNHUNT_RESULTS_20240101_120000"
  → stage_report(source_repo_url, results_dir, ...)
  → download_named_report() → downloads that specific directory from publish destination
  → verify skill runs against attacker-chosen report
```

**Root Cause**: The `results_dir` marker is treated as a trusted identifier but originates from attacker-influenceable issue body. No binding to the finding under review (the `vulnfix-key`/`finding_id` markers are separate and not cross-validated against the report contents).

**Exploitability**: Practical. Attacker creates issue with valid `vulnfix-key`/`finding_id` from one scan but `results_dir` from another. Verify runs against wrong report.

**Severity**: **Medium** — Integrity violation (verifies wrong finding) + potential cross-tenant data access in multi-tenant publish destinations.

---

## Input #3: CLI Argument (Config Path) — `args.config` at `agent/__main__.py:117-121`

### Trace Summary
`args.config` → `_resolve_config_path()` (config.py:312-335) → `load_config()` → `AgentConfig` dataclass. All config values become trusted operator input. Since threat model grants attacker control of input #7 (config file values), controlling the config path is equivalent to controlling config values.

### NO-MATCH (Input #3)
Config path resolution uses `Path.expanduser().resolve()` which is safe. No NAV-class sinks reached *from the path itself* — the danger is in the config values loaded (covered under Input #7).

---

## Input #4: CLI Argument (Model Override) — `args.model` at `agent/__main__.py:122-126`

### Trace Summary
`args.model` → `model_override` in `run_verify()` → `build_claude_settings()` → `ClaudeAgentOptions.model` → SDK client.

### NO-MATCH (Input #4)
Model selection affects LLM behavior only. No authentication, authorization, identity, or navigation sinks reached. Not a NAV-class vector.

---

## Input #7: Config File (TOML) — `config.toml` values at `config.py:735-804` (VerifyConfig)

### Trace Summary
Verify-config values loaded by `load_config()` (config.py:392-872) into `VerifyConfig`:
- `scratch_base_dir` (line 744-750)
- `clone_timeout_seconds` (line 752-759)
- `repo_aliases` (line 761-765) — **trusted operator config**
- `allowed_clone_hosts` (line 766-774) — **trusted operator config**
- `token_path_prefixes` (line 775-783) — **trusted operator config**
- `max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`, `max_edit_total_bytes` (lines 784-803)

GitHub config (lines 580-587): `host`, `scan_token`, `reports_token`, `broker_token_dir`

---

### CANDIDATE (Input #7, sink: agent/verify_resolve.py:63-100, vuln class: CWE-22 Path Traversal in Alias URLs)

**Title**: Repo Alias URLs Not Validated for Path Traversal Before Clone

**Gate 0 (Design Intent?)**: **FAIL** — Aliases are "operator-authored" and "trusted config" per design (§8.3), but no validation ensures alias URLs are well-formed git URLs without path traversal sequences.

**Gate 1 (Reachable?)**: **YES** — `resolve_repo_hint()` returns alias URL directly (line 100) → `clone_additional_repo()` → `shallow_clone()` → git clone.

**Gate 2a (Attacker-Controlled?)**: **YES (per threat model)** — Attacker controls input #7 (config file), so controls `repo_aliases` values.

**Gate 2b (Sanitization?)**: **NONE** — `resolve_repo_hint` does not validate alias URL path. `_derive_repo_name()` (clone.py:44-53) extracts last path component for local dir name, but the URL passed to `git clone` is the raw alias value. A malicious alias `https://github.com/org/../../../etc/passwd` would be passed to git. Git's HTTP client normalizes the path, but this is an unnecessary risk.

**Gate 3 (New Capability?)**: **LOW** — Attacker already controls config, so can just put a direct malicious URL in `allowed_clone_hosts` + comment hint. But if config is partially trusted (aliases from team config, other values from user), this is a gap.

**Disposition**: **LOW** — Requires config control (granted by threat model). In a split-trust deployment where aliases are centrally managed, a malicious alias could cause path confusion. **Recommendation**: Validate alias URLs at load time (reject `..` in path).

---

### CANDIDATE (Input #7, sink: agent/__main__.py:523-590, vuln class: CWE-306 Conditional Validation Bypass)

**Title**: Token Preflight Skipped in Broker Mode

**Gate 0 (Design Intent?)**: **PASS** — Broker mode is explicitly designed for external token management. The comment at line 505-506 states: "In broker mode the literals are empty by design; the broker's successful initial mint already proves the App credentials." This is intentional design, not a bypass.

**Gate 1 (Reachable?)**: **YES** — `_preflight_standalone_tokens()` called in scan mode (_main.py:808-811).

**Gate 2a (Attacker-Controlled?)**: **YES** — Attacker controls `broker_token_dir` via config (input #7).

**Gate 2b (Sanitization?)**: **N/A** — By design, broker mode delegates token validation to the broker process.

**Gate 3 (New Capability?)**: **NO** — If broker writes invalid tokens, GitHub API calls fail at runtime. No new attacker capability.

**Disposition**: **DESIGN-INTENT** — Explicitly documented broker-mode behavior. Token validation delegated to external broker.

---

### CANDIDATE (Input #7, sink: agent/verify.py:909-912, vuln class: CWE-441/CWE-918 Host Allowlist Configuration)

**Title**: `allowed_clone_hosts` and `token_path_prefixes` Extend Trust Boundary

**Gate 0 (Design Intent?)**: **PASS** — These are explicitly operator-configured trust extensions. The design intends for operators to authorize additional hosts and path prefixes.

**Gate 1 (Reachable?)**: **YES** — Used in `_process_clone_request()` (verify.py:909-912).

**Gate 2a (Attacker-Controlled?)**: **YES (per threat model)** — Attacker controls config (input #7).

**Gate 2b (Sanitization?)**: **N/A** — These are trust configuration, not user input sanitization.

**Gate 3 (New Capability?)**: **N/A** — Operator intentionally configures these.

**Disposition**: **DESIGN-INTENT** — Operator-configurable trust boundaries. Not a vulnerability when configured by operator. Threat model assumes attacker controls config, so this is expected attack surface.

---

## Cross-Input NAV Findings

### CROSS-CLASS (Input #2, sink: agent/verify_refs.py:109-161, suspected class: INJ - Prompt Injection)

**Title**: Developer Comments Injected into LLM Prompt for Cross-Repo Extraction

**Detail**: `_build_preflight_text()` (verify.py:921-952) concatenates ALL developer comments (attacker-influenceable) into a prompt sent to the LLM. The prompt includes boundary markers (`----- BEGIN COMMENTS -----`) that are neutralized in user content (`_neutralize_preflight_body`), but the LLM output (`repo_hint`) is trusted for clone resolution. This is a prompt injection → confused deputy chain. **Primary class: INJ (prompt injection)**. NAV impact: malicious `repo_hint` leads to clone/token attachment.

**Disposition**: **CROSS-CLASS(INJ)** — Refer to INJ agent for prompt injection analysis. NAV sink is `resolve_repo_hint`/`clone_additional_repo`.

---

### CROSS-CLASS (Input #2, sink: agent/verify.py:975-1033, suspected class: LOG - Resource Exhaustion)

**Title**: Unbounded Additional Repo Cloning via Comment Volume

**Detail**: `_preflight_clone_requests` processes every comment on every issue. Each resolved `repo_hint` triggers a clone. An issue with many comments referencing many repos could cause unbounded disk/network usage. Config limits (`max_comment_pages=20`) bound comment *fetching*, but not the *number of unique repos* cloned per comment. **Primary class: LOG (CWE-400 Resource Exhaustion)**.

**Disposition**: **CROSS-CLASS(LOG)** — Refer to LOG agent for resource exhaustion analysis.

---

## Mandatory Post-Trace Audit: Authorization Helper Coverage

Per phase2_class_nav.md §12, grep for authorization helpers in verify-mode code:
- No `Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize*` functions found in verify/*.py or agent/*.py
- Verify mode has no per-repo authorization checks beyond host/path-prefix matching in `inject_token`
- No middleware/guards on verify entry point (CLI tool)

**Finding**: Verify mode lacks any authorization framework — it assumes the local CLI user *is* the operator. This is consistent with threat model (local CLI, no app-layer auth). No CWE-306/862 finding for missing auth helpers in a context where none are expected.

---

## Summary of NAV Dispositions for SG-2

| Input | Sink | Class | Disposition |
|-------|------|-------|-------------|
| #2 | verify.py:909 (allowed_hosts) | CWE-441/CWE-918 | **CANDIDATE** (VULN-NAV-001) |
| #2 | verify.py:307 (clone_target_repo) | CWE-639 | **CANDIDATE** (VULN-NAV-002, Medium) |
| #2 | verify.py:767 (_make_run_id) | CWE-22 | **SAFE** (sanitized + contained) |
| #2 | verify_resolve.py:201 (stage_report) | CWE-639 | **CANDIDATE** (VULN-NAV-003, Medium) |
| #3 | config.py:312 (_resolve_config_path) | — | **NO-MATCH** |
| #4 | runner.py (model override) | — | **NO-MATCH** |
| #7 | verify_resolve.py:100 (alias URL) | CWE-22 | **SAFE** (Low, config-controlled) |
| #7 | __main__.py:523 (broker preflight) | CWE-306 | **DESIGN-INTENT** |
| #7 | verify.py:909 (allowed_clone_hosts) | CWE-441 | **DESIGN-INTENT** (operator config) |
| #2+#7 | verify_refs.py:109 (LLM prompt) | INJ | **CROSS-CLASS(INJ)** |
| #2+#7 | verify.py:975 (clone volume) | LOG | **CROSS-CLASS(LOG)** |

---

## Recommended Fixes for NAV Candidates

### VULN-NAV-001 (High): Implicit Host Trust Expansion
**Fix**: Remove implicit `host` from `allowed_hosts` in `verify.py:909`. Use only `config.verify.allowed_clone_hosts` (and optionally `config.github.host` if distinct). Require operators to explicitly configure any host they trust for cross-repo clones.
```python
# Current (line 909):
allowed_hosts=(host, *config.verify.allowed_clone_hosts),
# Fixed:
allowed_hosts=(config.github.host, *config.verify.allowed_clone_hosts),
```
Rationale: The issue URL host reflects where the *issue* lives, not where *cross-repo sources* are trusted. Cross-repo trust must be explicitly configured.

### VULN-NAV-002 (Medium): Target Repo Authorization Gap
**Fix**: Add optional `verify.allowed_target_repos` config (list of `owner/repo` patterns). In `clone_target_repo`, verify the target repo matches an allowlist pattern before cloning with token. If no allowlist configured, log warning but proceed (backward compat). In privileged deployments, operators must configure the allowlist.

### VULN-NAV-003 (Medium): Results Directory IDOR
**Fix**: Cross-validate `results_dir` against `vulnfix-key`/`finding_id` by fetching the report manifest and confirming the finding ID exists in that results directory. Or: store a binding (finding_id → results_dir) in the published report metadata and verify at verify-time.

### VULN-NAV-004 (Low): Alias URL Path Validation
**Fix**: In `load_config()` when parsing `verify.repo_aliases`, validate each URL: parse with `urlparse`, reject if `..` in path, reject if path contains `//` (double slash), ensure scheme is `https` or `ssh`.

---

## Gate Results Summary

| Vuln ID | Gate 0 | Gate 1 | Gate 2a | Gate 2b | Gate 3 | Final |
|---------|--------|--------|---------|---------|--------|-------|
| VULN-NAV-001 | FAIL | PASS | PASS | PARTIAL | PASS | **CANDIDATE** |
| VULN-NAV-002 | PARTIAL | PASS | PASS | NONE | CONDITIONAL | **CANDIDATE** |
| VULN-NAV-003 | FAIL | PASS | PASS | NONE | PASS | **CANDIDATE** |
| VULN-NAV-004 | FAIL | PASS | PASS | NONE | LOW | **SAFE (Low)** |
| Broker Preflight | PASS (Design) | — | — | — | — | **DESIGN-INTENT** |
| Run Dir Traversal | FAIL | PASS | PARTIAL | PASS | FAIL | **SAFE** |
| allowed_clone_hosts | PASS (Design) | — | — | — | — | **DESIGN-INTENT** |