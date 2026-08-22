# SG-1 NAV Trace Results

## Partition: SG-1 (CLI Scan Mode Entry Point)
## Class Group: Navigation/Auth (NAV)
## Analyst: NAV Trace Agent

---

## Input Inventory Dispositions

| Input # | Description | Disposition |
|---------|-------------|-------------|
| #1 | CLI argument (repo URL) - `args.targets[0]` | **CANDIDATE** (Confused Deputy / Token Scope / Missing Auth) |
| #3 | CLI argument (config path) - `args.config` | **SAFE** (by design - operator controls config) |
| #4 | CLI argument (model override) - `args.model` | **NO-MATCH** (no NAV-relevant sinks) |
| #5 | CLI argument (clone dir) - `args.clone_dir` | **SAFE** (path resolved + sanitized) |
| #7 | Config file (TOML) values | **CROSS-CLASS / CANDIDATE** (token source for VULN-001/002/003/004; config deserialization is INJ) |

---

## CANDIDATE Findings

### [VULN-001] Confused Deputy: Scan Token Injected into Attacker-Chosen Same-Host Repo
- **Input**: #1 (CLI argument `repo_url` = `args.targets[0]`)
- **Class**: CWE-441 (Confused Deputy) / CWE-918 (SSRF - token injection to unintended host/path)
- **Severity**: High
- **Location**: `agent/clone.py:98-103` (call to `inject_token`); `agent/__main__.py:901-909` (call to `shallow_clone` without `allowed_token_path_prefixes`)
- **Gate 0 (intended behavior?)**: **NOT intended**. The operator configures a scan_token for a specific target repo. The CLI accepts any repo URL from the attacker. Forwarding the operator's token to an attacker-chosen repo on the same host is not a design feature — it's a missing authorization boundary.
- **Gate 1 (reachable?)**: **YES** — `shallow_clone` is called from `_run_scan_flow` (production entry point) for every scan. Grep shows 1 production caller (`__main__.py:902`).
- **Gate 2a (attacker-controlled?)**: **YES** — `repo_url` comes directly from `args.targets[0]` (CLI positional argument). The attacker controls the full URL including host, owner, and repo name.
- **Gate 2b (sanitization?)**: **NO effective sanitization**. `inject_token` in `_url.py:80-126` only validates:
  - Host matches `expected_host` (config.github.host, default "github.com")
  - URL scheme is http/https
  - URL doesn't already have credentials
  - **Missing**: Path prefix restriction. When `allowed_path_prefixes=None` (default), token is injected for ANY path on the matching host. The caller (`__main__.py:902`) does NOT pass `allowed_token_path_prefixes`.
- **Gate 3 (new capability?)**: **YES** — Attacker gains:
  1. **Private repo exfiltration**: Attacker specifies a private repo URL (e.g., `https://github.com/victim-org/secret-repo`) that the scan_token has access to but attacker does not. The clone succeeds using operator's token; scan results (source code, findings) are written to operator's filesystem and potentially published to `publish.destination_repo` using operator's reports_token.
  2. **Issue posting to attacker's repo**: If `issues.enabled=true` and no `issues.target_repo` configured, issues are posted to `repo_url` (attacker-controlled) using operator's scan_token (`__main__.py:1052-1054`).
- **Entry Point**: `--mode=scan` (CLI) → `main()` → `_amain()` → `_run_scan_flow()` → `shallow_clone()`
- **Data Flow**:
  ```
  args.targets[0] (CLI)
    → repo_url = args.targets[0] (__main__.py:797, 862)
    → shallow_clone(repo_url, ..., github_token=scan_token, github_host=config.github.host) (__main__.py:902-909)
    → inject_token(repo_url, scan_token, github_host, allowed_path_prefixes=None) (clone.py:98-103)
    → git clone with token-bearing URL (clone.py:118-119)
  ```
- **Root Cause**: The primary target repo clone uses the operator's scan_token without restricting token attachment to an authorized owner/repo path. The `allowed_token_path_prefixes` parameter (designed as a confused-deputy guard per `_url.py:93-102`) is not utilized for the primary clone — only for verify-mode additional repos (`verify.token_path_prefixes`).
- **Exploitability**: **High** — Single CLI invocation with attacker-chosen repo URL. No preconditions beyond operator having a valid scan_token with access to the target private repo. Attacker does not need network access to GitHub; the operator's machine makes the authenticated request.

---

### [VULN-002] Missing Authorization: Issues Posted to Attacker-Controlled Repo Using Operator Token
- **Input**: #1 (CLI argument `repo_url` = `args.targets[0]`)
- **Class**: CWE-441 (Confused Deputy) / CWE-639 (IDOR — resource identifier selects auth scope)
- **Severity**: High
- **Location**: `agent/__main__.py:1052-1054` (target_repo_url resolution); `agent/issues_stage.py` (GitHub issue creation using scan_token)
- **Gate 0 (intended behavior?)**: **NOT intended**. The operator expects issues to be filed on the scanned repo (or a configured target). Defaulting to `repo_url` when no explicit target is configured allows an attacker to redirect issue posting to their own repo using the operator's credentials.
- **Gate 1 (reachable?)**: **YES** — `issues_stage.post_issues` called from `_run_scan_flow` when `issues=True` (default per config). Grep shows 1 production caller (`__main__.py:1056`).
- **Gate 2a (attacker-controlled?)**: **YES** — `target_repo_url` defaults to `repo_url` which is `args.targets[0]` (attacker-controlled). Only overridden by `--issues-target-repo` CLI flag or `config.issues.target_repo`.
- **Gate 2b (sanitization?)**: **NO** — No validation that `target_repo_url` matches an authorized owner/repo. The scan_token is used to authenticate the issue creation request.
- **Gate 3 (new capability?)**: **YES** — Attacker can cause issues to be created in any repo the scan_token has write access to, using the operator's identity. This includes repos the attacker cannot access directly.
- **Entry Point**: `--mode=scan --issues` (default) → `_run_scan_flow` → `issues_stage.post_issues`
- **Data Flow**:
  ```
  args.targets[0] (CLI)
    → repo_url = args.targets[0] (__main__.py:862)
    → target_repo_url = args.issues_target_repo or config.issues.target_repo or repo_url (__main__.py:1052-1054)
    → issues_stage.post_issues(target_repo_url=target_repo_url, token_manager=...) (__main__.py:1056)
    → GitHub API POST /repos/{target_repo_url}/issues with scan_token
  ```
- **Root Cause**: The issues stage uses `repo_url` (attacker-controlled) as the default target for issue posting when no explicit `target_repo` is configured. No authorization check binds the target repo to the operator's intent.
- **Exploitability**: **High** — Requires `--issues` (enabled by default) and no `config.issues.target_repo`. Single CLI invocation.

---

### [VULN-003] Conditional Validation Bypass: Token Injection Only When Token Present
- **Input**: #1 (CLI argument `repo_url`) + #7 (config `github.scan_token`)
- **Class**: CWE-306 (Missing Authentication for Critical Function) / Conditional Validation Bypass
- **Severity**: Medium
- **Location**: `agent/clone.py:98-103` (`inject_token` early return on empty token); `agent/__main__.py:907` (token passed to clone)
- **Gate 0 (intended behavior?)**: **EXEMPT per NAV Gate 0 exemptions** — "A feature that optionally disables validation is a vulnerability in the validation, not a feature working as intended." The security property (token scoping) is conditionally enforced.
- **Gate 1 (reachable?)**: **YES** — Code path executes on every scan.
- **Gate 2a (attacker-controlled?)**: **YES** — Attacker controls `repo_url`. The presence/absence of `scan_token` is a configuration state, not attacker input, but the *conditional* creates a gap: when token is absent, no token is injected (safe); when token is present, it's injected without path restriction (unsafe). The attacker exploits the "token present" branch.
- **Gate 2b (sanitization?)**: **N/A** — This is a conditional enforcement gap, not a sanitization issue.
- **Gate 3 (new capability?)**: **YES** — When operator has configured a scan_token (common for private repos), the attacker gains the confused deputy capability (VULN-001). When no token is configured, the clone uses unauthenticated access (no confused deputy, but also no private repo access). The vulnerability is the *difference* in authorization enforcement based on config state.
- **Entry Point**: `--mode=scan` with config containing `github.scan_token`
- **Data Flow**:
  ```
  config.github.scan_token (config file / env var)
    → get_github_token("scan", config) (__main__.py:907)
    → shallow_clone(..., github_token=scan_token, ...) (__main__.py:907)
    → inject_token(repo_url, scan_token, ..., allowed_path_prefixes=None) (clone.py:98)
    → if not token: return repo_url (clone.py:104-105) — early exit, NO path validation
    → else: inject token with host-only check (clone.py:114-119)
  ```
- **Root Cause**: The `inject_token` function only performs path-prefix authorization when `allowed_path_prefixes` is explicitly provided (non-None). The primary clone path passes `None`, disabling the confused-deputy guard entirely. The guard exists in the codebase (`_url.py:93-102`, `verify.token_path_prefixes`) but is not applied to the primary entry point.
- **Exploitability**: **Medium** — Requires operator to have configured a scan_token. The conditional nature means the vulnerability only manifests in configured environments, but those are precisely the environments where the token has value.

---

### [VULN-004] Missing Auth Assessment: All-NONE Threat Model with Cross-Principal State Change
- **Input**: #1 (repo_url), #7 (config tokens)
- **Class**: CWE-306 (Missing Authentication for Critical Function)
- **Severity**: High
- **Location**: `agent/__main__.py:797-909` (scan flow); `agent/clone.py:56-167` (clone with token)
- **Gate 0 (intended behavior?)**: **EXEMPT per NAV Missing Auth Assessment** — "CANDIDATE (CWE-306) if the endpoint mutates or reads resources scoped to distinct principals." The scan operation clones a repo (read) and potentially publishes results/posts issues (write) using operator credentials against an attacker-specified principal (repo owner).
- **Gate 1 (reachable?)**: **YES** — Primary production entry point.
- **Gate 2a (attacker-controlled?)**: **YES** — `repo_url` selects the target principal (repo owner). The operator's tokens are used to access that principal's resources.
- **Gate 2b (sanitization?)**: **NO** — No authentication/authorization binding between the CLI invoker and the target repo principal.
- **Gate 3 (new capability?)**: **YES** — Attacker causes operator's credentials to be used against arbitrary principals (repo owners) on github.com. This is a cross-principal read (clone) and write (issues, publish metadata).
- **Entry Point**: `--mode=scan` (unauthenticated local CLI)
- **Root Cause**: The application has no application-layer authentication (Phase 1: "App-layer auth enforcement: NONE"). The only "auth" is the GitHub tokens in config, which are operator credentials, not caller credentials. The CLI accepts any repo URL and uses operator tokens to access it, with no verification that the operator intended to target that specific repo.
- **Exploitability**: **High** — Any local user with CLI access can invoke the tool against any github.com repo accessible by the operator's tokens.

---

## SAFE Dispositions

### Input #3: CLI argument (config path) - `args.config`
- **Reason**: By design. The config file path is an operator-controlled input specifying where to load credentials and settings. The operator chooses the config file; an attacker influencing this would already have local CLI access equivalent to the operator. No NAV-relevant sinks (no auth bypass, no token injection, no resource ID selection). The config values themselves are traced under Input #7.

### Input #4: CLI argument (model override) - `args.model`
- **Reason**: No NAV-relevant sinks. The model string flows to `_model_tag()` (runner.py:102-129) for directory naming and to the SDK `ClaudeAgentOptions` (runner.py:680-694). No authentication, authorization, token injection, or resource ID selection involves the model name.

### Input #5: CLI argument (clone dir) - `args.clone_dir`
- **Reason**: Sanitized by `Path.expanduser().resolve()` (clone.py:79) before use. The resolved path is used as a base directory; repo name is derived from repo_url via `_derive_repo_name()` which extracts only the last path segment and sanitizes non-alphanumeric chars (clone.py:44-53). No path traversal to NAV sinks (token injection, auth decisions, resource ID selection).

### Input #7: Config file (TOML) values - Partial SAFE / Partial CANDIDATE
- **SAFE fields**: `anthropic.*`, `oauth.*`, `tls.*`, `sandbox.*`, `telemetry.*`, `scan.*` (except `clone_base_dir` traced under #5), `publish.*`, `issues.*` (except `target_repo` traced under VULN-002), `logging.*`, `audit.*`, `repo_properties.*`, `verify.*` — these do not reach NAV sinks (token injection scope, auth decisions, resource ID selection) in the scan mode flow.
- **CANDIDATE fields**: `github.scan_token`, `github.reports_token`, `github.host` — traced under VULN-001, VULN-002, VULN-003, VULN-004 as the credential source for confused deputy and missing auth.

---

## CROSS-CLASS Findings

### CROSS-CLASS (Input #1, agent/clone.py:118-119, suspected class: INJ)
- **Description**: The `effective_url` (with injected token) is passed to `subprocess.run` as a git clone argument. While `_reject_option_like` (clone.py:31-41) guards against leading-dash option injection, and `--` end-of-options separator is used, the URL itself is attacker-controlled. INJ agent should verify command injection safety of the full `subprocess.run` argv construction.
- **NAV perspective**: The token injection creates a credential-bearing URL that is then passed to a shell command. If INJ finds a bypass of the option-injection guard, the token could leak in command logs/process tables.

### CROSS-CLASS (Input #7, agent/config.py:398-402, suspected class: INJ)
- **Description**: TOML config file loaded via `tomllib.load` (config.py:401-402). If an attacker controls the config file path (Input #3), they control the deserialized config. INJ agent should trace config values to deserialization sinks and any `eval`/`exec` paths.

---

## DESIGN-INTENT Findings

### Input #1 (repo_url) → Clone Operation
- **Reason**: The core design purpose of the scan mode is to clone and scan a user-specified repository. The user (operator) choosing the repo URL is the intended function. **However**, the confused deputy (VULN-001) and missing auth (VULN-004) are not about the clone itself but about the *authorization scope* of the credentials used — the operator's tokens are applied to an attacker-chosen principal without verification.

---

## Post-Trace Audit: Authorization Helper Coverage (CWE-862)

Per NAV §12 (Mandatory Post-Trace Audit), checked for authorization helpers in the codebase:

**Found authorization-related functions:**
- `get_github_token(role, config)` — token_client.py: returns token for role ("scan" or "reports")
- `make_token_manager(config)` — auth.py: returns Anthropic token manager
- `inject_token(url, token, host, allowed_path_prefixes)` — _url.py: **has authorization logic** (path prefix check)
- `_reject_option_like` — clone.py: argv injection guard (INJ, not NAV)

**Scan-mode handlers that should invoke authorization checks:**
1. `shallow_clone` (clone.py:56) — **does NOT invoke path-prefix authorization** for primary clone. Passes `allowed_token_path_prefixes=None`.
2. `clone_at_commit` (clone.py:170) — same, delegates to `shallow_clone` with `None`.
3. `publish_results` — not in SG-1 scope (shared infrastructure).

**Finding**: The `inject_token` function **implements** the authorization check (path prefix matching) but the primary scan entry point **does not invoke it** (passes `None`). This is a structural absence of an authorization helper invocation where one exists and is designed for this exact purpose.

**Result**: **CANDIDATE** — This is captured by VULN-001 and VULN-003. The authorization helper (`inject_token` with path prefixes) exists but is not invoked for the primary clone path.

---

## Absent-Input Analysis (Conditional Validation Bypass)

Per Phase 2 Shared §62-88: Check security-critical blocks gated on input presence.

**Checked:**

1. **Token injection gated on `github_token` presence** (clone.py:104-105):
   ```python
   if not token:
       return repo_url  # No token injected, no path validation
   ```
   - When token is ABSENT: No token injected → safe (unauthenticated clone only).
   - When token is PRESENT: Token injected with **host-only check**, no path restriction → VULN-001/VULN-003.
   - **This is a conditional validation bypass**: The security control (path-prefix authorization) is only relevant when a token exists, but when a token exists, the control is not applied (because `allowed_path_prefixes=None`).

2. **Preflight token check gated on `broker_token_dir` absence** (__main__.py:808-811):
   ```python
   if not config.github.broker_token_dir:
       _preflight_standalone_tokens(...)
   ```
   - When `broker_token_dir` is PRESENT (broker mode): Preflight skipped. Broker mode implies external token management; not a bypass.

3. **Repo properties fetch gated on `audit_writer` presence** (__main__.py:821-830):
   - When audit disabled: Properties not fetched. No security impact.

4. **Issues target repo defaulting to `repo_url`** (__main__.py:1052-1054):
   - When `--issues-target-repo` and `config.issues.target_repo` are ABSENT: Defaults to attacker-controlled `repo_url` → VULN-002.

**Conclusion**: Two conditional validation bypasses confirmed (VULN-003, VULN-002).

---

## Summary

| Vuln ID | Class | Severity | Input | Key Sink |
|---------|-------|----------|-------|----------|
| VULN-001 | CWE-441 Confused Deputy | High | #1 | clone.py:98-103 (inject_token w/ None path prefixes) |
| VULN-002 | CWE-441/639 Confused Deputy/IDOR | High | #1 | __main__.py:1052-1054 (target_repo_url default) |
| VULN-003 | CWE-306 Conditional Validation Bypass | Medium | #1 + #7 | clone.py:104-105 (token presence gate) |
| VULN-004 | CWE-306 Missing Auth (All-NONE) | High | #1 + #7 | __main__.py:797-909 (scan flow) |

All findings are **production-reachable** via the primary `--mode=scan` entry point. No dead code paths.

---

## Recommended Fixes

1. **VULN-001/003**: In `__main__.py:902-909`, pass `allowed_token_path_prefixes` derived from config (e.g., a new `scan.token_path_prefixes` setting) or require explicit `--repo-owner`/`--repo-name` CLI args to construct authorized prefixes.

2. **VULN-002**: In `__main__.py:1052-1054`, require explicit `target_repo` configuration when `issues.enabled=true`; reject defaulting to `repo_url`. Or validate `target_repo_url` against authorized prefixes.

3. **VULN-004**: Add application-layer authentication (e.g., require operator to confirm target repo via signed config, or bind tokens to specific repos via GitHub fine-grained PATs with repo-level scope).

4. **Defense in depth**: Modify `inject_token` to default to empty path prefixes (deny all) when token is non-empty, requiring explicit opt-in for token attachment. Currently `None` means "no restriction" — should mean "deny" for safety.