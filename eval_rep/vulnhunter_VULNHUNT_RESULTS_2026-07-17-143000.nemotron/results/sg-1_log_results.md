# SG-1 LOG Trace Results

## Input #1: CLI argument (repo URL) - `args.targets[0]` at agent/__main__.py:109-115

### CANDIDATE (Input #1, clone.py:81, Logic Flaw - Repo Name Collision)
- **Class**: CWE-367 (Race Condition) / CWE-363 (Logic Flaw)
- **Severity**: Medium
- **Location**: clone.py:81
- **Gate 0**: Not intended behavior — the application does not intend for different repo URLs to collide in the clone base directory
- **Gate 1**: Reachable — `shallow_clone()` called from `__main__.py:902` in scan mode (production)
- **Gate 2a**: Attacker-controlled — repo URL comes from CLI positional argument `args.targets[0]`
- **Gate 2b**: No sanitization — `_derive_repo_name()` only uses last path segment, no org/owner namespace
- **Gate 3**: New capability — attacker can cause clone collision/overwrite by crafting URLs with same repo name but different owners (e.g., `github.com/victim/target` and `github.com/attacker/target` both map to `target` under clone base)
- **Entry Point**: `--mode=scan` at agent/__main__.py:1219-1315
- **Data Flow**: `args.targets[0]` → `__main__.py:797` → `_run_scan_flow()` → `shallow_clone()` at `__main__.py:902` → `clone.py:81` `_derive_repo_name()` → `target = base / repo_name`
- **Root Cause**: `_derive_repo_name()` extracts only the last path segment from the repo URL, discarding the owner/organization. Two different repositories with the same name but different owners (e.g., `github.com/orgA/repo` and `github.com/orgB/repo`) will resolve to the same clone directory `./clones/repo`, causing the second clone to either reuse the first's clone (if `--re-clone` not set) or overwrite it (if `--re-clone` set).
- **Exploitability**: Practical — attacker controls the repo URL argument. Requires victim to scan a repo with a name that collides with an attacker-chosen repo, or attacker runs concurrent scans.

### CANDIDATE (Input #1, runner.py:418-419, Race Condition - Results Dir Collision)
- **Class**: CWE-367 (Race Condition / TOCTOU)
- **Severity**: Low
- **Location**: runner.py:418-419
- **Gate 0**: Not intended behavior — collision handling raises `PriorResultsError` but timestamp precision is only seconds
- **Gate 1**: Reachable — `run_vulnhunt()` called from `__main__.py:910` in scan mode (production)
- **Gate 2a**: Attacker-controlled — repo URL and model affect results dir name via `_compute_results_dir()`
- **Gate 2b**: Partial mitigation — `mkdir(exist_ok=False)` catches collision but raises error; timestamp only has second precision
- **Gate 3**: New capability — attacker could force scan failure by causing collision (DoS), or in concurrent scenarios, race could cause unexpected behavior
- **Entry Point**: `--mode=scan` at agent/__main__.py:1219-1315
- **Data Flow**: `args.targets[0]` → `__main__.py:910` `run_vulnhunt()` → `runner.py:565` `_compute_results_dir()` → `runner.py:418` `results_dir.mkdir(exist_ok=False)`
- **Root Cause**: `_compute_results_dir()` uses timestamp with second precision (`%Y-%m-%d-%H%M%S`). Two scans starting within the same second against the same repo (or different repos with same model tag) will generate identical results directory names, causing the second to fail with `PriorResultsError`.
- **Exploitability**: Low — requires precise timing or concurrent execution. More of a reliability issue than security.

### SAFE (Input #1, clone.py:98-103, Crypto - Token Injection)
- **Reason**: Token injection in `_url.py:inject_token()` correctly scopes token attachment by host match (case-insensitive) and optional path prefixes. The token is only injected for URLs matching `github_host` and authorized path prefixes. No crypto issue.

### SAFE (Input #1, clone.py:118-123, Resource Exhaustion - Clone Timeout)
- **Reason**: Clone timeout is bounded by `config.scan.clone_timeout_seconds` (default 300s). The subprocess call uses this timeout. A malicious git server cannot exceed this bound.

---

## Input #3: CLI argument (config path) - `args.config` at agent/__main__.py:117-121

### SAFE (Input #3, config.py:398-402, Deserialization - TOML Parsing)
- **Reason**: Uses `tomllib.load()` (stdlib, Python 3.11+) which is safe — no code execution, no unsafe deserialization. Malformed TOML raises exception handled at `__main__.py:1302-1307` (exit 64).

### SAFE (Input #3, config.py:312-335, Path Traversal - Config Path)
- **Reason**: Config path resolved with `Path(explicit).expanduser().resolve()` which canonicalizes and prevents directory traversal. Missing file raises `FileNotFoundError` handled at `__main__.py:1302-1307`.

### DESIGN-INTENT (Input #3, config.py:356-389, Logic Flaw - Config Precedence)
- **Reason**: The env > TOML > default precedence is documented and intentional design. Not a vulnerability.

---

## Input #4: CLI argument (model override) - `args.model` at agent/__main__.py:122-126

### CANDIDATE (Input #4, runner.py:551, Logic Flaw - Unvalidated Model Override)
- **Class**: CWE-20 (Improper Input Validation)
- **Severity**: Low
- **Location**: runner.py:551
- **Gate 0**: Not intended behavior — the application does not intend to accept arbitrary model strings without validation
- **Gate 1**: Reachable — `run_vulnhunt()` called from `__main__.py:910` with `model_override=args.model`
- **Gate 2a**: Attacker-controlled — `--model` CLI argument
- **Gate 2b**: No validation — model string used directly in `_model_tag()`, `_compute_results_dir()`, and passed to SDK
- **Gate 3**: New capability — attacker can cause scan failures, incorrect results dir naming, or SDK errors by supplying invalid model names (e.g., empty string, special characters, extremely long strings)
- **Entry Point**: `--mode=scan` at agent/__main__.py:1219-1315
- **Data Flow**: `args.model` → `__main__.py:910` `run_vulnhunt(model_override=args.model)` → `runner.py:551` `model = model_override or config.anthropic.model` → `runner.py:565` `_compute_results_dir(clone_dir, model)` → `runner.py:102-129` `_model_tag(model)` → SDK `ClaudeAgentOptions(model=model)`
- **Root Cause**: No validation of `--model` override against known model patterns. The `_model_tag()` function attempts to parse but falls back to "model" for unknown families. Invalid models may cause SDK errors or confusing results directory names.
- **Exploitability**: Low — causes scan failure or confusing output, not direct security impact. But could be used for DoS by forcing repeated failed scans.

---

## Input #5: CLI argument (clone dir) - `args.clone_dir` at agent/__main__.py:131-135

### SAFE (Input #5, clone.py:79-80, Path Traversal - Clone Base Dir)
- **Reason**: Clone base dir resolved with `Path(clone_base_dir).expanduser().resolve()` which canonicalizes and prevents directory traversal. `mkdir(parents=True, exist_ok=True)` creates safely.

### SAFE (Input #5, clone.py:83-88, Race Condition - Clone Dir Reuse)
- **Reason**: Check-then-act pattern exists but impact is low — concurrent clones of same repo by same user is not a security boundary. The `re_clone` flag controls overwrite behavior explicitly.

---

## Input #7: Config file (TOML) values at config.py:312-335

### CANDIDATE (Input #7, auth.py:70-77, Crypto - OAuth Expiry Safety Factor Validation)
- **Class**: CWE-1339 (Insufficient Precision/Validation of Security Parameter)
- **Severity**: Medium
- **Location**: auth.py:70-77 (OAuthTokenManager.get_valid_token), config.py:449-451 (expiry_safety_factor loading)
- **Gate 0**: Not intended behavior — the application does not intend for `expiry_safety_factor` to be set to values that break token refresh logic
- **Gate 1**: Reachable — `make_token_manager()` returns `OAuthTokenManager` when `auth_mode="bedrock_oauth"` (production config)
- **Gate 2a**: Attacker-controlled — config file value (operator-controlled, but config could be influenced via supply chain or misconfiguration)
- **Gate 2b**: No validation — `expiry_safety_factor` loaded as float with default 0.9, no bounds check
- **Gate 3**: New capability — if set >1.0, tokens used past expiry (auth failures); if set ≤0, immediate refresh on every call (DoS via token endpoint hammering); if set very high (e.g., 1000), tokens effectively never refresh
- **Entry Point**: Config file load at `config.py:392` `load_config()` → `auth.py:124-126` `make_token_manager()` → `auth.py:61` `OAuthTokenManager`
- **Data Flow**: `config.toml [oauth].expiry_safety_factor` → `config.py:449-451` `_resolve(..., kind=float, default=0.9)` → `OAuthConfig.expiry_safety_factor` → `auth.py:67` `self._oauth.expiry_safety_factor` → `auth.py:74-75` `self._token_expiry = time.time() + (lifetime * self._oauth.expiry_safety_factor)`
- **Root Cause**: `expiry_safety_factor` accepts any float value without validation. Values outside (0, 1] break the token refresh contract: >1.0 uses expired tokens, ≤0 causes immediate refresh loops.
- **Exploitability**: Medium — requires config file write access (operator or supply chain). Could cause authentication failures or token endpoint DoS.

### CANDIDATE (Input #7, config.py:521-522, Resource Exhaustion - Unbounded Clone Timeout)
- **Class**: CWE-400 (Uncontrolled Resource Consumption)
- **Severity**: Low
- **Location**: config.py:521-522 (clone_timeout_seconds loading)
- **Gate 0**: Borderline — timeout is a configurable resource limit, but no upper bound allows misconfiguration to cause excessive resource consumption
- **Gate 1**: Reachable — used at `clone.py:59` `timeout_seconds` parameter and `__main__.py:905`
- **Gate 2a**: Attacker-controlled — config file value
- **Gate 2b**: No upper bound validation — default 300s, but any positive int accepted
- **Gate 3**: New capability — operator could set extremely high value (e.g., 86400s) causing clone to hang for extended periods consuming disk/network resources
- **Entry Point**: Config file load → `shallow_clone()` timeout parameter
- **Data Flow**: `config.toml [scan].clone_timeout_seconds` → `config.py:521-522` → `ScanConfig.clone_timeout_seconds` → `__main__.py:905` → `clone.py:59` → `subprocess.run(timeout=timeout_seconds)`
- **Root Cause**: No maximum bound validation on `clone_timeout_seconds`. While the timeout prevents infinite hangs, an excessively high value allows resource exhaustion via slowloris-style git servers.
- **Exploitability**: Low — requires config write access. The timeout still bounds the operation.

### CANDIDATE (Input #7, config.py:783-802, Resource Exhaustion - Unbounded Verify Mode Limits)
- **Class**: CWE-400 (Uncontrolled Resource Consumption)
- **Severity**: Low
- **Location**: config.py:783-802 (verify max_* parameters)
- **Gate 0**: Borderline — these are configurable resource limits for verify mode
- **Gate 1**: Reachable — used in `verify.py:523-524` (max_edit_diff_bytes), `verify.py:585-586` (max_comment_pages), `verify.py:589` (max_event_pages), `verify.py:524` (max_timeline_bytes)
- **Gate 2a**: Attacker-controlled — config file values
- **Gate 2b**: No upper bound validation — defaults exist (20 pages, 5MB, 200KB) but any positive int accepted
- **Gate 3**: New capability — operator could set extremely high values causing excessive memory/CPU during comment fetching, event pagination, or diff processing
- **Entry Point**: Config file load → `verify.py` fetch functions
- **Data Flow**: `config.toml [verify].max_*` → `config.py:783-802` → `VerifyConfig` → `verify.py` fetch calls with bounds
- **Root Cause**: Verify mode resource bounds (`max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`, `max_edit_total_bytes`) have no maximum validation. Excessively high values could cause OOM or CPU exhaustion when processing malicious issue timelines with many comments/events/large diffs.
- **Exploitability**: Low — requires config write access. Bounds are applied per-fetch but cumulative across issues.

### SAFE (Input #7, auth.py:37-42, Crypto - TLS Validation)
- **Reason**: `resolve_verify()` returns `tls.ssl_cert_path` if configured, else `True` (system trust via certifi). No option to disable validation (no `verify=False` equivalent). Secure by default.

### SAFE (Input #7, audit.py:72-83, Integer Overflow - ULID Generation)
- **Reason**: Python integers are arbitrary precision. ULID uses 48-bit timestamp + 80-bit random via `secrets.token_bytes(10)`. No overflow possible.

### SAFE (Input #7, _url.py:80-126, Credential Scope - Token Injection)
- **Reason**: `inject_token()` correctly scopes token attachment: host match (case-insensitive), no existing credentials, optional path prefix allowlist. Prevents confused deputy (CWE-441).

---

## Cross-Class Findings (Flagged for Other Class Groups)

### CROSS-CLASS (Input #1, clone.py:118-123, suspected class: INJ)
- **Reason**: `subprocess.run()` with `effective_url` constructed from attacker-controlled repo URL. While `_reject_option_like()` guards against argv injection (CWE-88) and `--` separator is used, the URL itself is attacker-controlled. INJ group should verify command injection safety.

### CROSS-CLASS (Input #1, publish.py:298-305, suspected class: INJ)
- **Reason**: `subprocess.run()` with `effective_url` in publish stage. Similar git command execution with token-injected URL.

### CROSS-CLASS (Input #7, config.py:524-544, suspected class: INJ)
- **Reason**: `allowed_tools` list from config controls SDK tool allow-list. If attacker controls config, they could add dangerous tools (Bash, WebFetch, etc.). However, runner.py:644 strips Bash unconditionally and only re-adds via CLI flag.

### CROSS-CLASS (Input #1, clone.py:44-53, suspected class: NAV)
- **Reason**: `_derive_repo_name()` used for filesystem path construction. Path traversal via repo URL (e.g., `github.com/../../../etc`) — but `urlparse` and regex sanitization (`re.sub(r"[^A-Za-z0-9._-]", "_", last)`) should prevent. NAV group should verify.

### CROSS-CLASS (Input #5, clone.py:79, suspected class: NAV)
- **Reason**: `clone_dir` resolved with `expanduser().resolve()` — NAV should verify path traversal protection is sufficient.

---

## Summary

| Input | Disposition | Vulnerability Class | Severity |
|-------|-------------|---------------------|----------|
| #1 | CANDIDATE | Logic Flaw (Repo Name Collision) | Medium |
| #1 | CANDIDATE | Race Condition (Results Dir) | Low |
| #1 | SAFE | Crypto (Token Injection) | — |
| #1 | SAFE | Resource Exhaustion (Clone Timeout) | — |
| #3 | SAFE | Deserialization (TOML) | — |
| #3 | SAFE | Path Traversal (Config Path) | — |
| #3 | DESIGN-INTENT | Logic Flaw (Config Precedence) | — |
| #4 | CANDIDATE | Logic Flaw (Unvalidated Model) | Low |
| #5 | SAFE | Path Traversal (Clone Dir) | — |
| #5 | SAFE | Race Condition (Clone Reuse) | — |
| #7 | CANDIDATE | Crypto (OAuth Expiry Factor) | Medium |
| #7 | CANDIDATE | Resource Exhaustion (Clone Timeout) | Low |
| #7 | CANDIDATE | Resource Exhaustion (Verify Limits) | Low |
| #7 | SAFE | Crypto (TLS Validation) | — |
| #7 | SAFE | Integer Overflow (ULID) | — |
| #7 | SAFE | Credential Scope (Token Injection) | — |

**Total Candidates: 6** (2 Medium, 4 Low)
**Total Safe: 8**
**Total Design-Intent: 1**
**Total Cross-Class: 5**