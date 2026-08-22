# Phase 3 Output: Reproduction, Exploit Tests, and Fix Strategies

## VULN-NNN Assignment Table

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | VULN-001 | TLS cert validation globally disabled | High+ |
| VULN-002 | VULN-002 | Confused Deputy: scan_token attached to attacker-chosen repo | High |
| VULN-003 | VULN-003 | Issues target repo defaults to attacker-controlled repo_url | High |
| VULN-004 | VULN-004 | Clone directory reuse without validation (TOCTOU) | Medium |
| VULN-005 | VULN-005 | Prior results detection bypass / fake results injection | Medium |
| VULN-006 | VULN-006 | Path traversal via rglob in results discovery | Medium |
| VULN-007 | VULN-006 | OAuth token refresh race condition (no locking) | Medium |
| VULN-008 | VULN-007 | Stalled continuations counter bypass via spurious subagents | Medium |
| VULN-009 | VULN-008 | OAuth token refresh no request-type branching | Medium |

**Total**: 9 confirmed findings (2 High+, 1 High, 6 Medium)

---

## Per-Finding Fix Strategies

### VULN-001: TLS Certificate Validation Globally Disabled

**Strategy**: Remove the hardcoded `NODE_TLS_REJECT_UNAUTHORIZED=""` from `build_claude_settings()` and make TLS verification configurable with secure defaults. Add a config option `tls.reject_unauthorized` (default `true`) that controls this behavior. For `bedrock_oauth` mode, use the custom CA bundle from `tls.ssl_cert_path` if provided, otherwise use system trust.

**Files to change**:
- `vulnhunter-agent/agent/build_settings.py:88` — Remove `env["NODE_TLS_REJECT_UNAUTHORIZED"] = ""`
- `vulnhunter-agent/agent/config.py` — Add `tls.reject_unauthorized` config option (default `true`)
- `vulnhunter-agent/agent/auth.py:37-43` — Use config to determine verify behavior

**Why this works**: The root cause is the unconditional disabling of Node.js TLS verification. By making it configurable with a secure default and only allowing opt-out with explicit operator action, we restore proper certificate validation for all HTTPS connections (OAuth token endpoint, GitHub API, Anthropic/Bedrock API, telemetry). The custom CA bundle support in `tls.ssl_cert_path` already exists for corporate environments.

---

### VULN-002: Confused Deputy — scan_token Attached to Attacker-Chosen Repo

**Strategy**: Apply path authorization to the primary target repo clone, not just additional repos. Add a config option `clone.allowed_target_repo_prefixes` (list of `owner/repo` or `owner/` prefixes) that restricts which repositories the `scan_token` can be used with. If not configured, default to the organization of the configured `publish.destination_repo` or require explicit configuration.

**Files to change**:
- `vulnhunter-agent/agent/clone.py:98-103` — Pass `allowed_token_path_prefixes` from config instead of `None`
- `vulnhunter-agent/agent/config.py` — Add `clone.allowed_target_repo_prefixes` config option
- `vulnhunter-agent/agent/__main__.py` — Populate the config from CLI/config file

**Why this works**: The confused deputy vulnerability exists because `allowed_path_prefixes=None` disables path authorization for the target repo. By requiring explicit allow-listing of target repositories, the operator's token is only attached to authorized repos. An attacker's repo will fail the path check and the token won't be injected.

---

### VULN-003: Issues Target Repo Defaults to Attacker-Controlled repo_url

**Strategy**: Decouple the scan target repository from the issues destination repository. Add a required config option `issues.target_repo` (or `issues.destination_repo`) that specifies where findings are posted. Validate this against an allowlist. The scan target repo (`target_repo_url`) should only be used for cloning/scanning, not for posting issues.

**Files to change**:
- `vulnhunter-agent/agent/issues.py:856-908` — Use `config.issues.target_repo` instead of `target_repo_url` parameter
- `vulnhunter-agent/agent/config.py` — Add `issues.target_repo` required config option
- `vulnhunter-agent/agent/__main__.py` — Pass the configured issues target repo to `post_issues()`

**Why this works**: The vulnerability exists because the same repo URL is used for both scanning and issue posting. By separating these concerns and requiring an explicit, operator-configured destination for issues (with allowlist validation), an attacker cannot redirect findings to their own repository by controlling the scan target.

---

### VULN-004: Clone Directory Reuse Without Validation (TOCTOU)

**Strategy**: Before reusing an existing clone directory, validate it is a legitimate git repository with the expected remote URL. Add a validation step that runs `git remote get-url origin` and `git rev-parse HEAD` to confirm the clone matches the expected `repo_url`. If validation fails, treat it as a missing clone and re-clone.

**Files to change**:
- `vulnhunter-agent/agent/clone.py:83-88` — Add validation before returning existing clone
- `vulnhunter-agent/agent/clone.py` — Add helper `_validate_existing_clone(target, expected_url) -> bool`

**Why this works**: The TOCTOU vulnerability exists because the existing directory is returned without any validation. By verifying the git remote URL and HEAD commit match expectations, we ensure the directory is a legitimate clone of the intended repository. Attacker-prepared directories will fail validation and be re-cloned.

---

### VULN-005: Prior Results Detection Bypass / Fake Results Injection

**Strategy**: Add cryptographic binding between scan sessions and results directories. Create a signed manifest file (e.g., `.vulnhunt-manifest.json`) in each results directory containing the `scan_id`, timestamp, and HMAC-SHA256 signed with a per-scan key. `_check_no_prior_results` and `_find_results_dir` should validate the manifest before accepting a directory. Also add content structure validation (required files: README.md, poc/, exploit_tests/).

**Files to change**:
- `vulnhunter-agent/agent/runner.py:228-244` — Add manifest validation in `_check_no_prior_results`
- `vulnhunter-agent/agent/runner.py:411-431` — Add manifest validation in `_find_results_dir`
- `vulnhunter-agent/agent/runner.py:398-408` — Generate manifest when creating results directory
- `vulnhunter-agent/agent/config.py` — Add signing key config or derive from scan_id

**Why this works**: The current code only checks directory name pattern and mtime, both attacker-controllable. A signed manifest cryptographically binds the results directory to the scan session, preventing injection of fake results. Content structure validation adds defense-in-depth.

---

### VULN-006: Path Traversal via rglob in Results Discovery

**Strategy**: Replace `Path.rglob()` with `os.walk(followlinks=False)` or add explicit boundary validation after `rglob`. All discovered paths must be verified to be within the intended `owner_dir` (sparse-checkout root) using `path.is_relative_to(owner_dir)` before processing. Reject any paths that escape the boundary.

**Files to change**:
- `vulnhunter-agent/agent/issues_remote_report.py:140-144` — Add boundary check or use `os.walk(followlinks=False)`
- `vulnhunter-agent/agent/issues_remote_report.py:245-249` — Same fix for `download_named_report`

**Why this works**: `Path.rglob()` follows symlinks by default, allowing escape from the sparse-checkout boundary. Using `os.walk(followlinks=False)` prevents symlink following entirely. Alternatively, explicit boundary validation with `is_relative_to()` ensures even if symlinks are followed, escaped paths are rejected.

---

### VULN-007: OAuth Token Refresh Race Condition (No Locking)

**Strategy**: Add an `asyncio.Lock` to serialize token refresh operations. When `get_valid_token()` detects an expired token, acquire the lock, re-check expiry (double-checked locking), and only then call `_refresh()` if still expired. Also add in-flight request deduplication: store the refresh task/future so concurrent callers await the same refresh operation.

**Files to change**:
- `vulnhunter-agent/agent/auth.py:61-78` — Add `_refresh_lock = asyncio.Lock()` and `_refresh_task` field
- `vulnhunter-agent/agent/auth.py:70-78` — Wrap refresh logic in lock with double-check
- `vulnhunter-agent/agent/auth.py:80-113` — Store/return in-flight refresh task

**Why this works**: The race condition exists because multiple concurrent callers can all pass the expiry check and enter `_refresh()` simultaneously. A lock serializes access, and double-checked locking avoids unnecessary waiting. In-flight deduplication ensures only one network request is made even under high concurrency.

---

### VULN-008: Stalled Continuations Counter Bypass via Spurious Subagents

**Strategy**: Add an absolute limit on total continuations (e.g., `MAX_TOTAL_CONTINUATIONS = 100`) independent of the stall counter. Also track "productive work" per continuation (e.g., findings produced, files read, tools called) rather than just task lifecycle events. A continuation cycle with only subagent spawn/complete but no meaningful progress should count as stalled.

**Files to change**:
- `vulnhunter-agent/agent/runner.py:459` — Add `MAX_TOTAL_CONTINUATIONS` constant
- `vulnhunter-agent/agent/runner.py:1163-1181` — Add absolute continuation limit check
- `vulnhunter-agent/agent/runner.py:1163-1181` — Track productive work per cycle (e.g., `result_messages` count, tool calls)

**Why this works**: The current stall counter only triggers on zero-activity cycles. An attacker can bypass it by continuously spawning subagents that start and complete (generating task lifecycle events). An absolute continuation limit bounds total runtime/cost regardless of activity. Productive work tracking ensures only meaningful progress resets the stall counter.

---

### VULN-009: OAuth Token Refresh No Request-Type Branching (Over-Privileged Tokens)

**Strategy**: Implement token downscoping via OAuth 2.0 Token Exchange (RFC 8693) or use separate OAuth clients with minimal scopes per operation type. Create distinct token managers for `scan`, `publish`, `verify`, `reports` operations, each requesting only the scopes needed. The `make_token_manager()` function should accept an operation type and return a manager configured for that scope.

**Files to change**:
- `vulnhunter-agent/agent/auth.py:61-114` — Add `operation_type` parameter to `OAuthTokenManager`
- `vulnhunter-agent/agent/auth.py:116-126` — Modify `make_token_manager()` to create per-operation managers
- `vulnhunter-agent/agent/config.py` — Add per-operation OAuth client configs (client_id/secret per operation)
- `vulnhunter-agent/agent/build_settings.py` — Use operation-specific token manager
- `vulnhunter-agent/agent/issues.py` — Use `reports` token manager for GitHub API calls

**Why this works**: The current architecture uses a single full-privilege token for all operations. By implementing least privilege through token downscoping or separate clients, compromise of one operation's token (e.g., a subagent during scan) does not grant access to other operations (e.g., publishing, verification). This follows the principle of least privilege and limits blast radius.

---

## Exploit Test Results Summary

| Finding | Test File | Result | Action |
|---|---|---|---|
| VULN-001 | test_vuln_001_tls_cert_validation.py | PASS — verify=False allows MITM | Confirmed, proceed to fix |
| VULN-002 | test_vuln_002_confused_deputy.py | PASS — token injected to attacker repo | Confirmed, proceed to fix |
| VULN-003 | test_vuln_003_issues_target_repo.py | PASS — no allowlist validation | Confirmed, proceed to fix |
| VULN-004 | test_vuln_004_clone_toctou.py | PASS — existing dir reused without validation | Confirmed, proceed to fix |
| VULN-005 | test_vuln_005_prior_results_bypass.py | PASS — fake results injectable, mtime controllable | Confirmed, proceed to fix |
| VULN-006 | test_vuln_006_rglob_path_traversal.py | PASS — rglob follows symlinks outside boundary | Confirmed, proceed to fix |
| VULN-007 | test_vuln_007_oauth_race.py | PASS — no locking, concurrent refreshes overwrite | Confirmed, proceed to fix |
| VULN-008 | test_vuln_008_stalled_continuations.py | PASS — stall counter bypassed by subagent activity | Confirmed, proceed to fix |
| VULN-009 | test_vuln_009_oauth_no_branching.py | PASS — single full-privilege token for all ops | Confirmed, proceed to fix |

All 9 findings confirmed with passing exploit tests. Proceeding to fix implementation.