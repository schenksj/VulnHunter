# Sink-Driven Audit Results

## 1. ACTION-SCOPE AUDIT

### Findings: No AWS/GCP/Azure wildcard permissions found
- Searched for: `AllS3Actions`, `AllKMSActions`, `All.*Actions`, `"*"` in IAM bindings, `"*"` in role definitions
- **Result**: No cloud IAM policy constructs found in codebase. This is a Python CLI tool, not a cloud infrastructure deployment.

---

## 2. CREDENTIAL-ISSUING SINK AUDIT

### Finding: OAuth Token Refresh without Request-Type Branching
- **Location**: `auth.py:80-113` — `OAuthTokenManager._refresh()`
- **Callers**: 
  - `OAuthTokenManager.get_valid_token()` at `auth.py:70-78` — called whenever token needed
  - `make_token_manager()` at `auth.py:116-126` — returns `OAuthTokenManager` when `auth_mode=bedrock_oauth`
- **Issue**: `OAuthTokenManager._refresh()` unconditionally requests new access token via client_credentials grant. No branching on request type / access level. Any code path needing a token (read-only scan, write operation, verify mode) gets full credentials.
- **Gate Analysis**:
  - **Gate 1**: REACHABLE — Called from `runner.py:539` during scan initialization
  - **Gate 2a**: NOT ATTACKER-CONTROLLED — Token refresh triggered by agent internally
  - **Gate 3**: OVER-PERMISSIONED — All operations (read-only scan, publish, issues) get same token with full scope. No least-privilege token per operation.
- **Severity**: Medium (CWE-269 / CWE-441)

### Finding: GitHub Token Used for All Operations
- **Location**: `clone.py:98-103` — `inject_token()` attaches token to clone URL
- **Callers**: 
  - `shallow_clone()` at `clone.py:98` — clone target repo
  - `clone_at_commit()` at `clone.py:239` — fetch specific commit
- **Issue**: Same `scan_token` used for both cloning and any additional repo fetches. No distinction between read-only clone and write operations.
- **Gate Analysis**:
  - **Gate 1**: REACHABLE — Used in every scan
  - **Gate 2a**: PARTIALLY ATTACKER-CONTROLLED — Repo URL comes from SG-1 input #1
  - **Gate 3**: CONFUSED DEPUTY — Token attached to attacker-chosen repo on same host (see SG-3 NAV VULN)
- **Severity**: High (CWE-441)

---

## 3. CRYPTOGRAPHIC SINK AUDIT

### Finding: TLS Certificate Verification Disabled for All HTTPS
- **Location**: `build_settings.py:88` — `os.environ["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"`
- **Context**: Build settings applied to all CLI subprocesses (Anthropic API, Bedrock, OAuth, telemetry, GitHub API)
- **Issue**: Disables TLS certificate validation globally for ALL HTTPS connections from the CLI subprocess. Enables MITM attacks on:
  - Anthropic API (credential theft, message injection)
  - Bedrock OAuth token endpoint (token interception)
  - GitHub API (token leakage, repo data manipulation)
- **Gate Analysis**:
  - **Gate 1**: REACHABLE — Set at module import in `build_settings.py`, affects all `subprocess.run()` calls from CLI
  - **Gate 2a**: NOT ATTACKER-CONTROLLED — Hardcoded in build settings
  - **Gate 2b**: NO MITIGATION — Explicitly disables cert validation
  - **Gate 3**: CRITICAL IMPACT — All TLS-protected channels vulnerable to MITM
- **Severity**: High+ (CWE-295 / CWE-319)

### Finding: OAuth Token Storage in Memory Only
- **Location**: `auth.py:66-67` — `self._access_token: str | None = None`, `self._token_expiry: float | None = None`
- **Issue**: Tokens stored in memory only (good), but no secure erasure. Tokens logged in debug at `runner.py:545-549` (prefix/suffix).
- **Gate Analysis**: 
  - **Gate 1**: REACHABLE — Standard operation
  - **Gate 3**: INFORMATIONAL — Not a crypto flaw, but debug logging exposes token metadata
- **Severity**: Informational

---

## 4. SENSITIVE DATA STORAGE AUDIT

### Finding: No Web Storage / Cookie Usage
- Searched for: `sessionStorage.setItem`, `localStorage.setItem`, `document.cookie`
- **Result**: None found. This is a Python backend, not a browser application.

### Finding: GitHub Tokens in Debug Logs
- **Location**: `runner.py:545-549` — Debug logging of token prefix/suffix
- **Issue**: `logger.debug("Token forwarded to SDK: %s...%s (len=%d)", prefix, suffix, len(auth_token))`
- **Gate Analysis**:
  - **Gate 1**: REACHABLE — Runs on every scan
  - **Gate 3**: LOW IMPACT — Only prefix/suffix, not full token. Debug level only.
- **Severity**: Low (CWE-532)

---

## 5. CONCURRENCY / RACE CONDITION AUDIT

### Finding: OAuth Token Refresh Race Condition
- **Location**: `auth.py:70-113` — `OAuthTokenManager.get_valid_token()` / `_refresh()`
- **Pattern**: No locking on token refresh. Multiple concurrent subagents can trigger simultaneous refresh.
- **Code**: 
  ```python
  def get_valid_token(self) -> str:
      if self._access_token is None or self._token_expiry is None or time.time() >= self._token_expiry:
          return self._refresh()  # No lock!
  ```
- **Impact**: Concurrent refreshes waste API quota, may cause token thrashing. Not a security issue per se but availability concern.
- **Severity**: Low (CWE-362)

### Finding: Stalled Continuations Counter Race
- **Location**: `runner.py:1169-1180` — `stalled_continuations` counter reset logic
- **Pattern**: `TaskStartedMessage` resets counter, but spurious subagent dispatches can keep counter at 0 indefinitely
- **Gate Analysis**: See SG-5 LOG VULN-005
- **Severity**: Medium (CWE-367)

### Finding: Git Clone Reuse Without Validation
- **Location**: `clone.py:83-88` — `if target.exists(): if not re_clone: return target`
- **Pattern**: TOCTOU between check and use. Not strictly async but race condition with local FS.
- **Gate Analysis**: See SG-6 NAV VULN
- **Severity**: Medium (CWE-367)

---

## 6. RATE-LIMIT / ATTEMPT-COUNTER AUDIT

### Findings: No Session-Based Rate Limiting
- Searched for: `session.setAttribute`, `session.set`, `req.session.`, `HttpSession` with `attempt`, `count`, `limit`, `tries`, `lockout`, `max`
- **Result**: No session-based attempt counters found. This is a CLI tool, not a web server.

### Finding: GitHub API Rate Limit Handling
- **Location**: `issues_fetch.py`, `issues_remote_report.py` — Pagination with `max_comment_pages`, `max_timeline_bytes`, `max_event_pages` from config
- **Pattern**: Bounds checking on API pagination (good defense against resource exhaustion)
- **Gate Analysis**: 
  - **Gate 1**: REACHABLE — Used in issues stage
  - **Gate 3**: DEFENSIVE — Limits prevent unbounded API consumption
- **Severity**: Code Smell (Defensive, not a vulnerability)

---

## Summary of Sink-Driven Findings

| ID | Finding | Location | Severity | Class |
|----|---------|----------|----------|-------|
| SD-001 | TLS cert validation globally disabled | `build_settings.py:88` | High+ | LOG (CWE-295) |
| SD-002 | OAuth token refresh no request-type branching | `auth.py:80-113` | Medium | NAV (CWE-441) |
| SD-003 | GitHub token used for all operations (confused deputy) | `clone.py:98-103` | High | NAV (CWE-441) |
| SD-004 | OAuth token refresh race condition | `auth.py:70-113` | Low | LOG (CWE-362) |
| SD-005 | Stalled continuations counter bypass | `runner.py:1169-1180` | Medium | LOG (CWE-367) |
| SD-006 | Git clone reuse TOCTOU | `clone.py:83-88` | Medium | NAV (CWE-367) |
| SD-007 | GitHub token in debug logs | `runner.py:545-549` | Low | LOG (CWE-532) |

**Note**: SD-001 (TLS disabled) was also found by SG-5 LOG agent as VULN-001. SD-005 found by SG-5 LOG as VULN-005. SD-003 overlaps with SG-3 NAV VULN. These confirmations strengthen the findings.