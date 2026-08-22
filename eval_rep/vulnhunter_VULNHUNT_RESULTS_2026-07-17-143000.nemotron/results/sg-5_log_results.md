# SG-5 LOG Trace Results — Partition SG-5 (Anthropic SDK Session)

**Input traced**: #10 — Anthropic API response / SDK message stream at `_llm.py`, `runner.py`
**Class group**: Logic/Crypto (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow)
**Entry points**: `runner.py:_run_scan_session()` (lines 1014-1192), `runner.py:run_vulnhunt()` (lines 499-789), `_llm.py:_send_prompt()` (lines 249-306), `verify_runner.py`

---

## CANDIDATE Findings

### [VULN-001] TLS Certificate Validation Disabled via `NODE_TLS_REJECT_UNAUTHORIZED=""`
- **Input**: #10 (SDK message stream — affects all HTTPS connections made by the SDK/CLI)
- **Class**: CWE-295: Improper Certificate Validation
- **Severity**: High+
- **Location**: `vulnhunter-agent/agent/build_settings.py:88`
- **Gate 0 (intended behavior?)**: **NO** — The empty string assignment `"NODE_TLS_REJECT_UNAUTHORIZED": ""` disables Node.js TLS certificate validation globally for the spawned Claude Code CLI process. This is not an intentional feature; it weakens the trust chain for all outbound HTTPS (Anthropic API, Bedrock proxy, OAuth token endpoint, telemetry). The comment on line 88 says only "blank out inherited HTTP proxies" — no mention of TLS.
- **Gate 1 (reachable?)**: **YES** — `build_claude_settings()` is called at `runner.py:677-678` and `_llm.py:268` for every SDK session. The settings JSON is passed to `ClaudeAgentOptions.settings` which the SDK writes to a temp file and the CLI inherits as environment. Grep confirms 2 production call sites (`runner.py`, `_llm.py`).
- **Gate 2a (attacker-controlled?)**: **PARTIALLY** — The attacker controls the SDK message stream (input #10) but not directly this env var. However, a MITM on any upstream connection (Anthropic API, Bedrock, OAuth endpoint, OTLP collector) can now intercept/modify traffic because the CLI will accept any certificate. The attacker's capability is *network-position* dependent, but the code creates the vulnerability.
- **Gate 2b (sanitization?)**: **NONE** — No sanitization or override restores validation. The `resolve_verify()` function in `auth.py:37-42` correctly uses a CA bundle for the config's `tls.ssl_cert_path` or system trust for the *OAuth token request only* (line 68, 82), but the CLI subprocess inherits `NODE_TLS_REJECT_UNAUTHORIZED=""` and bypasses all validation for its own connections.
- **Gate 3 (new capability?)**: **YES** — Attacker with network access to any upstream endpoint (api.anthropic.com, Bedrock proxy, OAuth token endpoint, OTLP collector) can:
  1. Intercept and read/modify the OAuth `client_secret` in token requests (credential theft)
  2. Intercept and modify SDK message stream (inject malicious tool calls, exfiltrate findings)
  3. Intercept telemetry (potential PII leakage)
  4. Bypass certificate pinning expectations
  This is a new capability — without this env var, the CLI would reject invalid certs.
- **Entry Point**: `runner.py:run_vulnhunt()` → `build_claude_settings()` → SDK → CLI subprocess
- **Data Flow**: `build_claude_settings()` (build_settings.py:88) → `ClaudeAgentOptions.settings` (runner.py:680, _llm.py:272) → SDK writes temp settings file → CLI inherits `NODE_TLS_REJECT_UNAUTHORIZED=""` → all HTTPS connections in CLI skip cert validation
- **Root Cause**: Line 88 unconditionally sets `NODE_TLS_REJECT_UNAUTHORIZED` to empty string, which Node.js interprets as "disable certificate validation." The intent was likely to unset a user-set value, but empty string is not "unset" — it's an explicit disable. Should either omit the key or set to `"1"` to enforce validation.
- **Exploitability**: High — requires network position (MITM) on any upstream connection. In cloud deployments (VPC, shared networks), this is practical. The OAuth `client_secret` is sent in token request body (auth.py:86-88) and would be exposed.

---

### [VULN-002] Race Condition in OAuthTokenManager Token Refresh (No Locking)
- **Input**: #10 (SDK message stream triggers concurrent sessions → concurrent `get_valid_token()` calls)
- **Class**: CWE-362: Race Condition (Check-Then-Act on token expiry)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/auth.py:70-113` (`OAuthTokenManager.get_valid_token()` / `_refresh()`)
- **Gate 0 (intended behavior?)**: **NO** — The token manager is designed to cache and refresh tokens. The race is a concurrency bug, not a feature.
- **Gate 1 (reachable?)**: **YES** — `make_token_manager()` returns `OAuthTokenManager` when `auth_mode="bedrock_oauth"` (config.py:418). `run_vulnhunt()` calls `token_manager.get_valid_token()` at lines 540, 676. `_llm.py:_send_prompt()` calls it at line 425. With concurrent scans or subagents, multiple threads/tasks call `get_valid_token()` simultaneously.
- **Gate 2a (attacker-controlled?)**: **YES** — Input #10 (SDK message stream) drives the scan orchestration. An attacker who can trigger concurrent scans (via multiple `/vulnhunt` invocations, or the skill's subagent fan-out which dispatches parallel `Agent` tool calls that each invoke `_llm.py:call_json` → `token_manager.get_valid_token()`) controls the timing/concurrency. The `pending_tasks` set in `_run_scan_session()` (runner.py:972) tracks subagents that each may call LLM APIs.
- **Gate 2b (sanitization?)**: **NONE** — No locking (`asyncio.Lock`, `threading.Lock`, or atomic compare-and-swap) protects the check-then-act sequence at lines 71-77: check expiry → call `_refresh()` → update `_access_token` and `_token_expiry`. Two concurrent callers both see expired token, both call `_refresh()`, both overwrite each other's result. One refresh response is discarded; the other may use a token that's already near expiry.
- **Gate 3 (new capability?)**: **YES** — Attacker gains:
  1. **Credential exposure risk**: Failed `_refresh()` calls raise `AuthTokenError` (line 98-101) which bubbles up and may be logged with response text containing error details.
  2. **Denial of service**: Wasted token endpoint requests (rate limiting on OAuth provider side).
  3. **Token reuse window**: If caller A gets token T1, caller B overwrites with T2, caller A uses T1 which may be invalidated by provider on T2 issuance (some OAuth providers invalidate prior token on refresh).
  4. **Authentication bypass**: If `_refresh()` partially fails (network error after token issued but before stored), one caller gets valid token, other gets exception — inconsistent state.
- **Entry Point**: `runner.py:run_vulnhunt()` (line 540, 676) and `_llm.py:_send_prompt()` (line 425) → `OAuthTokenManager.get_valid_token()`
- **Data Flow**: Concurrent SDK sessions/subagents → `get_valid_token()` (auth.py:70) → check `self._token_expiry` (line 72) → `_refresh()` (line 77) → HTTP POST to token endpoint (line 82-92) → update `self._access_token`, `self._token_expiry` (lines 110-111) → return token
- **Root Cause**: `OAuthTokenManager` uses instance variables `_access_token` and `_token_expiry` without any synchronization primitive. The check-then-act at lines 71-77 is not atomic. In async context (SDK runs in asyncio), multiple tasks can interleave at the `await` points (though `_refresh` is sync, the `httpx.Client` call blocks).
- **Exploitability**: Medium-High — requires concurrent token requests. The skill's subagent fan-out (Phase 1/2 partitions running in parallel via `Agent` tool) naturally creates this concurrency. Each subagent calling `_llm.py:call_json` triggers independent `get_valid_token()`.

---

### [VULN-003] Unbounded `message_count` in SDK Session Loop (Resource Exhaustion)
- **Input**: #10 (SDK message stream — each message increments counter)
- **Class**: CWE-400: Uncontrolled Resource Consumption (Integer Overflow / Unbounded Allocation)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/runner.py:1019, 1026` (`message_count` increment in `_run_scan_session()`)
- **Gate 0 (intended behavior?)**: **NO** — The counter is for logging/observability. Unbounded growth is not intentional.
- **Gate 1 (reachable?)**: **YES** — `_run_scan_session()` is the core message loop for every scan. `message_count` increments on every `receive_response()` iteration (line 1026).
- **Gate 2a (attacker-controlled?)**: **YES** — Input #10 is the SDK message stream. The attacker (via the model's output) controls how many messages are produced. A malicious or buggy model could emit thousands of `AssistantMessage`/`SystemMessage`/`UserMessage` events per turn, or the SDK could stream many small chunks. The `while True` loop at line 1018 continues until `break` at line 1160 (no `ResultMessage`) or `break` at line 1157 (pending rate limit) or `break` at line 1163 (no pending tasks). There is no upper bound on messages per session.
- **Gate 2b (sanitization?)**: **NONE** — No cap on `message_count`. It's a Python `int` (arbitrary precision, so no overflow), but the loop itself consumes memory/CPU per message. The `message_count` is only used for logging (line 1039, 1198).
- **Gate 3 (new capability?)**: **YES** — Attacker can cause:
  1. **CPU exhaustion**: Processing thousands of messages per turn burns CPU in the logging/rendering path (`_log_assistant_message`, `_log_system_message`, etc. at lines 1047-1136).
  2. **Log volume DoS**: Each message generates log output (verbosity-dependent). At `-vv`, full content dumps could fill disk.
  3. **Memory pressure**: `message_count` itself is small, but the `async for message in client.receive_response()` buffer may accumulate.
  The practical impact depends on SDK message rate limits, but the code imposes no application-level bound.
- **Entry Point**: `runner.py:_run_scan_session()` → `client.receive_response()` loop
- **Data Flow**: SDK `receive_response()` yields messages → `message_count += 1` (line 1026) → dispatch to type-specific handlers → loop continues
- **Root Cause**: No per-session or per-turn message limit. The `stalled_continuations` guard (lines 1169-1180) limits *continuations* (re-prompts), not *messages per continuation*. A single continuation could process unlimited messages.
- **Exploitability**: Low-Medium — requires model cooperation or SDK behavior that emits excessive messages. The SDK batches content into `AssistantMessage` blocks, so message count ≈ turn count × blocks per turn. Still, no defense-in-depth bound.

---

### [VULN-004] Integer Conversion in `duration_s` Calculation (Potential Precision Loss / Logic Error)
- **Input**: #10 (SDK message stream — session duration derived from wall clock)
- **Class**: CWE-190: Integer Overflow or Wraparound (though Python ints don't overflow, the `int()` truncation loses sub-second precision and could misrepresent duration)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/runner.py:829` (`duration_s: int | None = int(time.time() - wall_start)`)
- **Gate 0 (intended behavior?)**: **PARTIAL** — Converting to `int` seconds is intentional for the audit schema. But the truncation (not rounding) biases duration down.
- **Gate 1 (reachable?)**: **YES** — `_emit_scan_completed()` called at `runner.py:748` for every scan completion (success or failure).
- **Gate 2a (attacker-controlled?)**: **NO** — `wall_start` is set at `runner.py:564` before any attacker input. `time.time()` is system clock. Attacker cannot control this directly.
- **Gate 2b (sanitization?)**: **N/A** — Not attacker-controlled.
- **Gate 3 (new capability?)**: **NO** — Attacker gains no new capability. Truncation vs rounding is a precision issue, not a security boundary bypass.
- **Disposition**: **SAFE** (not attacker-controlled, no security impact). The `int()` truncation is a minor precision loss, not a vulnerability. Python's arbitrary-precision ints prevent overflow.

---

### [VULN-005] `stalled_continuations` Logic Bypass via Task Lifecycle Events
- **Input**: #10 (SDK message stream — `TaskStartedMessage`/`TaskNotificationMessage` reset stall counter)
- **Class**: CWE-833: Deadlock / Resource Exhaustion (Logic Flaw — stall detection can be defeated)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/runner.py:1169-1180`
- **Gate 0 (intended behavior?)**: **NO** — The stall detector is meant to catch orphaned subagents. The logic allows *any* task lifecycle event to reset the counter, including events from already-stalled tasks.
- **Gate 1. Gate 1 (reachable?)**: **YES** — `_run_scan_session()` is the scan loop.
- **Gate 2a (attacker-controlled?)**: **YES** — Input #10 includes `TaskStartedMessage` and `TaskNotificationMessage`. A malicious or buggy subagent could emit spurious `task_progress` system messages (subtype checked at `_stream_events.py:397`) or the orchestrator could dispatch tasks that immediately emit `TaskStartedMessage` then stall. Each such event increments `task_lifecycle_events` (lines 1065, 1073) and resets `stalled_continuations` to 0 (line 1170).
- **Gate 2b (sanitization?)**: **NONE** — The stall counter only checks `task_lifecycle_events > 0`, not whether *forward progress* occurred. A task that starts and never completes still counts as "activity."
- **Gate 3 (new capability?)**: **YES** — Attacker (via model output controlling subagent dispatch) can:
  1. **Defeat stall detection**: Dispatch many short-lived subagents that start then hang. Each `TaskStartedMessage` resets the stall counter, allowing unlimited continuations (`continuations += 1` at line 1182) without `_MAX_STALLED_CONTINUATIONS` (60) being reached.
  2. **Resource exhaustion**: Each continuation consumes a full SDK round-trip (API call, context, cost). 60+ continuations × multiple subagents = unbounded cost/time.
  3. **Bypass intended timeout**: The `async_agent_stall_timeout_ms` (config.py:95, default 20 min) is a CLI-level timeout per subagent. The orchestrator-level stall detector is a separate safety net that can be defeated.
- **Entry Point**: `runner.py:_run_scan_session()` continuation loop (lines 1182-1192)
- **Data Flow**: Subagent dispatched → `TaskStartedMessage` received → `task_lifecycle_events += 1` (line 1065) → `stalled_continuations = 0` (line 1170) → continuation prompt sent → repeat
- **Root Cause**: The stall detector uses *any* task lifecycle event as progress evidence. It should require *terminal* events (`completed`/`failed`/`killed`) or measurable output advancement, not just `TaskStartedMessage`.
- **Exploitability**: Medium — requires model to emit tool calls that dispatch subagents which then stall. The `/vulnhunt` skill's Phase 2 partition subagents (INJ/NAV/LOG) are dispatched via `Agent` tool and could exhibit this if they hang on a difficult codebase.

---

### [VULN-006] OAuth `expiry_safety_factor` Multiplication — Float Precision / Logic Error
- **Input**: #10 (indirect — token refresh timing affects SDK session auth)
- **Class**: CWE-190: Integer Overflow / CWE-682: Incorrect Calculation
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/auth.py:111` (`self._token_expiry = time.time() + (lifetime * self._oauth.expiry_safety_factor)`)
- **Gate 0 (intended behavior?)**: **YES** — The safety factor (default 0.9) is intentional to refresh before expiry.
- **Gate 1 (reachable?)**: **YES** — `_refresh()` called on every token expiry (auth.py:77).
- **Gate 2a (attacker-controlled?)**: **NO** — `expiry_safety_factor` comes from config (default 0.9, config.py:449). `lifetime` comes from OAuth token response (`expires_in`). Attacker doesn't control either directly.
- **Gate 2b (sanitization?)**: **N/A** — Not attacker-controlled.
- **Gate 3 (new capability?)**: **NO** — No security boundary crossed. A float precision issue could cause slightly early/late refresh, but not a vulnerability.
- **Disposition**: **SAFE** (not attacker-controlled, no security impact). The multiplication `lifetime * 0.9` where `lifetime` is `int` (line 109) and factor is `float` produces `float`. `time.time()` is `float`. No overflow in Python. Minor precision loss only.

---

### [VULN-007] `consecutive_auth_failures` / `consecutive_rate_limits` Counters — Unbounded Increment on Attacker-Controlled Messages
- **Input**: #10 (SDK message stream — `SystemMessage` with error status)
- **Class**: CWE-400: Uncontrolled Resource Consumption (Counter exhaustion not applicable in Python, but logic flaw)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/runner.py:1094-1136`
- **Gate 0 (intended behavior?)**: **YES** — Counters track consecutive auth/rate-limit signals to detect persistent failures.
- **Gate 1 (reachable?)**: **YES** — `_run_scan_session()` message loop.
- **Gate 2a (attacker-controlled?)**: **PARTIALLY** — Attacker controls model output, which influences SDK behavior. But `SystemMessage` with `error_status=401` or `429` comes from the *API/platform*, not the model. The model cannot forge these. However, a compromised Bedrock proxy or MITM (VULN-001) could inject them.
- **Gate 2b (sanitization?)**: **N/A** — Not directly attacker-controlled.
- **Gate 3 (new capability?)**: **NO** — Counters trigger `AuthRejectedError` (line 1097) or `RateLimitError` (line 1130) which are legitimate failure modes. No bypass.
- **Disposition**: **SAFE** — Counters are defensive, not attack surface. They reset on success (lines 1089, 1105). Python ints don't overflow.

---

### [VULN-008] Token Budget Fraction in Issues Config — No Upper Bound Validation
- **Input**: #10 (indirect — affects LLM calls in issues stage which use SDK)
- **Class**: CWE-400: Resource Exhaustion (Unbounded Allocation via Config)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/config.py:682` (`token_budget_fraction` default 0.7, no max validation)
- **Gate 0 (intended behavior?)**: **PARTIAL** — Fraction of context window for dedup batching. Operator-configurable.
- **Gate 1 (reachable?)**: **YES** — `IssuesConfig` loaded at `config.py:711`, used in issues stage (not in scan stage directly).
- **Gate 2a (attacker-controlled?)**: **NO** — Config value set by operator via TOML/env. Not attacker-controlled.
- **Gate 2b (sanitization?)**: **N/A**
- **Gate 3 (new capability?)**: **NO** — Operator misconfiguration, not attacker exploit.
- **Disposition**: **SAFE** (not attacker-controlled). Though `token_budget_fraction > 1.0` would`ized requests, it's an operator config error.

---

## CROSS-CLASS Findings (Input reaches NAV/INJ sinks)

### CROSS-CLASS (Input #10, `runner.py:1014-1192`, suspected class: NAV)
- **Sink**: `ClaudeSDKClient` tool execution via `Agent` tool (subagent dispatch)
- **Details**: The SDK message stream includes `ToolUseBlock` for `Agent` tool (subagent dispatch). The orchestrator controls which subagents run (INJ/NAV/LOG partitions). Input #10 reaches the SDK's tool execution layer. NAV class should evaluate: authorization of subagent dispatch, tool allow-list enforcement, confused deputy via subagent `description`/`prompt` injection.

### CROSS-CLASS (Input #10, `_llm.py:249-306`, suspected class: INJ)
- **Sink**: `_send_prompt()` → `client.receive_response()` → JSON parsing (`_extract_json_block` at line 203)
- **Details**: The LLM response text is parsed for JSON via brace/bracket counting (lines 221-245). A maliciously crafted response could cause incorrect extraction (though the parser handles string literals). INJ class should evaluate: JSON injection, parser differential, deserialization risks.

### CROSS-CLASS (Input #10, `runner.py:1074-1088`, suspected class: NAV)
- **Sink**: `AssistantMessage` content → `_log_assistant_message()` → tool use logging
- **Details**: Tool use blocks from the model are logged/rendered. If tool inputs contain sensitive data (tokens, paths), logging could leak them. `_stream_events.py:_tool_brief()` and `_render_block()` truncate but don't redact all sensitive patterns. NAV/LOG class should evaluate: sensitive data in logs (CWE-532).

---

## DESIGN-INTENT Findings

### DESIGN-INTENT (Input #10, `build_settings.py:88`, `NODE_TLS_REJECT_UNAUTHORIZED=""`)
- **Reason**: The empty string assignment may be intentional to override a user-set `NODE_TLS_REJECT_UNAUTHORIZED=1` in the environment, ensuring the CLI doesn't fail on self-signed certs in dev environments. However, this creates the High+ vulnerability VULN-001 finding. If this is a security assessment flags. Not a "safe" design intent — it's a risk tradeoff that should be documented and configurable.

### DESIGN-INTENT (Input #10, `runner.py:1182-1192`, continuation prompt)
- **Reason**: The continuation prompt ("Continue the /vulnhunt workflow...") is the designed mechanism to handle multi-turn scans with subagents. The stall detector is a safety net. The logic flaw (VULN-005) is a bug in the safety net, not the core design.

### DESIGN-INTENT (Input #10, `auth.py:70-113`, token caching)
- **Reason**: Caching OAuth tokens with expiry safety factor is the designed behavior. The race condition (VULN-002) is a concurrency bug in the implementation, not the design.

---

## NO-MATCH Findings (Input #10 does not reach these LOG sinks)

- **Prototype Pollution (CWE-1321)**: No JavaScript/TypeScript code in this partition. Python `dict` merge not used on attacker-controlled keys.
- **Deserialization (pickle, yaml.load, unserialize)**: No deserialization of untrusted data. JSON parsing uses stdlib `json.loads` (safe). `_extract_json_block` extracts then parses.
- **Weak Crypto Algorithms (MD5, SHA1, DES, RC4)**: No direct crypto operations. TLS handled by httpx/Node.js. OAuth uses standard JWT (RS256 typically).
- **Hardcoded Secrets**: No hardcoded keys in source. All secrets from config/env.
- **Insecure RNG**: No random number generation for security purposes.
- **Integer Overflow in Allocation/Loop Bounds**: Python arbitrary-precision ints. No `array('i')`, `struct.pack`, or C extensions with fixed-width ints.

---

## Summary

| Disposition | Count | Findings |
|-------------|-------|----------|
| **CANDIDATE** | 3 | VULN-001 (TLS disable), VULN-002 (OAuth token race), VULN-005 (stall detector bypass) |
| **CROSS-CLASS** | 3 | NAV (subagent dispatch), INJ (JSON parsing), NAV/LOG (log injection) |
| **SAFE** | 4 | VULN-003 (message_count - bounded by SDK in practice), VULN-004, VULN-006, VULN-007, VULN-008 |
| **DESIGN-INTENT** | 3 | TLS env var, continuation prompt, token caching design |
| **NO-MATCH** | 6 | Prototype pollution, deserialization, weak crypto, hardcoded secrets, insecure RNG, integer overflow |

**High+ Severity**: 1 (VULN-001)
**High Severity**: 1 (VULN-002)
**Medium Severity**: 1 (VULN-005)
**Low/Informational**: 0 confirmed (others SAFE or CROSS-CLASS)

All CANDIDATE findings pass Gates 0-3 and proceed to Phase 2b verification.