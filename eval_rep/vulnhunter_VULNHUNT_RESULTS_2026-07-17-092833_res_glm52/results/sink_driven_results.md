# Sink-Driven Audit Results

**Codebase**: vulnhunter (Python + Bash CLI tools)
**Date**: 2026-07-17
**Audits**: Action-Scope, Credential-Issuing Sink, Cryptographic Sink, Sensitive Data Storage, Concurrency/Race, Rate-Limit/Attempt-Counter

---

## 1. ACTION-SCOPE AUDIT (SDK Tool Allow-List / Permission-Mode)

### CANDIDATE 1: Read-only scan path in harness includes Bash/Write/Edit with acceptEdits

- **Input**: `readonly` parameter on `scan_folder()` / `scan_folder_with_retry()` / `scan_targets()`
- **Class**: CWE-732 (Incorrect Permission Assignment for Critical Resource) / CWE-250 (Execution with Unnecessary Privileges)
- **Severity**: Medium
- **Location**: `harness/local_harness/scan.py:206-224`
- **Gate 0 (intended behavior?)**: No — the `readonly` flag is meant to constrain the scan to read-only operation, but the tool list is not affected by it. The operator's intent (read-only) is violated by the implementation (Bash still available).
- **Gate 1 (reachable?)**: Yes — `scan_folder` is called from `scan_folder_with_retry` (line 304) which is called from `scan_targets` (line 341) which is called from `harness/local_harness/batch/run.py:97` (production CLI entry point `vulnhunt scan --readonly`).
- **Gate 2a (attacker-controlled?)**: The `readonly` flag is operator-controlled via `--readonly` CLI flag. The cwd (`folder_path`) is a cloned repo whose content is attacker-controllable (the repo being scanned). The model with Bash+Write+Edit+acceptEdits can execute arbitrary shell commands and modify files within the clone dir.
- **Gate 2b (sanitization?)**: The `readonly` flag only appends a prompt suffix (lines 197-201): `"  Perform a read-only scan, skip instructions related to getting dependencies and executing code"`. This is advisory prompt text, NOT a tool-level enforcement. The `--allowedTools` list (line 210) is hardcoded to `["Read", "Write", "Edit", "Bash", "Agent"]` regardless of `readonly`. The `--permission-mode` is hardcoded to `"acceptEdits"` (line 211), which auto-approves file edits. No sanitization between the `readonly` flag and the tool list.
- **Gate 3 (new capability?)**: With `--readonly`, the operator expects no code execution. The model still has Bash (arbitrary command execution) and Write/Edit (file modification) with acceptEdits (auto-approval). The scanned repo content is attacker-controllable — a malicious repo could contain prompt-injection content that steers the model to execute Bash commands. Without `--readonly`, the same tools are present, so the attacker gains no NEW capability vs the non-readonly path. However, the operator's security expectation (read-only = no execution) is violated. This is a defense-in-depth failure, not a new capability.
- **Entry Point**: `vulnhunt scan --readonly` CLI command (`harness/local_harness/batch/run.py:cmd_scan`)
- **Data Flow**: `batch/run.py:97` passes `readonly=args.readonly` -> `scan_targets(readonly=readonly)` (scan.py:320) -> `scan_folder_with_retry(readonly=readonly)` (scan.py:341) -> `scan_folder(readonly=readonly)` (scan.py:177) -> prompt suffix appended (scan.py:197-201) BUT tool list unchanged (scan.py:210: `"Read", "Write", "Edit", "Bash", "Agent"`) and permission mode unchanged (scan.py:211: `"acceptEdits"`)
- **Root Cause**: The `readonly` parameter modifies only the prompt text, not the SDK tool allow-list or permission mode. The hardcoded `--allowedTools` always includes Bash/Write/Edit, and `--permission-mode` is always `acceptEdits`. Compare with the agent layer (`agent/runner.py:644-654`) which strips Bash unconditionally from `effective_tools` and only re-adds it when `enable_bash=True` is explicitly passed via CLI — the agent layer is properly designed; the harness layer is not.
- **Exploitability**: A malicious scanned repo could contain prompt-injection content in source files, README, or configuration that steers the model to use Bash or Edit tools. Since `acceptEdits` auto-approves file operations and Bash is in the allow-list, no human confirmation is needed. The `readonly` prompt suffix is advisory and trivially bypassed by prompt injection. The model runs with `cwd=folder_path` (the clone), so Bash commands execute within the clone directory.

### Audit 1 — Other locations checked (SAFE):

- **`agent/runner.py:644-654,689-691`**: Strips Bash unconditionally from `effective_tools`; re-adds only with `--enable-bash` CLI flag (no config-file knob). `permission_mode` defaults to `acceptEdits` (config.py:547) but Bash is absent from the tool list by default, so acceptEdits only auto-approves Edit/Write within the sandbox. The `build_settings.py` sandbox restricts filesystem to `.` (cwd). SAFE — properly designed.
- **`agent/verify_runner.py:75-82,266-280`**: `_VERIFY_ALLOWED_TOOLS` is `("Read", "Write", "Edit", "Glob", "Grep", "Agent")` — no Bash, no CLI flag to widen. `permission_mode=config.scan.permission_mode` (acceptEdits) but without Bash, acceptEdits only auto-approves file edits within the sandbox. SAFE.
- **`agent/_llm.py:270-280`**: `tools=[]`, `allowed_tools=[]`, `permission_mode="bypassPermissions"`. No tools in the allow-list, so bypassPermissions is moot (nothing to bypass). The cwd is a `tempfile.TemporaryDirectory`. SAFE — no capability granted.
- **`harness/local_harness/benchmark/analyze_misses.py:262-274`**: `--allowedTools "Read" "Bash(grep:*)" "Bash(wc:*)" ...` with `--permission-mode acceptEdits`. Bash is scoped to specific read-only subcommands (grep, wc, ls, find, head, tail, cat). No Write/Edit in the list, so acceptEdits has nothing to auto-approve. SAFE.

---

## 2. CREDENTIAL-ISSUING SINK AUDIT (Token Injection / Confused Deputy)

### All callers of `inject_token` checked:

**SAFE — `agent/clone.py:98-103` (`shallow_clone`)**: Passes `allowed_token_path_prefixes` to `inject_token`. When `None` (default), no path restriction — used for the operator-supplied target repo (trusted). When an iterable (possibly empty), path-restricted. The `__main__.py:902-909` call for the target repo passes no `allowed_token_path_prefixes` (None = trusted operator repo). Correct by design.

**SAFE — `agent/clone.py:239-244` (`clone_at_commit`)**: Same pattern as `shallow_clone`. Forwards `allowed_token_path_prefixes` to `inject_token`. Correct.

**SAFE — `agent/verify_resolve.py:148-155` (`clone_additional_repo`)**: Passes `allowed_token_path_prefixes` (default `()` = empty tuple = no token attached) to `shallow_clone`. This is the attacker-controllable path (GitHub issue comments -> repo hints -> clone). The empty default means no token is injected for additional repos unless explicitly authorized. `authorized_token_path_prefixes()` (verify_resolve.py:103-122) computes authorized prefixes from operator config (repo_aliases + token_path_prefixes). Correct confused-deputy guard.

**SAFE — `agent/publish.py:253-257`**: `inject_token(publish.destination_repo, get_github_token("reports", config), config.github.host)` — no `allowed_path_prefixes`. `publish.destination_repo` is operator-configured (TOML/env). `_validate_token_compatibility` (publish.py:188-211) checks host match before publish. Gate 0: this is the application's designed purpose — cloning the operator's configured destination repo with the operator's token. Not attacker-controllable.

**SAFE — `agent/issues_remote_report.py:108` (`download_latest_report`)**: `inject_token(publish.destination_repo, token, config.github.host)` — no `allowed_path_prefixes`. `publish.destination_repo` is operator-configured. Gate 0: designed purpose — downloading the latest report from the operator's configured publish destination. Not attacker-controllable.

**SAFE — `agent/issues_remote_report.py:211-213` (`download_named_report`)**: Same pattern. `publish.destination_repo` is operator-configured. Not attacker-controllable.

### Summary: No confused-deputy candidates. The credential-scope guard (`_path_is_authorized` prefix match in `_url.py:63-77`) is correctly applied for all attacker-controllable paths (additional-repos clone). Operator-configured URLs (publish.destination_repo, target repo) are trusted by design and use `allowed_path_prefixes=None` (host-match only). Empty-prefix-set correctly maps to no token injection for additional repos.

---

## 3. CRYPTOGRAPHIC SINK AUDIT

### All crypto/PRNG API calls checked:

**SAFE — `agent/audit.py:80` (`secrets.token_bytes(10)`)**: Used for ULID random component (80-bit). `secrets` module uses cryptographic PRNG. Context: audit event ID generation (uniqueness). Not security-sensitive (no auth, no signature). Correct use of cryptographic PRNG.

**SAFE — `agent/issues_dedup.py:147` (`secrets.token_hex(8)`)**: Used for nonce-delimited DATA envelope (prompt-injection defense, CWE-1427). `secrets` module uses cryptographic PRNG. Context: prompt-injection delimiter nonce. Correct use of cryptographic PRNG — a 16-char hex nonce (64 bits) is sufficient to prevent delimiter forging.

**SAFE — `agent/verify.py:1061` (`hashlib.sha256`)**: Used for safe directory name derivation when a repo hint contains unsafe characters. Non-security-sensitive context (filesystem path sanitization). Not used for auth, signatures, or integrity verification. Correct use.

**SAFE — `agent/issues_extract.py:121` (`hashlib.sha256`)**: Used for idempotency key (`{location}|{cwe}|{root_cause}` -> 16-char hex prefix). Non-security-sensitive context (cross-scan correlation marker). Correct use.

**SAFE — `vulnhunter-fix/scripts/parse_results.py:43`, `issue_intake.py:193`, `vulnhunter_fix/delivery.py:342`, `graph/build.py:73`**: All use `hashlib.sha256` for non-security-sensitive idempotency keys / graph node IDs. Correct use.

**No `random.` module, no `Math.random`, no `hmac`, no `ssl.` in production code for security-sensitive purposes.**

### CANDIDATE 2 (LOW): `is_at_commit` prefix match without full hash comparison

- **Input**: `commit_hash` from benchmark source URL
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Severity**: Low
- **Location**: `harness/local_harness/clone.py:36`
- **Gate 0 (intended behavior?)**: The function is designed to check if an existing clone is at the expected commit. Using a prefix match is a design choice for short-SHA comparison, not the application's core security function.
- **Gate 1 (reachable?)**: Yes — called from `clone_at_commit` (clone.py:52), which is called from `harness/local_harness/benchmark/run.py` for benchmark clone reuse.
- **Gate 2a (attacker-controlled?)**: The `commit_hash` comes from a benchmark source URL (`https://github.com/{org}/{repo}/tree/{commit_hash}`) parsed in `parse_source_url` (clone.py:16-20). In the benchmark harness context, this is operator-configured (benchmark config file), not attacker-controlled.
- **Gate 2b (sanitization?)**: N/A — CWE-345 does not require attacker-controlled input. The integrity check is weak: `result.stdout.strip().startswith(commit_hash[:8])` compares only the first 8 hex chars (32 bits). A different commit sharing the same 8-char prefix would pass. No constant-time comparison (not relevant — commit hash is not a secret). The prefix match means the check verifies only 32 bits of the 160-bit SHA, creating a ~1 in 4 billion collision probability per check.
- **Gate 3 (new capability?)**: If the check passes for a wrong commit, the benchmark runs against the wrong commit version. Impact: benchmark accuracy, not security. No new capability for an attacker.
- **Entry Point**: `harness/local_harness/benchmark/run.py` -> `clone_at_commit` -> `is_at_commit`
- **Data Flow**: benchmark config -> `parse_source_url` -> `commit_hash` -> `is_at_commit(target_dir, commit_hash)` -> `result.stdout.strip().startswith(commit_hash[:8])` (clone.py:36)
- **Root Cause**: The integrity check uses `startswith` with an 8-char prefix instead of a full hash comparison. This allows a different commit with a colliding 8-char prefix to pass the check, causing the benchmark to reuse a clone at the wrong commit.
- **Exploitability**: Very low — requires a commit hash collision (32-bit prefix), and the impact is benchmark accuracy, not security. The `commit_hash` is operator-configured in the benchmark context.

---

## 4. SENSITIVE DATA STORAGE AUDIT

### Token/secret storage on disk checked:

**SAFE — `agent/audit.py` audit JSONL files**: `_clean()` (audit.py:356-369) recursively applies `_redact()` to every string value before serialization. File permissions tightened to `0o600` (audit.py:341). No token-bearing URL can reach the audit file without redaction.

**SAFE — `agent/_stream_events.py:80,255`**: Assistant message text is passed through `_redact()` before logging. System messages and user messages similarly redacted via shared helpers.

**SAFE — `agent/clone.py`**: All log messages with URLs use `redact()`: lines 90, 128, 135, 163, 246, 269, 286. The token is scrubbed from `.git/config` after cloning (clone.py:145-164) to prevent subsequent git commands from leaking it.

**SAFE — `agent/publish.py`**: All error messages and log lines use `redact()`: lines 179, 181, 250, 273, 312, 384. The `_run` helper redacts both stderr and command args (including authed_url).

**SAFE — `agent/issues_remote_report.py`**: The `_run` helper (line 73) redacts command args with `redact(arg)`. All error messages use `redact()`.

**SAFE — Token broker files (`scan.json`/`reports.json`)**: Written by an external parent process (not this codebase). The codebase only reads them via `_read_broker_file` (token_client.py:96-102). The broker dir path is operator-configured.

**SAFE — `agent/_llm.py:269`**: `tempfile.TemporaryDirectory` used as cwd for SDK calls. No token files written to disk — the token goes into env vars via `build_claude_settings` JSON string passed to `ClaudeAgentOptions(settings=...)`, never written to disk.

**SAFE — `agent/verify_runner.py:282-325`**: The log file writes terse event summaries via `_event_summary()` (class names + basic attrs only, no message content or token data). The prompt written to log (line 292) contains only filesystem paths, no tokens. The `settings_json` is never logged.

**NOTE — `agent/runner.py:548`**: Logs token prefix (8 chars) + suffix (4 chars) at DEBUG level. This is a deliberate fingerprint for operator debugging. The code comment explicitly acknowledges it reveals JWT header bytes and keeps it out of INFO output. Not a CWE-532 candidate — this is intentional, limited, and DEBUG-gated.

**NOTE — `agent/__main__.py:652-663` (`_token_fingerprint`)**: Produces `ghp_...abcd (len=40)` format (4 prefix + 4 suffix chars) for preflight error messages. Intentional, limited fingerprint for operator debugging. Not a leak.

**NOTE — `.git/config` token retention in `issues_remote_report.py` and `publish.py`**: Unlike `agent/clone.py` which scrubs the token from `.git/config` after cloning (lines 145-164), `issues_remote_report.py` and `publish.py` do NOT scrub the remote URL after cloning. The `authed_url` (containing token) remains in the temp workdir's `.git/config` for the workdir's lifetime. However: (a) `tempfile.mkdtemp` creates dirs with `0o700` permissions (owner-only), (b) the workdir is cleaned up after use (`shutil.rmtree` in finally blocks), (c) subsequent git commands in these flows don't echo the remote URL to logs. Low residual risk.

### Summary: No CWE-532/312 candidates. `redact()` coverage is comprehensive across the agent layer. The `redact()` function has a documented residual risk (VULN-012 comment in `_url.py:47`): it is pattern-based and might miss novel token formats not in the enumerated prefix list.

---

## 5. CONCURRENCY / RACE CONDITION AUDIT

### All async dispatch patterns checked:

**SAFE — `harness/local_harness/scan.py:339-341` (`ThreadPoolExecutor`)**: Each thread works on a different `clone_dir` (independent work items). The `results` list is populated from the main thread via `as_completed` pattern (no concurrent writes). No shared mutable state between worker threads. Each `scan_folder_with_retry` call operates on its own folder — no directory reuse across threads.

**SAFE — `harness/local_harness/scan.py:229-236` (`threading.Timer`)**: Timer thread sets `timed_out = True` and calls `proc.kill()`. The main thread reads `timed_out` after `proc.stdout` loop exits (line 262). The `finally: timer.cancel()` (line 254) ensures the timer is stopped. The `timed_out` flag is a simple boolean used for post-exit flow control — no race that affects security. The process is already dead when `timed_out` is read.

**SAFE — `harness/local_harness/benchmark/analyze_misses.py:429-430` (`ThreadPoolExecutor`)**: `_analyze_one` (line 399) returns a dict and does not modify shared state. The `analyses` list is populated from the main thread via `as_completed`. No shared mutable state.

**SAFE — Clone/publish/issue-post flows**: All are sequential within their execution context:
- `agent/clone.py:83-88`: `shutil.rmtree(target)` then reuse — sequential, single-threaded.
- `agent/publish.py:339-343`: `shutil.rmtree(target)` then `shutil.copytree` — sequential, single-threaded.
- `harness/local_harness/scan.py:73-93` (`clean_incomplete_results`): Called from `scan_folder_with_retry` on a specific folder — sequential within one thread's retry loop.
- `harness/local_harness/benchmark/run.py:147-219` (`phase_scan`): `scan_targets` (ThreadPoolExecutor) completes before `phase_scan` processes results (line 197 returns, then line 199 processes). State is saved from the main thread, not workers.

### Summary: No CWE-367 candidates. All ThreadPoolExecutor usages operate on independent work items with no shared mutable state. Clone/publish/issue flows are sequential within their execution context.

---

## 6. RATE-LIMIT / ATTEMPT-COUNTER AUDIT

### CANDIDATE 3 (LOW / Code Smell): `_is_pat_on_app_endpoint` substring-based security decision on HTTP response body

- **Input**: GitHub API HTTP response body (from `GET /installation/repositories`)
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-697 (Incorrect Comparison)
- **Severity**: Low (Code Smell)
- **Location**: `agent/__main__.py:599-606`
- **Gate 0 (intended behavior?)**: The function is designed to distinguish a real auth failure (bad token, SSO, expired) from a PAT-on App-endpoint mismatch (GitHub accepted the token but rejected the endpoint). The substring match is the mechanism for this distinction. This is the application's designed behavior.
- **Gate 1 (reachable?)**: Yes — called from `_preflight_standalone_tokens` (line 583), which is called from `_run_scan_flow` (line 809) in the standalone (non-broker) scan path.
- **Gate 2a (attacker-controlled?)**: The response body comes from `GET {api}/installation/repositories` where `api = api_base(config.github.host)`. The host is operator-configured. To shape the response body, an attacker must MITM the connection to the configured GitHub host. With TLS verification (default `verify=True` via `resolve_verify`), this requires a trusted CA cert compromise. If `tls.ssl_cert_path` is set to an attacker-controlled CA, TLS can be broken — but that requires operator-level config control. The response body is NOT directly attacker-controllable in normal operation.
- **Gate 2b (sanitization?)**: The check is `body = (resp.text or "").lower(); return _PAT_ON_APP_ENDPOINT_MARKER in body` where `_PAT_ON_APP_ENDPOINT_MARKER = "authenticate with an installation access token"`. This is a substring match on free-form response body text. No sanitization of the response body is applied before the check.
- **Gate 3 (new capability?)**: If an attacker can MITM the GitHub API (the prerequisite for shaping the response body), they already see the token in the `Authorization: Bearer {token}` request header. Injecting the marker into a 401/403 response would cause the preflight to accept a bad token, but the scan would then fail when it tries to use the token for real operations (clone, publish, issues). The preflight is a convenience early-failure check, not a security gate. The attacker gains no new capability they didn't already have via MITM. This is a Code Smell, not an exploitable vulnerability.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` (standalone, non-broker mode) -> `_run_scan_flow` -> `_preflight_standalone_tokens` -> `_is_pat_on_app_endpoint`
- **Data Flow**: `config.github.host` (operator config) -> `api_base(host)` -> `httpx.Client(verify=resolve_verify(config.tls)).get(f"{api}/installation/repositories", headers={"Authorization": f"Bearer {token}"})` -> `resp.status_code in (401, 403)` -> `_is_pat_on_app_endpoint(resp)` -> `body = resp.text.lower()` -> `_PAT_ON_APP_ENDPOINT_MARKER in body` -> if True: token accepted as valid; if False: `PreflightError` raised
- **Root Cause**: A security-relevant decision (token accepted as valid) rests on a substring match against free-form HTTP response body text. While the response body is not attacker-controllable in normal operation (it comes from GitHub's API server with TLS verification), the substring-based approach is fragile — a MITM who can shape the response body can bypass the preflight check. However, a MITM already has access to the token via the request headers, so no new capability is gained.
- **Exploitability**: Very low. Requires MITM of the GitHub API connection (high bar: TLS compromise or operator-config control over CA bundle). Even if achieved, the preflight bypass only delays failure — the actual token is still rejected by GitHub during real operations (clone, publish, issues). The attacker already sees the token via the request headers, so the preflight bypass grants no new outcome.

### Other rate-limit/attempt-counter patterns checked:

**SAFE — `runner.py:434-461` (retry counters)**: `_MAX_CONSECUTIVE_AUTH_FAILURES = 3`, `_MAX_CONSECUTIVE_RATE_LIMITS = 3`, `_MAX_STALLED_CONTINUATIONS = 60`. These are internal counters within a single SDK session, not shaped by external HTTP responses. The transient classification is type-based via `_classify_transient` (runner.py:1253, _llm.py:145) which uses typed `error_status`/`api_error_status` first, with text regex as fallback only for SDKs that surface HTTP codes in stderr text. No external HTTP response body shapes these counters.

**SAFE — `runner.py:890-908` (`_build_scan_retrying`)**: `tenacity.AsyncRetrying` with `retry_if_exception_type(RateLimitError)`. The retry decision is type-based (isinstance check), not string-based. No external HTTP response shapes the retry.

**SAFE — `_llm.py:109-177` (transient error classification)**: `_looks_transient_at_boundary` walks the exception chain, using typed `status_code`/`response.status_code` first (authoritative for that frame), with text regex as fallback only when no typed status is present. A non-transient typed status (e.g., 401) short-circuits to False even if the message text contains transient-looking phrases. The retry predicate `_is_transient` is a pure isinstance check. No external HTTP response body shapes the retry decision — only typed status codes and exception text from the SDK.

**SAFE — `harness/local_harness/scan.py:117-135` (`is_rate_limit_failure`)**: Checks `event.get("api_error_status") == 429` from the scan log's final result event. This is a typed status check (integer equality), not a substring match. No external HTTP response body shapes this decision.

---

## Summary Table

| # | Audit | Location | Class | Severity | Disposition |
|---|-------|----------|-------|----------|-------------|
| 1 | Action-Scope | harness/local_harness/scan.py:206-224 | CWE-732/250 | Medium | CANDIDATE — readonly does not strip Bash/Write/Edit |
| 2 | Crypto | harness/local_harness/clone.py:36 | CWE-345 | Low | CANDIDATE — 8-char prefix match for commit integrity |
| 3 | Rate-Limit | agent/__main__.py:599-606 | CWE-345/697 | Low (Code Smell) | CANDIDATE — substring-based preflight decision |
| - | Credential-Issuing | All inject_token callers | CWE-639/441 | - | SAFE — guard applied for attacker-controllable paths |
| - | Sensitive Data Storage | All redact() callers | CWE-532/312 | - | SAFE — comprehensive redact coverage |
| - | Concurrency | All ThreadPoolExecutor usages | CWE-367 | - | SAFE — no shared mutable state |
