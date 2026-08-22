# Sink-Driven Audit Results

**Date**: 2026-07-19
**Codebase**: `/Users/schenksj/tmp/x/hunting/vulnhunter`
**Audits**: 6 sink-driven audits (Action-Scope, Credential-Issuing, Cryptographic, Sensitive Data Storage, Concurrency, Rate-Limit)

---

## 1. ACTION-SCOPE AUDIT (Wildcard Permissions)

**CWE**: N/A (structural over-permissioning indicator)
**Method**: Grep for `AllS3Actions`, `AllActions`, `s3:*`, `iam:*`, `"Action": "*"`, IAM role wildcards across AWS/GCP/Azure SDK code.

### Findings

| Site | File | Pattern | Context | Disposition |
|------|------|---------|---------|-------------|
| S1 | `vulnhunt/phases/phase2_hunt.md:150` | `AllS3Actions, AllKMSActions` | Documentation/prompt guidance for the auditor itself. Not production code. | NO-MATCH |
| S2 | `vulnhunter-fix/prompts/worker_agent_config.md:77` | `"S3 bucket policy still permits GetObject from Principal AWS: '*'"` | Example text in prompt template for the fix agent. Not executed IAM code. | NO-MATCH |

**Gate Results**:
- Gate 0 (Cloud SDK present): No AWS boto3, GCP google.cloud, or Azure IAM SDK imports in any production module. The codebase is a Python CLI/agent tool for security scanning; it does not interact with cloud provider IAM APIs.
- Gate 1 (Wildcard in production): No wildcard permission constants in production code.

**Summary**: 0 CANDIDATE · 2 NO-MATCH (documentation only)

---

## 2. CREDENTIAL-ISSUING SINK AUDIT

**CWE**: N/A (unconditional credential issuance indicator)
**Method**: Grep for `assume_role`, `AssumeRole`, `sts.`, `generate_token`, `create_token`, `mint_token`, `jwt.encode`, `jwt.sign`, credential vending.

### Findings

| Site | File:Line | Sink | Branching? | Disposition |
|------|-----------|------|------------|-------------|
| C1 | `agent/auth.py:116-126` | `make_token_manager()` — factory selecting `ApiKeyTokenManager` vs `OAuthTokenManager` | **YES** — branches on `config.anthropic.auth_mode` (`"api_key"` vs `"bedrock_oauth"`). Config validated at load (config.py:417 rejects unknown modes). | NO-MATCH |
| C2 | `agent/auth.py:80-113` | `OAuthTokenManager._refresh()` — OAuth2 client-credentials exchange | **YES** — client_id + client_secret are static config values. Temporal guard: only refreshes when `time.time() >= _token_expiry`. | NO-MATCH |
| C3 | `agent/auth.py:57-58` | `ApiKeyTokenManager.get_valid_token()` — returns configured API key | N/A — static config value passthrough, no minting. | NO-MATCH |
| C4 | `agent/token_client.py:55-64` | `get_github_token(role, config)` — role-based credential dispatch | **YES** — branches on `role` parameter (`Literal["scan", "reports"]`). Every caller passes hardcoded role string. Broker-mode dispatches by file path. | NO-MATCH |
| C5 | `agent/token_client.py:90-93` | `BrokerTokenAuth.auth_flow()` — per-request credential resolution | **YES** — role is fixed at construction time. | NO-MATCH |
| C6 | `agent/build_settings.py:68-152` | `build_claude_settings()` — credential forwarding to subprocess env | **YES** — branches on `anthropic.auth_mode` to decide env var. Network sandbox `allowedDomains` also branches. | NO-MATCH |
| C7 | `agent/_url.py:80-126` | `inject_token()` — token injection into git clone URLs | **YES** — 3-layer branching: (a) HTTPS scheme check, (b) hostname match, (c) path-prefix allowlist for confused-deputy prevention. | NO-MATCH |
| C8 | `agent/audit.py:80` | `secrets.token_bytes(10)` | N/A — ULID generation, not credential minting. CSPRNG. | NO-MATCH |
| C9 | `agent/issues_dedup.py:147` | `secrets.token_hex(8)` | N/A — dedup nonce for prompt-injection envelope. CSPRNG. | NO-MATCH |

**Call Sites Analysis** — 20 unique call sites of credential-issuing functions examined:

| Caller | Role Passed | Branching? | CANDIDATE? |
|--------|-------------|------------|------------|
| Scan preflight | `_required_roles()` from enabled stages | YES | No |
| Clone target | `"scan"` hardcoded | YES | No |
| Findings extraction | config auth_mode | YES | No |
| Issues posting | config auth_mode | YES | No |
| Scan session launch | config auth_mode | YES | No |
| Verify main flow | `"scan"` hardcoded | YES | No |
| Verify refs preflight | `"verify"` hardcoded | YES | No |
| Publish: validate/push | `"reports"` hardcoded | YES | No |
| Issues fetch/post (6 sites) | `"scan"` hardcoded | YES | No |

**Negative Results** — Patterns NOT found:
- `jwt.encode` / `jwt.sign` / PyJWT: 0 matches
- `sts.assume_role` / `boto3.client("sts")`: 0 matches
- `generate_token` / `create_token` / `issue_credential`: 0 matches
- User-controllable role reaching credential dispatch: 0 matches

**Summary**: 0 CANDIDATE · 9 NO-MATCH

---

## 3. CRYPTOGRAPHIC SINK AUDIT

**CWE**: CWE-327 (Weak Cryptographic Primitive), CWE-330 (Insufficiently Random Values), CWE-312 (Cleartext Storage)
**Method**: Grep for hashlib, AES, DES, RC4, Blowfish, cipher, encrypt, hmac, random.random, non-crypto PRNGs.

### 3a. Algorithm/Mode/Key Size Weakness

| Site | File:Line | Algorithm | Context | Security-Sensitive? | Disposition |
|------|-----------|-----------|---------|---------------------|-------------|
| K1 | `agent/verify.py:1061` | `hashlib.sha256` | Content hashing — `digest = hashlib.sha256(hint.encode("utf-8")).hexdigest()[:12]` for repo hint digests | No — content identification, not authentication | NO-MATCH |
| K2 | `agent/issues_extract.py:121` | `hashlib.sha256` | `hashlib.sha256(raw).hexdigest()[:16]` — dedup key for GitHub issue bodies | No — content deduplication | NO-MATCH |
| K3 | `vulnhunter-fix/scripts/parse_results.py:43` | `hashlib.sha256` | Result fingerprinting | No — content hash | NO-MATCH |
| K4 | `vulnhunter-fix/scripts/issue_intake.py:193` | `hashlib.sha256` | Issue fingerprinting | No — content hash | NO-MATCH |
| K5 | `vulnhunter-fix/vulnhunter_fix/delivery.py:342` | `hashlib.sha256` | Delivery fingerprinting | No — content hash | NO-MATCH |
| K6 | `vulnhunter-fix/vulnhunter_fix/graph/build.py:73` | `hashlib.sha256` | Graph node hashing | No — code graph structure | NO-MATCH |
| K7 | `agent/audit.py:80` | `secrets.token_bytes(10)` | ULID randomness for audit trail IDs | N/A — CSPRNG | NO-MATCH |
| K8 | `agent/issues_dedup.py:147` | `secrets.token_hex(8)` | Nonce for issue dedup | N/A — CSPRNG | NO-MATCH |

### 3b. Non-Cryptographic PRNG in Security Context (CWE-330)

| Site | File | Pattern | Context | Security-Sensitive? | Disposition |
|------|------|---------|---------|---------------------|-------------|
| P1 | (none) | `random.random()`, `Random()`, `math.random()` | Zero matches in any production Python file | N/A | NO-MATCH |

### 3c. Key Storage to Insecure Channels (CWE-312)

| Site | File | Pattern | Context | Disposition |
|------|------|---------|---------|-------------|
| KS1 | (none) | Key/token logged to stdout/file/API response | No credential values in logs, HTTP responses, or web storage | NO-MATCH |

**Gate Results**:
- Gate 1 (Weak algorithm in production): No MD5, SHA1, DES, RC4, ECB mode, or weak key sizes in production code. All `hashlib.sha256` usages are content hashing (not passwords).
- Gate 2a: NOT applied per instructions.
- PRNG audit: Only `secrets.*` (CSPRNG) used. Zero `random.*` (non-secure) usages in production.
- Test fixtures: `hashlib.md5` appears in test_graph_build_bugs.py:109 as a deliberately-vulnerable test case for graph builder validation.

**Summary**: 0 CANDIDATE · 8 NO-MATCH (hashlib.sha256) · 2 NO-MATCH (secrets PRNG)

---

## 4. SENSITIVE DATA STORAGE AUDIT

**CWE**: CWE-312 (Cleartext Storage of Sensitive Information)
**Method**: Grep for `sessionStorage.setItem`, `localStorage.setItem`, `document.cookie`.

### Findings

| Site | File | Pattern | Context | Disposition |
|------|------|---------|---------|-------------|
| D1 | (none) | `sessionStorage.setItem` | No matches in codebase | NO-MATCH |
| D2 | (none) | `localStorage.setItem` | No matches in codebase | NO-MATCH |
| D3 | (none) | `document.cookie` | No matches in codebase | NO-MATCH |

**Gate Results**:
- Gate 0 (Browser-side code present): The codebase is entirely Python (CLI tools, agents, test harnesses). No JavaScript/TypeScript browser code exists with browser storage API calls.

**Summary**: 0 CANDIDATE · 0 NO-MATCH (no browser code exists)

---

## 5. CONCURRENCY / RACE CONDITION AUDIT

**CWE**: CWE-367 (Time-of-check Time-of-use / Race Condition)
**Method**: Grep for ThreadPoolExecutor, ProcessPoolExecutor, asyncio.create_task, threading.Timer, go func, fire-and-forget promises.

### Findings

| Site | File:Line | Pattern | Shared State Access | Locking | Disposition |
|------|-----------|---------|---------------------|---------|-------------|
| R1 | `harness/local_harness/scan.py:227-265` | `threading.Timer` callback writing `nonlocal timed_out` boolean while main thread reads it | Timer thread (line 231) writes `timed_out = True`. Main thread (line 262, 265) reads `timed_out`. Race window: between `proc.wait()` (line 257) and `if timed_out` check (line 262). | **None** — no `threading.Lock` wraps the shared boolean | **CANDIDATE (CWE-367)** |
| R2 | `harness/local_harness/scan.py:339-354` | `ThreadPoolExecutor(max_workers=N)` + `executor.submit()` + `as_completed()` | Each worker writes to its own `log_filename`. Results collected into `results` list and `completed_keys` set **only in main thread** after `future.result()` completes. | Implicit — no shared mutable state between workers. Main thread serializes collection. | NO-MATCH |
| R3 | `harness/local_harness/benchmark/analyze_misses.py:429-431` | `ThreadPoolExecutor(max_workers=3)` + `executor.submit()` + `as_completed()` | Each worker runs `_analyze_one(miss)` returning a dict. Results collected in main thread. | Implicit — workers stateless; main thread serializes. | NO-MATCH |
| R4 | `vulnhunter-fix/vulnhunter_fix/graph/build.py:36-56` | `ProcessPoolExecutor` (conditional via `GRAPHIFY_PARALLEL`) | Graphify extraction — process-based isolation. | N/A — process-based memory isolation | NO-MATCH |
| R5 | `agent/audit.py:67-109` | Module-level `ULIDGenerator` singleton (`_last_ms`, `_last_rand`) | Read-modify-write without lock | Documented not thread-safe; safe by single async loop constraint | NO-MATCH (documented) |
| R6 | `agent/audit.py:200-311` | `AuditWriter` file handles | Lazy-opened handles written without lock | Safe by single-loop architecture; no concurrent emit paths | NO-MATCH |

### CANDIDATE Detail: Race Condition on `timed_out` Flag

**File**: `harness/local_harness/scan.py:227-265`

**Code pattern:**
```python
timed_out = False                          # Line 227: shared state

def _kill_on_timeout():                    # Timer thread callback
    nonlocal timed_out
    timed_out = True                       # Line 231: timer thread WRITES
    proc.kill()

timer = threading.Timer(SCAN_TIMEOUT, _kill_on_timeout)
timer.start()                              # Line 236: spawns timer thread
# ... main thread reads stdout line-by-line ...
finally:
    timer.cancel()                         # Line 255: attempts cancellation

proc.wait()                                # Line 257: blocks until process exits

# RACE WINDOW: timer could fire between proc.wait() return and this check
if timed_out and has_valid_results(folder_path):  # Line 262: main thread READS
    timed_out = False

if timed_out:                              # Line 265: main thread READS → controls branch
    cost_data = {}                         # discard cost data
```

**Shared state access:**

| Access | Thread | Operation | Line |
|--------|--------|-----------|------|
| `timed_out = True` | Timer thread | Write | 231 |
| `proc.kill()` | Timer thread | Side-effect | 233 |
| `if timed_out` | Main thread | Read | 262, 265 |
| `timed_out = False` | Main thread | Write | 263 |

**Race window**: Between `proc.wait()` returning (line 257) and `if timed_out` (line 262). If the timer fires during this gap, the main thread may observe `timed_out = True` even though the process completed naturally.

**Mitigating controls present:**
- `timer.cancel()` at line 255 narrows the window (fires once stdout drain finishes)
- `has_valid_results(folder_path)` at line 262 — if scan produced valid output despite the kill signal, timeout flag is reset to False (compensating control)
- CPython GIL provides practical atomicity for bool reads/writes
- Race window is narrow (between process exit and the if-statement)

**Severity**: Low. The race is real (no lock on shared cross-thread boolean) but has limited practical impact due to compensating controls and GIL atomicity.

**Fix**: Wrap `timed_out` in `threading.Lock` or use `threading.Event()` instead of a bare boolean.

**Gate Results**:
- Gate 0 (Concurrent primitive present): Yes — `threading.Timer` spawns a background thread writing shared state.
- Gate 1 (Shared mutable state between workers): R1 has cross-thread shared state without lock. R2-R6 are safe.
- Gate 2 (Sync ops depend on async state without locking): R1 — main thread reads `timed_out` after `proc.wait()` without lock → **passes gate**.
- R5 (ULIDGenerator): Documented as not thread-safe, but safe by single-loop architectural constraint → NO-MATCH.

**Summary**: 1 CANDIDATE (CWE-367) · 5 NO-MATCH

---

## 6. RATE-LIMIT / ATTEMPT-COUNTER AUDIT

**CWE**: CWE-307 (Improper Restriction of Excessive Authentication Attempts)
**Method**: Grep for session-attribute writes tracking attempt counts on unauthenticated endpoints.

### Findings

| Site | File:Line | Pattern | Purpose | Binding Identifier | Rotatable? | Disposition |
|------|-----------|---------|---------|-------------------|------------|-------------|
| RL1 | `harness/local_harness/scan.py:293-315` | `SCAN_MAX_RETRIES=3` retry loop | Retries failed LLM scan invocations on rate limit | `log_file_path` per target | N/A — retrying own scans | NO-MATCH |
| RL2 | `harness/local_harness/benchmark/judge.py:90-105` | `JUDGE_MAX_RETRIES=3` | Retries LLM judge calls on upstream 429 | N/A | N/A | NO-MATCH |
| RL3 | `agent/runner.py:441,962-1156` | `_MAX_CONSECUTIVE_RATE_LIMITS = 3` | Upstream LLM API rate limit detection + retry | In-memory per-run counter | N/A — client-side | NO-MATCH |
| RL4 | `harness/local_harness/scan.py:117-135` | `is_rate_limit_failure(log_file_path)` | Detects upstream rate limit failures from logs | N/A | N/A | NO-MATCH |
| RL5 | `vulnhunter-fix/scripts/compute-completeness-tier.py:103` | Regex for rate-limit patterns | Static analysis of diffs | N/A | N/A | NO-MATCH |

**Gate Results**:
- Gate 0 (Auth-attempt rate limiting): No authentication-attempt rate limiting in the codebase. All rate-limit code is client-side LLM API rate-limit handling (detecting upstream 429 responses).
- Gate 1 (Rotatable binding identifier): Not applicable — no auth attempt counters exist.
- No login endpoints, no session-based auth tracking, no brute-force protection (or need for it).

**Summary**: 0 CANDIDATE · 5 NO-MATCH

---

## Cross-Audit Summary

| Audit | CANDIDATE | NO-MATCH | SAFE | DESIGN-INTENT | Notes |
|-------|-----------|----------|------|---------------|-------|
| 1. Action-Scope | 0 | 2 | 0 | 0 | No cloud SDK in codebase |
| 2. Credential-Issuing | 0 | 9 | 0 | 0 | All issuance paths branch by role/mode |
| 3. Cryptographic | 0 | 10 | 0 | 0 | SHA-256 only (content hashing); secrets-only PRNGs |
| 4. Sensitive Data Storage | 0 | 0 | 0 | 0 | No browser code |
| 5. Concurrency | **1** | 5 | 0 | 0 | threading.Timer race on `timed_out` boolean (low severity) |
| 6. Rate-Limit | 0 | 5 | 0 | 0 | Client-side API retries only; no auth counters |
| **TOTAL** | **1** | **31** | **0** | **0** | |

### Key Observations

1. **No cloud infrastructure code**: The vulnhunter codebase is a security scanning tool (CLI + GitHub agent + harness). It does not interact with AWS/GCP/Azure IAM, STS, or role-management APIs. All token management is for GitHub API and Anthropic LLM API access only.

2. **Defensive token architecture**: Token management uses role-based dispatch (`scan` vs `reports`), broker-mode with no-cache contract, host-scoped token injection (`inject_token()` checks scheme + hostname + path-prefix), and token compatibility checks. No unconditional credential issuance. All 20+ call sites pass hardcoded role literals.

3. **Secure cryptographic posture**: Only `hashlib.sha256` for content hashing (non-security) and `secrets.*` for randomness (CSPRNG). No weak algorithms, no non-crypto PRNGs, no key storage to insecure channels. Test fixtures contain `hashlib.md5` as scanner validation material.

4. **No browser surface**: Pure Python backend — no JavaScript, no `localStorage`, `sessionStorage`, or `document.cookie`. CWE-312 for web storage simply does not apply.

5. **Mostly safe concurrency with one low-severity race**: Two ThreadPoolExecutor + one ProcessPoolExecutor usage follow the "submit + as_completed" pattern with independent worker isolation and main-thread result aggregation. However, one `threading.Timer` callback in `scan.py:227-265` writes a `nonlocal timed_out` boolean that the main thread reads without a lock — a formal CWE-367 race condition. Practical impact is low due to CPython GIL atomicity, `timer.cancel()` narrowing the race window, and a `has_valid_results()` compensating control that resets the flag when scan output is intact.

6. **No auth-gate rate limiting**: All rate-limit code handles upstream LLM API throttling (Anthropic/Bedrock 429 responses). No server-side authentication attempt counters or brute-force protection exists — and none is needed as the codebase has no user-facing auth endpoints.
