# Sink-Driven Audit Results

**Scan target**: VulnHunter repo at `/Users/schenksj/tmp/x/vulnhunter`
**Stack detected**: Python 3.11+ (no browser/JS layer, no AWS/GCP/Azure cloud-auth SDK)
**Production modules**: `vulnhunter-agent/agent/`, `vulnhunter-fix/vulnhunter_fix/`, `vulnhunter-fix/scripts/`, `harness/local_harness/`
**Date**: 2026-07-17

---

## Audit 1 — Action-Scope (Wildcard Permission) Audit

**Detected cloud/auth SDK**: None. The codebase is a pure-Python security-scanning CLI/harness. There is no `boto3`, `google-cloud-iam`, `azure-mgmt-authorization`, or comparable cloud-auth SDK imported in any production module.

Grep across production modules for `AllS3Actions`, `AllKMSActions`, `All.*Actions`, and literal `"*"` / `'*'` in policy/role/IAM contexts returned only:
- `vulnhunter-fix/vulnhunter_fix/graph/config.py:118` — `root.rglob("*")` filesystem glob (not an IAM action).
- `vulnhunter-fix/scripts/check-body-completeness.py:152-153`, `check-scope.py:88` — argparse `nargs="*"` CLI parsing (not IAM).
- `parse_results.py:257` — markdown-table column strip (not IAM).

**Finding**: No wildcard permission constants in any cloud/auth policy. No candidates.

---

## Audit 2 — Credential-Issuing Sink Audit

**Credential-issuing functions identified**:

1. `OAuthTokenManager._refresh()` — `vulnhunter-agent/agent/auth.py:80`. Redeems client-credentials OAuth token from `token_endpoint`.
2. `ApiKeyTokenManager.get_valid_token()` — `vulnhunter-agent/agent/auth.py:57`. Returns configured API key verbatim.
3. `get_github_token(role, config)` — `vulnhunter-agent/agent/token_client.py:55`. Reads role-scoped GitHub token from broker file or config.

**Caller / branching analysis**:

- `OAuthTokenManager` and `ApiKeyTokenManager` are selected by `make_token_manager(config)` (`auth.py:116`), which branches on `config.anthropic.auth_mode`. The token is the agent's *own* outbound credential to call the Anthropic API / Bedrock proxy — there is no external requestor whose request type/access level selects a credential path. The single caller is the agent's scan/verify runtime (`runner.py`, `_llm.py`).
- `get_github_token` branches on `role` (`"scan"` vs `"reports"`), both roles being the agent's own GitHub identities (TOKEN-CLIENT-001..004). Callers (`clone.py`, `issues.py`, `verify.py`, `publish.py`) pass a literal role appropriate to their operation; there is no code path where a policy-only/read-only request reaches the `reports` (push) token, because role is hardcoded at each call site, not derived from request input.

**Gate 0 (intended behavior)**: Issuing these credentials is the application's designed purpose — the agent authenticates to Anthropic and GitHub to perform scans. The caller is the agent itself, not an untrusted requestor. Not a vulnerability.

**Finding**: No caller fails to branch; no external access-level input reaches the credential path. No candidates.

---

## Audit 3 — Cryptographic Sink Audit

**Crypto APIs in production**:

| File:line | Call | Algorithm/Mode | Context |
|---|---|---|---|
| `vulnhunter-agent/agent/audit.py:80` | `secrets.token_bytes(10)` | CSPRNG | Issue-ID randomness (Crockford-base32 ULID-like) |
| `vulnhunter-agent/agent/issues_dedup.py:147` | `secrets.token_hex(8)` | CSPRNG | Dedup nonce |
| `vulnhunter-agent/agent/issues_extract.py:121` | `hashlib.sha256(raw).hexdigest()[:16]` | SHA-256 | Finding fingerprint |
| `vulnhunter-agent/agent/verify.py:1061` | `hashlib.sha256(hint).hexdigest()[:12]` | SHA-256 | Verification hint digest |
| `vulnhunter-fix/vulnhunter_fix/delivery.py:342` | `hashlib.sha256(raw).hexdigest()[:16]` | SHA-256 | Finding fingerprint |
| `vulnhunter-fix/vulnhunter_fix/graph/build.py:73` | `hashlib.sha256()` | SHA-256 | Graph node hashing |
| `vulnhunter-fix/scripts/issue_intake.py:193` | `hashlib.sha256(raw).hexdigest()[:16]` | SHA-256 | Issue fingerprint |
| `vulnhunter-fix/scripts/parse_results.py:43` | `hashlib.sha256(raw).hexdigest()[:16]` | SHA-256 | Result fingerprint |

**(a) Algorithm/mode/key size**: All algorithms are SHA-256 (hashlib) and `secrets` (CSPRNG backed by OS entropy). No MD5, no SHA-1, no DES/3DES, no ECB, no hardcoded symmetric keys, no `from cryptography`/`pycryptodome` imports at all. All pass current standards.

**(b) Context**: SHA-256 is used for de-duplication/fingerprinting (non-security-sensitive, collision-resistant). `secrets` is used for ULID-style issue IDs and dedup nonces — appropriate. No signature, encryption, or auth-token comparison uses a weak primitive.

**(c) Key storage**: No symmetric/asymmetric `CryptoKey` objects exist in production code. The agent's secrets are API tokens/OAuth client secrets loaded from config/env and never serialized to web storage, cookies, or logs. Token logging in `auth.py:76,112` logs only the manager name and expiry seconds — never the token value. `_token_fingerprint()` (`__main__.py:652`) emits only `prefix...suffix (len=N)` and explicitly states it never prints the token.

**(d) Key-adjacent entropy**: Grep for `import random`, `random.random`, `random.randint`, `random.choice`, `random.randrange`, `random.uniform` across all production modules returned **zero matches**. All randomness uses `secrets` (CSPRNG). No `Math.random()`-equivalent non-cryptographic PRNG generates auth factors, binding values, or IDs. No CWE-330.

**Finding**: No weak crypto + security-sensitive context pair. No candidates (CWE-327). No CWE-330.

---

## Audit 4 — Sensitive Data Storage Audit

Grep for `sessionStorage.setItem`, `localStorage.setItem`, `document.cookie` assignments, `setCookie`, `Set-Cookie` across production modules (`*.py`, `*.js`, `*.ts`) returned **zero matches**. The codebase is Python-only with no browser/JS runtime surface; there is no client-side storage API.

**Finding**: No sensitive data stored in browser storage. No candidates (CWE-312).

---

## Audit 5 — Concurrency / Race Condition Audit

**Async dispatch patterns found**:

1. `harness/local_harness/scan.py:339` — `ThreadPoolExecutor(max_workers=...)` with `executor.submit(scan_folder_with_retry, t["clone_dir"], ...)`.
   - (a) State modified: each thread runs a subprocess scan in its **own** `clone_dir` and writes that folder's log/results. No shared mutable state is modified across threads.
   - (b) Aggregation (`results.append`, `completed_keys.add`) occurs in the main thread via `as_completed` **after** each future completes — no synchronous operation depends on a not-yet-complete thread's state change.
   - (c) Each target folder is independent; no locking needed. No dependent synchronous read of half-written state.

2. `harness/local_harness/benchmark/analyze_misses.py:429` — `ThreadPoolExecutor(max_workers=3)` over `_analyze_one(miss)`. Each task analyzes an independent miss entry; results aggregated post-completion. No shared mutable state, no dependent synchronous op.

3. `vulnhunter-agent/agent/issues.py`, `_github_verify.py`, `verify.py`, `__main__.py` — `asyncio.sleep` + retry loops for outbound GitHub/Anthropic API calls (rate-limit backoff). Single asyncio event loop; no concurrent mutation of shared state. `audit.py:62` explicitly documents single-loop non-thread-safe design.

4. `harness/local_harness/scan.py:235` — `threading.Timer(SCAN_TIMEOUT, _kill_on_timeout)` fires `proc.kill()` on the subprocess. The `timed_out` flag is set in the timer thread and read after `proc.wait()` returns; the code at `scan.py:260-263` explicitly handles the race (timer fired but process emitted valid results) by re-checking `has_valid_results`. The race is acknowledged and handled.

**Finding**: No async dispatch modifies shared state that a subsequent synchronous operation depends on without synchronization. No candidates (CWE-367).

---

## Audit 6 — Rate-Limit / Attempt-Counter Audit

Grep for `attempt`, `counter`, `rate_limit`, `throttle`, `lockout`, `max_attempts` across production modules:

- `vulnhunter-agent/agent/issues.py:334,380,422` — `for attempt in range(2)` retry loops on **outbound** GitHub API calls (create label / update issue / post comment). These are retry-on-transient-failure for the agent's own authenticated API writes, not attempt-counters protecting an unauthenticated endpoint.
- `vulnhunter-agent/agent/runner.py:905` — `stop_after_attempt` from `tenacity`, retrying the **outbound** scan cold-start on transient/rate-limit errors. No unauthenticated endpoint, no client-facing attempt counter.
- `vulnhunter-agent/agent/runner.py:441` — `_MAX_CONSECUTIVE_RATE_LIMITS` internal circuit-breaker for outbound Anthropic API rate-limits. Not an authentication attempt counter.

There is **no** session-attribute write tracking login/auth attempt counts on any unauthenticated endpoint. The codebase exposes no unauthenticated HTTP endpoints at all — it is a CLI agent and a benchmark harness invoking subprocesses.

**Finding**: No rotatable attempt-counter binding on an unauthenticated endpoint. No candidates (CWE-307).

---

## Summary

| Audit | CWE class | Candidates |
|---|---|---|
| 1. Action-Scope (wildcard perms) | CWE-732 / IAM | 0 |
| 2. Credential-Issuing Sink | CWE-269 / confused-deputy | 0 |
| 3. Cryptographic Sink | CWE-327 / CWE-330 | 0 |
| 4. Sensitive Data Storage | CWE-312 | 0 |
| 5. Concurrency / Race | CWE-367 | 0 |
| 6. Rate-Limit / Attempt-Counter | CWE-307 | 0 |

**No sink-driven candidates identified.** The audited production surface is a Python CLI security-scanning tool and benchmark harness with no cloud-auth/IAM SDK, no browser-side storage, no unauthenticated HTTP endpoints, no weak crypto primitives, and concurrency patterns built around independent per-target work units rather than shared mutable state.
