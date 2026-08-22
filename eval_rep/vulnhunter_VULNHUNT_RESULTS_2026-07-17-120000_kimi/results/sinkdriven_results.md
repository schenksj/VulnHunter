# Sink-Driven Audit Results

Repository: `/Users/schenksj/tmp/x/vulnhunter`  
Audit date: 2026-07-17  
Agent: sink-driven audit agent (backward-trace audits from dangerous sinks)

## Executive Summary

No sink-driven candidates were identified in this Python-only repository. Every
production sink examined either uses strong, modern primitives in a
non-security-sensitive context, or is safely isolated (different targets per
thread, no shared state, no attacker-controlled branching). No cloud/auth SDK
wildcard permissions, no extractable key/secret storage, no session-based
rate-limit counters, and no un-synchronised async state changes were found.

---

## 1. ACTION-SCOPE AUDIT

### Search scope
AWS: `AllS3Actions`, `AllKMSActions`, `All.*Actions`, `"*"` in policy action arrays  
GCP: `"*"` in IAM bindings  
Azure: `"*"` in role definitions  
Stack: `py` files + `toml`/`yaml`/`json` configs  

### Findings

| File:Line | Match | Context | Wildcard in policy? |
|---|---|---|---|
| `vulnhunter-fix/scripts/check-body-completeness.py:152` | `nargs="*"` | argparse list | No |
| `vulnhunter-fix/scripts/check-body-completeness.py:153` | `nargs="*"` | argparse list | No |
| `vulnhunter-fix/scripts/check-scope.py:88` | `nargs="*"` | argparse list | No |
| `vulnhunter-fix/scripts/parse_results.py:257` | `.strip("*")` | table header sanitisation | No |
| `vulnhunter-fix/vulnhunter_fix/graph/config.py:118` | `root.rglob("*")` | filesystem glob | No |

### Conclusion
No cloud or auth SDK is used in this codebase. No `boto3`, `botocore`,
`google.cloud`, `azure`, `pulumi`, `cdktf`, or `terraform` imports were found.
No IAM/role policy documents, JSON policy construction, or role-definition
YAML/JSON files exist. All `"*"` matches are unrelated UI/argparse/file
patterns.

**Disposition: NO-MATCH**

---

## 2. CREDENTIAL-ISSUING SINK AUDIT

### Search scope
STS `AssumeRole`, token minting, key generation, credential vending.  
Searched production Python code for: `assume_role`, `AssumeRole`,
`create_access_key`, `get_session_token`, `get_federation_token`,
`create_api_key`, `generate_key`, minting/credential/token-issuing APIs.

### Production sinks examined

#### 2.1 OAuth token refresh — `vulnhunter-agent/agent/auth.py:70-113` (`OAuthTokenManager._refresh`)
- **What it issues:** An OAuth2 `access_token` via `client_credentials` grant.
- **Caller branching:** The only caller is `get_valid_token`, which checks token
  cache expiry before refreshing. The refresh is unconditional once expiry is
  reached; there are **no request-type/access-level branches** because the whole
  agent uses a *single* OAuth client/configuration for Anthropic API access.
- **Over-permissioning:** There is no alternate role/scope branch to compare
  against. The agent does not issue credentials for different actions or users.
- **Gate 0 (intended behavior):** Yes — a single OAuth2 client-credentials
  identity is the documented auth mode.
- **Gate 2a (attacker-control):** No — `client_id`, `client_secret`, and
  `token_endpoint` are operator-configured; not attacker-controlled.
- **Conclusion:** DESIGN-INTENT / SAFE.

#### 2.2 GitHub token accessor — `vulnhunter-agent/agent/token_client.py:55-112`
- **What it issues:** Reads a pre-configured GitHub token (PAT/fine-grained
  token) or a broker-supplied token JSON file.
- **Caller branching:** Callers request a *role* (`"scan"` or `"reports"`), but
  they do not perform a credential-issuing operation; they consume tokens issued
  by the operator/broker. No AWS/GCP/Azure credential issuance is present.
- **Conclusion:** DESIGN-INTENT / NO-MATCH for credential-issuing sink.

### Conclusion
The only credential-issuing path is the standard OAuth2 client-credentials
refresh wrapper, which has one access level by design and is driven by operator
config. No branch grants broader credentials to a policy-only or read-only
caller. No AWS STS, GCP IAM credential, or API-key minting sinks exist.

**Disposition: NO-MATCH**

---

## 3. CRYPTOGRAPHIC SINK AUDIT

All production cryptographic calls use SHA-256 or `secrets`. The codebase does
not contain MD5, SHA-1, DES, 3DES, ECB, CBC, RSA <2048, or custom PRNG use.

| File:Line | Call | Algorithm / Entropy | Context | Security-sensitive? | Disposition |
|---|---|---|---|---|---|
| `vulnhunter-agent/agent/audit.py:80` | `secrets.token_bytes(10)` | CSPRNG (length 10 ≡ 80 bits) | Generates a transient audit record correlation random value | Yes (audit log integrity) | SAFE |
| `vulnhunter-agent/agent/issues_dedup.py:147` | `secrets.token_hex(8)` | CSPRNG (length 8 hex ≡ 32 bits) | XML/HTML untrusted-data isolation nonce | Yes (prompt/XSS isolation) | SAFE |
| `vulnhunter-agent/agent/verify.py:1061` | `hashlib.sha256(...).hexdigest()[:12]` | SHA-256 (truncated) | Hashes a repo hint to produce a stable label/fingerprint | No (identifier, not collision-sensitive secret) | SAFE |
| `vulnhunter-agent/agent/issues_extract.py:121` | `hashlib.sha256(...).hexdigest()[:16]` | SHA-256 (truncated) | Generates a deterministic finding identifier for deduplication | No (identifier) | SAFE |
| `vulnhunter-fix/vulnhunter_fix/delivery.py:342` | `hashlib.sha256(...).hexdigest()[:16]` | SHA-256 (truncated) | Fingerprint/key for finding deliveries | No (identifier) | SAFE |
| `vulnhunter-fix/scripts/parse_results.py:43` | `hashlib.sha256(...).hexdigest()[:16]` | SHA-256 (truncated) | Fingerprint for results parsing | No (identifier) | SAFE |
| `vulnhunter-fix/scripts/issue_intake.py:193` | `hashlib.sha256(...).hexdigest()[:16]` | SHA-256 (truncated) | Fingerprint for issue intake | No (identifier) | SAFE |
| `vulnhunter-fix/vulnhunter_fix/graph/build.py:73` | `hashlib.sha256()` | SHA-256 | Build graph deduplication hashes | No (cache index) | SAFE |

### Key storage (CWE-312)
No `extractable: true` CryptoKeys, no `localStorage`/`sessionStorage`, no
cookies, no plaintext private-key serialization. Production code stores
secrets only in `AgentConfig`/TOML/env, broker JSON files, and in-memory
`httpx.Auth` objects; tokens are redacted from logs.

### Key-adjacent entropy (CWE-330)
No `Math.random()` or non-cryptographic PRNG use was found in production code.
No `import random` / `from random` usage exists outside test fixtures.

### Conclusion
All cryptographic algorithms are strong and appropriately used. No weak
hash/symmetric/asymmetric primitives are present. No extractable key storage.

**Disposition: SAFE**

---

## 4. SENSITIVE DATA STORAGE AUDIT

### Search scope
`sessionStorage.setItem`, `localStorage.setItem`, `document.cookie =`.

### Findings
The repository contains no JavaScript or TypeScript source files. The Python
backend does not execute in a browser and has no `sessionStorage`,
`localStorage`, or `document.cookie` assignments. Therefore the specified
browser-storage sinks do not exist.

Credentials in the Python agent are handled via:
- TOML configuration / environment variables (`config.github.scan_token`,
  `config.github.reports_token`, `config.anthropic.api_key`,
  `config.oauth.client_secret`).
- Optional broker JSON files (`broker_token_dir/{scan,reports}.json`).
- In-memory `httpx.Auth` classes with per-request token resolution.

No plaintext credential fallback to shared web storage, cookies, or logs was
observed. `_token_fingerprint` explicitly avoids logging token values.

**Disposition: NO-MATCH (browser sinks absent, no plaintext-degradation path found)**

---

## 5. CONCURRENCY / RACE CONDITION AUDIT

### Search scope
Python: `ThreadPoolExecutor`, `asyncio.create_task`, `executor.submit`

### Production async dispatches examined

#### 5.1 `harness/local_harness/scan.py:339-366` (`scan_targets`)
- **Pattern:** `ThreadPoolExecutor(max_workers=...)`, `executor.submit(scan_folder_with_retry, ...)`, `as_completed(...)`.
- **State modified by async op:** Each worker writes its target's scan results
  to a per-target log file inside the target's own `clone_dir`.
- **Subsequent sync dependency:** The main thread only reads `future.result()`
  after the worker has finished; no other operation depends on partial writes.
- **Locking/transaction:** Each target uses a distinct clone/copy directory.
- **Race candidate?** No shared mutable state between targets; no dependent
  read-before-write. **SAFE**.

#### 5.2 `harness/local_harness/benchmark/analyze_misses.py:429-432`
- **Pattern:** `ThreadPoolExecutor(max_workers=3)`, `executor.submit(_analyze_one, miss)`.
- **State modified by async op:** `_analyze_one` reads the miss dictionary and
  returns a new analysis dictionary; it does not mutate shared mutable state.
- **Subsequent sync dependency:** After all futures complete, `analyses` list is
  serially written to JSON/report files.
- **Locking/transaction:** No shared state mutation.
- **Race candidate?** No. **SAFE**.

#### 5.3 `asyncio` usage in `vulnhunter-agent`
The agent uses `async def` + `await` with single `httpx.AsyncClient`
requests. These are cooperative coroutines on one event loop, not
fire-and-forget tasks that race against later synchronous code. No
`asyncio.create_task(..., no await)` or detached task patterns were found.

### Conclusion
All observed concurrency is either independent per-target work with no shared
state, or awaited coroutines without subsequent dependent synchronous reads.
No check-then-act or write-then-read races on shared mutable state.

**Disposition: SAFE**

---

## 6. RATE-LIMIT / ATTEMPT-COUNTER AUDIT

### Search scope
Session-attribute writes tracking attempt counts (`session.setAttribute`,
`session.set`, `req.session.`, `HttpSession`) combined with `attempt`,
`count`, `limit`, `tries`, `lockout`, `max`.

### Findings
This is a Python CLI / background-service codebase with no HTTP server,
sessions, or web endpoints. No `session.setAttribute`, `session.set`,
`req.session`, or `HttpSession` usage was found across any supported language.

Retry counters found in production code are process-local loops, not
session-bound rate limits:
- `vulnhunter-agent/agent/_llm.py` — `stop_after_attempt` from `tenacity`
  (API transient retry, per-call, no session).
- `vulnhunter-agent/agent/runner.py:928` — logs retry cap from tenacity config.
- `harness/local_harness/scan.py:308-315` — `SCAN_MAX_RETRIES` loop for HTTP 429
  retries; bound to the target repo, not a rotatable session identifier.

Because there is no session-based counter on an unauthenticated endpoint,
CWE-307 reset-by-session-rotation is not applicable.

**Disposition: NO-MATCH**

---

## Final Disposition Summary

| Audit | Result | Candidate count |
|---|---|---|
| 1. Action-scope / wildcard permissions | NO-MATCH (no cloud/auth SDK) | 0 |
| 2. Credential-issuing sinks | NO-MATCH | 0 |
| 3. Cryptographic sinks | SAFE | 0 |
| 4. Sensitive data storage | NO-MATCH (no browser storage) | 0 |
| 5. Concurrency / race conditions | SAFE | 0 |
| 6. Rate-limit / attempt counters | NO-MATCH (no web sessions) | 0 |

**Total sink-driven candidates: 0**
