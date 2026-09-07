# Sink-Driven Audit Results — 2026-09-06 (manual run)

Scope: `vulnhunter-agent/agent/*.py`, `vulnhunter-agent/vulnhunter/app.py` (stub, 6 lines),
`harness/local_harness/**/*.py` (non-test). Branch eval/model-bakeoff-reports @ 9234a8e.
Method: start at each dangerous sink, trace backward to reachability. No VULN-NNN IDs assigned.

## 1. ACTION-SCOPE AUDIT — no cloud/auth SDK in scope, NO CANDIDATE

Searched for wildcard permission constants (`Action: "*"`, `s3:*`, `iam:*`, `Allow *`),
IAM policy documents, boto3/botocore, google-cloud/azure SDKs. None exist: the agent is a
CLI orchestrator with no cloud SDK dependency and no IAM policy authoring surface.
Closest analogues checked:
- `agent/build_settings.py:27-30` — sandbox deny/allow path lists (`/`, `/app`, `/etc`, …)
  are Claude Code sandbox settings, not IAM; no wildcards granting privilege.
- `agent/_url.py:80-126` (`inject_token`) — token attachment gated on exact hostname match
  plus optional `allowed_path_prefixes` (empty tuple = deny-all, used for
  attacker-influenceable additional-repo clones in `verify_resolve.py:140-144`). Gate holds.

## 2. CREDENTIAL-ISSUING SINK AUDIT — no in-scope issuance, NO CANDIDATE

Greps for AssumeRole/sts/`get_session_token`/keygen/mint/vend: only hits are comments and the
OAuth2 client-credentials redemption in `agent/auth.py:115-148` (`OAuthTokenManager._refresh`,
POSTs client_id+client_secret to the operator-configured token endpoint, TLS-verified via
`resolve_verify`). This is the agent redeeming its own configured credential, not vending
credentials to callers — there is no request-type/access-level branching to check because
there is no multi-tenant issuance surface. GitHub App JWT minting / installation-token
creation lives in the external wrapper process (out of scope); in-scope `token_client.py`
is a pure file consumer with a deliberate 50 ms retry-once on the atomic-rename window
(documented TOKEN-FILE-002, not a TOCTOU defect). Each caller of `get_valid_token()` uses
the token verbatim as its own bearer; no privilege branching exists or is needed.

## 3. CRYPTOGRAPHIC SINK AUDIT — no weak crypto in security context, NO CANDIDATE

Crypto call inventory (production code):
- `agent/verify.py:1061` — `hashlib.sha256(hint.encode()).hexdigest()[:12]`: (a) SHA-256,
  truncated to 48 bits; (b) NON-sensitive — cache/dedup key for a repo hint, not an
  integrity boundary; (c) n/a; (d) n/a. Truncation acceptable in this context.
- `agent/issues_extract.py:121` — `hashlib.sha256(raw).hexdigest()[:16]`: same assessment,
  dedup fingerprint only.
- `agent/audit.py:80` — `secrets.token_bytes(10)` (ULID entropy); `agent/issues_dedup.py:147`
  — `secrets.token_hex(8)` (prompt-injection nonce delimiter). Both use the CSPRNG correctly;
  no `random.*` PRNG feeds any key/nonce. No AES/DES/RSA/ECDSA/Fernet/JWT/HMAC call sites,
  no MD5/SHA1/ECB, no extractable keys serialized anywhere (no browser storage exists —
  pure Python CLI; see §4).

## 4. SENSITIVE DATA STORAGE AUDIT — no browser storage surface, NO CANDIDATE

Grep for `localStorage`/`sessionStorage`/`document.cookie`/`Set-Cookie` across the repo:
zero hits in production code (only references are in `vulnhunt/phases/phase2_hunt.md`
playbook text). The product is a Python CLI with no browser, cookie, or web-storage sink.
Server-side token handling reviewed instead: bearer tokens are held in memory
(`auth.py`, `token_client.py` no-cache contract), redacted in logs via `_url.redact`
(CWE-532, residual VULN-012 already accepted), and audit free-text passes through `_redact`
(`audit.py:191-192,368`). Hardening note (not a candidate): `agent/runner.py:545-549`
logs an 8-char token prefix + 4-char suffix at DEBUG level — gated below default log level
with an explanatory comment; acceptable, no change proposed.

## 5. CONCURRENCY / RACE CONDITION AUDIT — parallel dispatch is main-thread-aggregated, NO CANDIDATE

Async-dispatch inventory:
- `harness/local_harness/scan.py:339-366` (`scan_targets`): `ThreadPoolExecutor.submit` per
  target; state mutation (`results.append`, `completed_keys.add`) occurs ONLY in the main
  thread's `as_completed` loop — no shared-state write from workers, no lock needed. Gate holds.
- `harness/local_harness/benchmark/analyze_misses.py:429-432`: identical pattern —
  workers return dicts, main thread appends. Gate holds.
- `agent/` (asyncio): no `create_task`/`gather`/threading; sequential `asyncio.run` entry
  points plus `await asyncio.sleep` backoffs. `audit.py:54-65` documents `ULIDGenerator`
  as explicitly not thread-safe with single-asyncio-loop justification and a wrap-in-lock
  instruction for future multiplexing — acknowledged design constraint, not reachable today.
- `agent/issues.py:261-277`: GET→404/POST→422 label-create race handled with re-GET
  disambiguation (benign duplicate-label outcome). Atomic writes via `os.replace`
  (`manifest.py:61-63`, `config.py:atomic_write_json`) are crash-safe by construction.

## 6. RATE-LIMIT / ATTEMPT-COUNTER AUDIT — no unauthenticated endpoint surface, NO CANDIDATE

This codebase exposes no network server: no login route, no unauthenticated endpoint, no
session binding identifier to rotate. Attempt-counter-like constructs found are all
in-process LLM/API retry loops with no attacker-resettable binding:
- `agent/runner.py:434,441` (`_MAX_CONSECUTIVE_AUTH_FAILURES=3`, `_MAX_CONSECUTIVE_RATE_LIMITS=3`) —
  consecutive-failure counters on the Bedrock/SDK stream; reset only by observed success
  frames, not by any client-supplied identifier. No bypass.
- `agent/_llm.py:309-331`, `agent/issues_fetch.py:132-155`, `harness/.../scan.py:293-317`,
  `harness/.../benchmark/judge.py:90-106` — fixed backoff/retry caps on outbound calls;
  not authentication gates at all.
- `agent/_github_verify.py:38-45` — pagination/byte budgets (CWE-400) bound attacker-influenced
  timeline reads; fail-closed caps, no counter to reset.

## Summary

Six sink families audited; zero candidates. The codebase is a CLI orchestrator with no cloud
SDK, no credential-vending surface, no browser storage, CSPRNG-correct randomness with
SHA-256 confined to non-security dedup keys, main-thread-aggregated thread pools, and no
network authentication surface. Two hardening notes (token prefix at DEBUG, `_redact`
residual VULN-012) are already documented/accepted in-tree.
