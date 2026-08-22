# SG-3 LOG Trace Results

## Input #6: GitHub tokens via env (`ANTHROPIC_API_KEY`, `VULNHUNT_GITHUB_SCAN_TOKEN`, `VULNHUNT_GITHUB_REPORTS_TOKEN`) at config.py:424-426, 580-586

**Disposition: SAFE**

### Trace Summary
Tokens load at startup via `config.py:load_config()` → stored in `GitHubConfig.scan_token` / `reports_token` (frozen dataclasses) → retrieved per-role via `token_client.get_github_token()` → passed to `shallow_clone()` / `clone_at_commit()` / `publish_results()` → injected into clone URLs via `_url.inject_token()`.

### LOG-Class Gate Analysis

| Gate | Result | Evidence |
|------|--------|----------|
| **Crypto: Hardcoded/weak secrets** | PASS | Tokens sourced from env/TOML only; no defaults, no hardcoded values (config.py:424-426, 580-586) |
| **Crypto: Weak algorithms** | PASS | No cryptographic operations on tokens; passed verbatim to GitHub |
| **Crypto: Insecure RNG** | PASS | No RNG used for token handling |
| **Crypto: Missing TLS validation** | PASS | `auth.py:resolve_verify()` returns `True` (system trust) or custom CA path; never `False` (line 37-42). `OAuthTokenManager` uses `httpx.Client(verify=self._verify)` |
| **Race: Check-then-act (token refresh)** | PASS | `OAuthTokenManager._refresh()` has TOCTOU window but worst case = duplicate token requests; no auth bypass. Python GIL makes token assignment atomic. |
| **Race: TOCTOU (broker file read)** | PASS | `token_client.py:_read_broker_file()` implements 50ms retry for atomic-rename window (TOKEN-FILE-002). Broker is trusted component. |
| **Rate-limit bypass** | PASS | No rate-limiting logic in token path; tokens are bearer credentials, not rate-limit counters |
| **Integer overflow** | PASS | No arithmetic on token values |
| **Access control (OR/AND)** | PASS | `inject_token()` requires ALL: token present + HTTPS + no existing creds + host match + (path prefix match if prefixes set) — AND logic throughout (_url.py:104-119) |
| **Null/error checks** | PASS | Empty token → no injection (line 104); missing broker file → retry → exception; failed token refresh → `AuthTokenError` propagated |
| **Cache isolation** | PASS | `OAuthTokenManager` caches per-instance (one per `make_token_manager()` call with distinct name). `BrokerTokenAuth` explicitly zero-cache (reads file per request). No multi-tenant cache keys. |
| **Cache revocation window** | PASS | OAuth cache uses `expiry_safety_factor` (default 0.9) to refresh before expiry (auth.py:111) |
| **Credential over-permissioning** | PASS | Agent consumes operator-provided tokens; does not generate IAM policies/scopes. Two distinct tokens (`scan` vs `reports`) used only at hardcoded call sites (__main__.py:907, 940; publish.py:255). No wildcard action grants. |
| **Access-type leakage** | PASS | Role (`scan`/`reports`) hardcoded at each call site; no attacker-controlled discriminator gates credential path |
| **Supplemental grants** | PASS | `allowed_token_path_prefixes` restricts token attachment; never grants additional permissions |
| **ReDoS** | PASS | Redaction regexes in `_url.py` (lines 16-25) are simple alternations/character classes; no nested quantifiers |
| **Unbounded allocation** | PASS | Token values from operator config; not attacker-controlled. GitHub enforces token length limits. |
| **Recursive parsing** | PASS | No recursive deserialization of token data |
| **Deserialization** | PASS | `tomllib.load()` on operator config; `json.loads()` on broker files (trusted writer) |

**Conclusion**: Token flow is the application's designed auth mechanism. All LOG-class sinks have effective controls. No vulnerability.

---

## Input #8: GitHub API response / `effective_url` with injected token at clone.py:98-103, _url.py:80-126

**Disposition: DESIGN-INTENT**

### Trace Summary
`inject_token()` constructs `effective_url` with `x-access-token:<token>@host` basic auth → passed to `git clone`/`git fetch` subprocess (clone.py:118-119, 250-258) → post-clone, `git remote set-url origin` scrubs token from `.git/config` (clone.py:145-164).

### LOG-Class Gate Analysis

| Gate | Result | Evidence |
|------|--------|----------|
| **Crypto: Credential in URL** | DESIGN-INTENT | Token injection into HTTPS URL is GitHub's documented PAT auth method. Code explicitly scrubs afterward (clone.py:145-164). Comment acknowledges: "Don't fail the clone over this — but log so the operator knows to handle the clone as token-bearing." |
| **Race: Check-then-act (clone/re-clone)** | PASS | `target.exists()` check → `rmtree` → `clone` has TOCTOU but in agent-owned `clone_base_dir`; attacker cannot influence. Failure = clone error, not auth bypass. |
| **Race: TOCTOU (inject_token)** | PASS | Host check → path check → token injection all synchronous; no I/O between checks (_url.py:104-126) |
| **Rate-limit bypass** | PASS | No rate limiting on clone operations |
| **Integer overflow** | PASS | `timeout_seconds` (default 300) from config; passed to `subprocess.run(timeout=...)`. Python handles large values; no allocation based on timeout. |
| **Access control (OR/AND)** | PASS | `inject_token()`: all conditions must pass (AND). Path prefix match uses `_path_is_authorized()` with normalized prefix equality or `prefix + "/"` (no delimiter collision; _url.py:70-77) |
| **Null/error checks** | PASS | Scrub failure logged not fatal (clone.py:159-164); clone fails if git returns non-zero (line 131-137) |
| **Cache isolation** | PASS | No caching of `effective_url`; constructed fresh per call |
| **Credential scope** | PASS | Token scope determined by GitHub (PAT/fine-grained); agent only scopes *where* token is sent (host + path prefix). No privilege escalation. |
| **ReDoS** | PASS | No regex on `effective_url`; redaction regexes are simple |
| **Unbounded allocation** | PASS | `effective_url` length = token + repo URL. Token from config; URL from operator (target repo) or attacker (additional repos). Additional repos gated by `allowed_token_path_prefixes` (empty tuple = no token attached). |
| **Recursive parsing** | PASS | None |
| **SSH→HTTPS rewrite** | PASS | `inject_token()` only rewrites `http`/`https` schemes (line 108). `git@` SSH URLs returned unchanged — correct, SSH uses key auth. |
| **Large repo handling** | PASS | `--depth 1` shallow clone; single-commit fetch in `clone_at_commit` (line 254-258). GitHub enforces repo/file size limits. |

**Gate 0 (Design Intent)**: The `effective_url` construction and post-clone scrub is the *intended authentication mechanism* for private repos. The brief window where the token resides in `.git/config` is explicitly acknowledged and accepted (clone.py:140-144, 159-164). Not a vulnerability — an operational risk documented in code.

**Gate 3 (New Capability)**: Even if an attacker with local FS access reads a crashed clone's `.git/config`, they gain a token the operator already provisioned. No *new* capability beyond what the operator's token already grants.

---

## Summary

| Input | Disposition | Rationale |
|-------|-------------|-----------|
| #6: GitHub tokens via env | **SAFE** | Proper loading, scoping, TLS validation, cache isolation; no LOG-class sink reached without controls |
| #8: effective_url with token | **DESIGN-INTENT** | Token-in-URL is designed auth flow; post-clone scrub is best-effort cleanup; no attacker gain |

No CANDIDATE findings for LOG class in this partition.