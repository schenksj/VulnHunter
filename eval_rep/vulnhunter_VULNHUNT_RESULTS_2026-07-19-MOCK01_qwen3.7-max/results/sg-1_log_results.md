# SG-1 LOG Trace Results — Partition SG-1

**Agent class group:** Logic/Crypto (LOG)
**Scope:** Race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow, deserialization, TLS validation, ReDoS
**Codebase root:** `/Users/schenksj/tmp/x/hunting/vulnhunter`

---

## Summary

**LOG-class CANDIDATES found: 0**
**CROSS-CLASS flags: 0**

After tracing all 32 assigned inputs through every LOG-class sink (cryptographic operations, deserialization, race conditions, rate-limit scope, integer overflow, cache/state isolation, credential/policy scope, resource exhaustion, prototype pollution), no LOG-class vulnerabilities were identified. The codebase demonstrates strong defensive design throughout.

---

## Input-by-Input Disposition

| # | Disposition | Reason |
|---|---|---|
| 1 | NO-MATCH | CLI positional `targets` (repo URL) → `shallow_clone()` (S1/S2), `_short_sha()` (S6), `inject_token()` (U1). None are LOG-class sinks. subprocess argv hardened with list form + `--` separator (CWE-88 pre-existing defense). Subprocess sinks are INJ-class. |
| 3 | NO-MATCH | `--config` → `_resolve_config_path()` → `tomllib.load()`. TOML parsing via `tomllib` is safe (no code execution). Config values flow to typed dataclasses. No LOG-class sink. |
| 4 | NO-MATCH | `--model` → `_model_tag()` string manipulation, `config.anthropic.model` stored in frozen dataclass. No LOG-class sink. |
| 5 | NO-MATCH | `--clone-dir` → `clone_base_dir` → `Path(...).expanduser().resolve()` → `shallow_clone(target, clone_base)`. Filesystem path sink is INJ/NAV class. No LOG-class sink. |
| 8 | NO-MATCH | `--repo-property NAME=VALUE` → `_cli_repo_properties()` parses with `partition("=")`, validates non-empty name. Values passed to `RepoProperties` dataclass, emitted to findings JSONL. No LOG-class sink. |
| 9 | NO-MATCH | `--issues-target-repo` → `parse_owner_repo()` → GitHub API calls (H4). API URL construction sinks are INJ/NAV class. No LOG-class sink. |
| 10 | NO-MATCH | `--scan-id` → OTEL resource attributes string concatenation. Metadata only, no LOG-class sink. |
| 11 | NO-MATCH | `VULNHUNT_*` env vars → `_coerce()` (bool/int/float/str) → typed dataclass fields. Coercion is type-safe, invalid values raise `ValueError`. No LOG-class sink. |
| 12 | NO-MATCH | `VULNHUNT_GITHUB_SCAN_TOKEN` → stored in `GitHubConfig.scan_token` → `get_github_token("scan")` → `BrokerTokenAuth` header injection / URL injection. Credential storage with host-match scoping (pre-existing CWE-441 defense). No LOG-class sink. |
| 13 | NO-MATCH | `VULNHUNT_GITHUB_REPORTS_TOKEN` → same pattern as #12, scoped to "reports" role. Host-match scoping via `inject_token()`. No LOG-class sink. |
| 14 | NO-MATCH | `VULNHUNT_GITHUB_BROKER_TOKEN_DIR` → `Path(broker_dir) / f"{role}.json"` → `json.loads()` (safe — Python json module produces only primitives, no code execution). No log-class deserialization sink. |
| 15 | NO-MATCH | `VULNHUNT_OAUTH_CLIENT_SECRET` → `OAuthConfig.client_secret` → OAuth `client_credentials` POST body. Used as plaintext credential, not processed by any LOG-class sink. |
| 16 | **DESIGN-INTENT** | `VULNHUNT_TLS_SSL_CERT_PATH` → `auth.resolve_verify()` returns cert path string → `httpx.Client(verify=cert_path)`. Operator-configured custom CA bundle controls TLS trust stores for OAuth token endpoint + all GitHub API calls. Threat model classifies this as "local/operator" trust level. The code correctly uses operator-configured CA (or system default when empty), never disables verification. |
| 17 | NO-MATCH | TOML config file → `tomllib.load()` (safe parser, no code execution) → typed dataclass fields via `_resolve()`. All values type-coerced before use. No LOG-class sink. |
| 19 | NO-MATCH | `repo_url` → `shallow_clone(repo_url, ...)` → subprocess argv (S1/S2). URL validation via `_reject_option_like()` + `--` separator (CWE-88 defense). No LOG-class sink. |
| 26 | NO-MATCH | Cloned repo file contents → `README.md` read → LLM prompt → `json.loads()` (safe). The LLM output is parsed with `json.loads` (not `eval`/`pickle`) which only produces JSON primitives — no code execution. Prompt injection risk is INJ-class. No LOG-class sink. |
| 27 | NO-MATCH | Cloned repo file paths → `_find_results_dir()` iterdir → `Path` objects used for file system navigation. Paths passed to SDK cwd/Read tool. No LOG-class sink. |
| 28 | NO-MATCH | Scan results README.md → `read_text()` → LLM extractor prompt → `json.loads()`. Same safe pipeline as #26. No LOG-class sink. |
| 29 | NO-MATCH | Published report dir contents → git sparse-checkout → `_discover_finding_files()` filesystem enumeration. File paths only, no binary deserialization. No LOG-class sink. |
| 31 | NO-MATCH | Anthropic API key → `ApiKeyTokenManager.get_valid_token()` returns verbatim → `ANTHROPIC_API_KEY` env var or `ANTHROPIC_AUTH_TOKEN` env for SDK subprocess. Privileged operator secret, no transformation. No LOG-class sink. |
| 32 | **DESIGN-INTENT** | OAuth token endpoint URL → `OAuthTokenManager._refresh()` → `httpx.Client.post(token_endpoint, ...)`. Client credentials sent to operator-configured endpoint. Threat model: operator-controlled config value. Code validates endpoint is non-empty when bedrock_oauth mode is active (`config.py:461-467`). |
| 33 | **DESIGN-INTENT** | Bedrock base URL → `ANTHROPIC_BEDROCK_BASE_URL` env var for SDK subprocess. Operator-configured proxy URL for Anthropic API routing. `build_settings.py:47` extracts hostname for sandbox network allow-list. Threat model: operator-controlled. |
| 34 | **DESIGN-INTENT** | GitHub host → `_github.api_base(host)` → `https://{host}/api/v3` for GHES or `https://api.github.com` for github.com. Operator-configured. Token injection scoping (`inject_token`) limits credential attachment to matching hosts (pre-existing CWE-441 defense). |
| 35 | **DESIGN-INTENT** | Publish destination repo URL → `parse_owner_repo()` → `_validate_token_compatibility()` enforces host match + HTTPS scheme → git clone/push (S8). Operator-configured. Token compatibility check prevents pushing credentials to mismatched hosts. |

---

## LOG-Class Sink Analysis Detail

### Cryptographic Operations
**Finding:** No insecure crypto found.
- SHA-256 used for vulnfix_key (`issues_extract.py:121`) — cryptographically appropriate for idempotency markers
- `secrets.token_hex(8)` for nonce generation (`issues_dedup.py:147`) — cryptographically secure PRNG
- `secrets.token_bytes(10)` for ULID randomness (`audit.py:80`) — cryptographically secure
- System time used only for expiry comparison, not security decisions (`auth.py:74`)
- No hardcoded secrets — all credentials come from config/env

### Deserialization
**Finding:** No unsafe deserialization found.
- All JSON parsing uses `json.loads()` (Python stdlib, produces only primitives)
- TOML uses `tomllib.load()` (Python stdlib, safe parser)
- Broker token files parsed via `json.loads()` (`token_client.py:106`)
- No `pickle`, `yaml.unsafe_load`, `marshal`, `shelve`, `eval()`, `exec()` found in codebase

### TLS Validation
**Finding:** TLS properly enforced; no `verify=False` or `CERT_NONE` anywhere.
- `resolve_verify()` returns `True` (system trust) or operator-configured CA path
- Default behavior validates certificates against system trust store
- No code path disables TLS verification

### Race Conditions
**Finding:** No exploitable TOCTOU or check-then-act gaps.
- Agent is single-process, asyncio event loop — no cross-process concurrency
- `_ensure_label()` race (concurrent label creation) has explicit 422-recheck mitigation (`issues.py:266-277`)
- `AuditWriter` ULID generator explicitly not thread-safe but documented for single-event-loop use (`audit.py:65`)
- `OAuthTokenManager` token cache is instance-scoped (one per stage, no cross-request sharing)
- `_check_no_prior_results()` + `results_dir.mkdir(exist_ok=False)` provides belt-and-suspenders TOCTOU protection

### Resource Exhaustion / ReDoS
**Finding:** No unbounded allocation or ReDoS-vulnerable patterns.
- `max_open_issues` config cap (`issues_fetch.py:112-117`) prevents unbounded pagination
- LLM dedup chunking respects `token_budget_fraction` of model context window (`issues_dedup.py:182-223`)
- Issue body truncation at 4,000 chars (`issues_dedup.py:54`) — bounded
- Free-text audit fields capped at 1,000 chars (`audit.py:708-715`)
- All regex patterns verified non-vulnerable: no nested quantifiers, no alternation with overlapping branches
  - `_BASIC_AUTH_RE`: `://[^@/]+@` (linear, no ambiguity)
  - `_BEARER_RE`: `\s+)(\S+)` (non-overlapping classes)
  - `_TRANSIENT_INDICATOR_RE`: alternation of discrete terms, no quantifiers
  - `_SCAN_DATE_RE`, `_VULN_FILE_RE`, `_KEY_RE`, `_TIMESTAMP_RE`: simple fixed-format patterns

### Cache/State Isolation
**Finding:** No caching of authorization decisions.
- No `@lru_cache`, `@cache` on security-sensitive functions (only `skill_version.resolve()` for build identity)
- `BrokerTokenAuth` per-request token resolution — explicitly no in-agent cache
- `OAuthTokenManager` instance-scoped cache (one token per stage, reset per new manager)
- No shared mutable authorization state across requests

### Credential/Policy Scope
**Finding:** No over-permissioning or wildcard grants.
- Dual-token design (scan/reports) with role-scoped access
- Token injection gated on host match (`_url.py:114`) — prevents cross-host credential leakage
- `_validate_token_compatibility()` in publish prevents pushing to mismatched hosts
- `allowed_token_path_prefixes` scopes token attachment by repo path for verify-mode additional repos
- No IAM policy generation, no wildcard permission grants

### Integer Overflow
**Finding:** Not applicable — Python 3 has arbitrary-precision integers.
- Config int/float parsing via `int()`/`float()` with no bounds-sensitive arithmetic
- No allocation size or array index computed from user-controlled values

### Prototype Pollution
**Finding:** Not applicable — Python codebase (CWE-1321 is JS-only).

---

## Absent-Input Analysis

Checked whether omitting security-critical inputs causes validation to fail open:

| Input | Absent Behavior | Verdict |
|---|---|---|
| #12 (scan_token) | `_validate_modes()` in standalone mode raises `ValueError` requiring scan_token when issues enabled; skipped in broker mode (broker handles auth) | Fail closed (standalone); broker mode correct |
| #13 (reports_token) | `_validate_modes()` raises `ValueError` requiring reports_token when publish enabled | Fail closed |
| #15 (client_secret) | `load_config()` raises `ValueError` when auth_mode=bedrock_oauth and secret empty | Fail closed |
| #16 (TLS cert path) | `resolve_verify()` returns `True` (system trust store) when path empty | Fail closed (system trust) |
| #32 (token_endpoint) | `load_config()` raises `ValueError` when auth_mode=bedrock_oauth and endpoint empty | Fail closed |

No Conditional Validation Bypass (CVB) findings. All security-critical checks fail closed when inputs are absent.

---

## Pre-Existing Defenses Acknowledged

The following defenses were recognized and not re-evaluated per the partition instructions:
- CWE-88: `_reject_option_like()` + `--` end-of-options + `_COMMIT_SHA_RE` hex validation
- CWE-441: `inject_token()` host + path prefix matching
- CWE-532: 4-pass `redact()` + `0o600`/`0o700` file perms
- CWE-79: HTML + markdown backslash escaping via `_sanitize_for_issue_body()`
- CWE-1427: Nonce-delimited envelopes + `_neutralize_markers`
- CWE-732: Audit files `0o600`, parent dir `0o700`
- All subprocess: List-form argv (no `shell=True`)

---

## Conclusion

The vulnhunter-agent codebase demonstrates strong defensive design against LOG-class attacks. Cryptographic operations use secure algorithms and PRNGs, deserialization is limited to safe stdlib JSON/TOML parsers, TLS validation is enforced (not disabled), resource bounds are configured with explicit caps, token scoping prevents cross-host credential leakage, and all security-critical validation fails closed when inputs are absent. No LOG-class vulnerabilities were identified in this partition.
