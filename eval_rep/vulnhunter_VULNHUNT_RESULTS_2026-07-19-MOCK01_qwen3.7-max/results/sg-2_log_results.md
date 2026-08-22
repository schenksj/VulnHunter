# SG-2 LOG Trace Results — Logic/Crypto Class Group

## Partition: SG-2 (verify-mode agent)

### Class Group: LOG (Logic/Crypto)

**Scope**: Race conditions, cache isolation, credential scope, resource exhaustion (CWE-400),
prototype pollution, crypto issues, integer overflow, deserialization.

---

## Input Dispositions

| # | Input | Disposition | Rationale |
|---|-------|-------------|-----------|
| 2  | CLI positional arg `targets` (issue URLs) | NO-MATCH | Parsed via `urlparse` for GitHub API calls only. No LOG-class sink. Subprocess argv reaches INJ sinks (already defended — list-form argv). |
| 3  | CLI flag `--config` | NO-MATCH | Config file path resolved via `Path.expanduser().resolve()`, loaded by `tomllib` (standard library, safe). No LOG-class sink. |
| 4  | CLI flag `--model` | NO-MATCH | Model name string forwarded to SDK options and `build_claude_settings`. No LOG-class sink reached. |
| 6  | CLI flag `--commit` | NO-MATCH | Hex SHA validated by `_COMMIT_SHA_RE` at `clone.py:28` before reaching subprocess argv. INJ sink, already defended (pre-existing CWE-88). |
| 7  | CLI flag `--scratch-dir` | NO-MATCH | Directory path used for `Path.mkdir(parents=True)`. INJ sink (path traversal), not LOG-class. Containment check at `verify.py:760`. |
| 17 | Config file (TOML) — all sections | NO-MATCH | Values loaded via `tomllib`, type-coerced by `_coerce()` in `config.py:342-353`. No LOG-class sink. Auth mode validated against allow-list (`api_key`/`bedrock_oauth`) at `config.py:417`. |
| 18 | Broker token file (JSON) — `token`, `expires_at`, `app_id` | NO-MATCH | Read from local filesystem (`{broker_token_dir}/{role}.json`), parsed via `json.loads`. Not attacker-controlled; trust: internal broker daemon. No LOG-class sink. |
| 20 | Git repo URL from issue body (`repo_hint`) | NO-MATCH | Resolved through `resolve_repo_hint()` with `allowed_clone_hosts` allowlist (`verify_resolve.py:63-100`). Reaches clone subprocess (INJ, already defended — pre-existing CWE-918). |
| 21 | Commit SHA (CLI or issue) | NO-MATCH | Same path as input #6. Regex-validated `_COMMIT_SHA_RE` at `clone.py:205`. INJ sink, pre-existing CWE-88 defense. |
| 22 | GitHub API response body — issue body, labels | NO-MATCH | Issue body parsed for regex-validated markers (`verify_extract.py:77-92`), narrative built, content fed to LLM via SDK. No LOG-class sink. LLM output steering is INJ/NAV class. |
| 23 | GitHub issue body (verify) | NO-MATCH | Body reconstructed from GraphQL edit history (`_body_reconstruct.py:43-92`), markers extracted via regex. Content reaches LLM and comments.md. No LOG-class sink. |
| 24 | GitHub issue comments | NO-MATCH | Comments bounded by pagination caps (`max_pages=20`) and cumulative body size (`max_total_bytes=5_000_000`) at `_github_verify.py:268-330`. Content neutralized, reaches LLM. No LOG-class sink. Resource exhaustion already defended (pre-existing CWE-400). |
| 25 | GitHub webhooks/edit history (userContentEdits) | NO-MATCH | Edit diffs bounded by per-diff cap (`max_diff_bytes=200_000`) and cumulative cap (`max_total_bytes=5_000_000`) at `_github_verify.py:499-531`. Body reconstruction returns oldest snapshot. No LOG-class sink. |
| 48 | Repo hint URL (cross-repo) | NO-MATCH | Same resolution path as input #20. Host allowlist at `resolve_repo_hint()`. Token path prefix scoping via `authorized_token_path_prefixes()` (`verify_resolve.py:103-122`). Already defended (pre-existing CWE-918, CWE-441). |

---

## Absent-Input Analysis

| Input | Security-critical? | Omission Behavior | Bypass Found? |
|-------|-------------------|-------------------|---------------|
| `--config` | No | Falls back to env vars, then default path. If all missing, required fields raise `ValueError`. Fails closed. | No |
| `--model` | No | Uses config default. No security check skipped. | No |
| `--commit` | No | Defaults to HEAD clone. No security check bypassed. | No |
| `--scratch-dir` | No | Uses config default. No security check bypassed. | No |
| `scan_token` | Yes | Checked at `verify.py:174-180`, returns `_EXIT_AUTH_FAILURE` if empty. Fails closed. | No |
| `broker_token_dir` | No | Falls back to config tokens when empty. No bypass. | No |
| `repo_aliases` | No | Empty aliases → no URL hints resolve → all go to `ignored_hints`. No bypass. | No |
| `allowed_clone_hosts` | No | Empty → only `github.host` allowed. No bypass. | No |

No conditional validation bypasses found.

---

## Authentication Branch Enumeration

**GitHub API**: Single authentication method (bearer token via `scan` role). No weaker-credential branch.

**Anthropic API**: Two modes dispatched by `make_token_manager()` at `auth.py:116-126`:
1. `api_key` — direct Anthropic API key
2. `bedrock_oauth` — OAuth2 client-credentials flow

Both are server-side credentials, not attacker-accessible. No weaker-credential branch exploitable by an external attacker.

---

## LOG-Class Sink Coverage Summary

| Sink Category | Present in Verify Mode? | Notes |
|---|---|---|
| Cryptographic operations | No | No cipher creation, hashing, key derivation, or RNG by user input |
| Weak algorithms (MD5/SHA1/DES/RC4) | No | No security-relevant hashing in verify path |
| Insecure random number generation | No | `hashlib.sha256` used at `verify.py:1061` for deterministic subdir names |
| Disabled TLS validation | No | `resolve_verify()` returns `True` (system trust) or config CA path at `auth.py:37-42`. `NODE_TLS_REJECT_UNAUTHORIZED=""` (empty, not `"0"`) at `build_settings.py:88` — does not disable validation in Node.js |
| Deserialization (pickle/yaml.load/etc.) | No | Only `json.loads` and `tomllib.load`, both safe |
| Race conditions | No | Sequential execution throughout verify orchestrator. No shared mutable state across concurrent tasks |
| Check-then-act on shared state | No | `OAuthTokenManager._refresh()` at `auth.py:80-113` has theoretical concurrent-access race, but verify mode creates separate instances per purpose (`name="verify"`, `name="verify-refs"`) and runs sequentially |
| Cache isolation failures | No | `BrokerTokenAuth` re-reads from disk on every request (no in-agent cache). `OAuthTokenManager` caches per-instance but instances are not shared |
| Credential/Policy scope over-permissioning | Evaluated | `authorized_token_path_prefixes()` derives owner-level prefixes from aliases (`verify_resolve.py:103-122`). All repos under an alias owner receive the operator's token. Gate 3 eliminates: the token is injected into a clone URL the operator initiated; the repo owner sees authentication but does not receive the token value. No new attacker capability per `clone.py:143-163` (token scrubbed from `.git/config` post-clone) |
| Resource exhaustion (CWE-400) | Defended | Pagination caps + cumulative body size caps at `_github_verify.py:268-330, 439-540`. Pre-existing defense documented |
| Prototype pollution (CWE-1321) | N/A | Python codebase |
| Integer overflow (CWE-190) | N/A | Python arbitrary-precision integers |
| Memory safety | N/A | Python codebase, no C extensions or unsafe blocks |

---

## Cross-Class Observations

No cross-class observations. All inputs reach INJ-class sinks (subprocess argv, path operations) which are already defended with pre-existing mitigations (list-form argv, regex validation, path containment checks, host allowlists).

---

## Final Summary

**CANDIDATE**: 0
**SAFE**: 0 (no LOG-class sinks reached to evaluate)
**NO-MATCH**: 14 (all inputs)
**CROSS-CLASS**: 0
**DESIGN-INTENT**: 0

The verify-mode code path does not contain exploitable LOG-class sinks. All subprocess calls use list-form argv (no shell injection). All cryptographic/TLS operations use proper validation. Resource exhaustion vectors are bounded by explicit caps. No race conditions exist on shared mutable state. No deserialization of untrusted data occurs. Credential scoping is intentional and non-exploitable per Gate 3 analysis.
