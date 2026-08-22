# Partition SG-1 LOG Trace Agent Results

> **Class group focus:** Race conditions, cache isolation, credential scope,
> resource exhaustion, prototype pollution, crypto issues, integer overflow
> **Target:** `/Users/schenksj/tmp/x/vulnhunter` (first-party Python under `vulnhunter-agent/`)
> **Mode:** READ-ONLY / static only

---

## Summary

No CANDIDATE findings in the LOG class group. All 19 inputs were traced
forward through every assignment, call, and transformation. No input
reaches a dangerous sink in the LOG class group (crypto, race condition,
cache isolation, credential scope, resource exhaustion, prototype
pollution, integer overflow) without effective sanitization or
type-constraint.

Key observations per class:

- **Crypto**: `resolve_verify` (auth.py:37-42) returns `True` (system
  trust store) or a configured CA bundle path — never `False`. No
  `verify=False`, `-k`/`--insecure`, or `AllowAllHostnameVerifier` anywhere.
  `NODE_TLS_REJECT_UNAUTHORIZED` IS referenced at build_settings.py:88, but
  set to `""` (empty string) — a deliberate defensive blank-out grouped with
  the proxy env-var clears, NOT `"0"`. Node.js disables TLS rejection only
  when the value equals `"0"`; `""` does not match, so TLS validation stays
  ON in the Claude Code subprocess. The value is hardcoded by the agent
  (not attacker-controlled) and overrides any inherited dangerous host `=0`.
  See the dedicated disposition below. `hashlib.sha256` used only for
  idempotency keys (issues_extract.py:121), not for security.
  `secrets.token_bytes`/`token_hex` used for ULID randomness (audit.py:80)
  and prompt-injection nonces (issues_dedup.py:147). No MD5/SHA1/DES/RC4.
  No hardcoded secrets (all from config/env/broker).

- **Resource exhaustion**: Pagination bounded by `max_open_issues` (default
  1000, issues_fetch.py:112). Issue body truncated to 4000 chars
  (issues_dedup.py:54). Dedup chunking bounded by token budget
  (issues_dedup.py:196-223). All regexes applied to attacker-controlled
  data audited for ReDoS — none have nested quantifiers or overlapping
  alternation. No recursive parsing without depth limits.

- **Race conditions**: Single-threaded asyncio loop — no concurrent-request
  race surface. Token broker file read retries once on
  FileNotFoundError/JSONDecodeError to absorb atomic-rename window
  (token_client.py:96-102). Manifest write is atomic via `os.replace`
  (manifest.py:105). Label-creation check-then-act handles 422 race
  (issues.py:266-277). No check-then-act on security-critical state.

- **Cache isolation**: `OAuthTokenManager` caches a single-identity token
  (no multi-tenant caching). `BrokerTokenAuth` re-resolves token per
  request (token_client.py:90-93). `@cache` on `skill_version.resolve()`
  caches only a build-version string. No cache key collision risks.

- **Credential scope**: Dual-token system (scan vs reports) with correct
  separation. `inject_token` scopes by host and path prefix (_url.py:80-126).
  `BrokerTokenAuth` re-resolves per request. No wildcard permissions
  generated.

- **Integer overflow**: Python handles arbitrary-precision integers. ULID
  generation uses bit masking (audit.py:78). `int()` conversions on
  bounded/validated data. No allocation-size or array-index arithmetic on
  attacker-controlled values.

- **Prototype pollution**: Python, not JavaScript — not applicable.

- **Deserialization**: No `pickle`/`yaml.load`/`marshal` usage. `json.loads`
  and `tomllib.load` only (safe — produce basic Python types).

---

## Per-Input Dispositions

### NO-MATCH (input does not reach LOG-class sinks)

- **NO-MATCH (#1)**: `repo_url` (CLI positional, local). Flows to
  `shallow_clone` → `inject_token` (host/path matching) → `subprocess.run`
  (git clone with `--` separator). Also flows to `parse_owner_repo` →
  httpx GitHub API URL path interpolation. No crypto/race/cache/resource/
  integer-overflow/prototype-pollution sink reached. (URL path
  interpolation is CROSS-CLASS INJ/NAV, not LOG.)

- **NO-MATCH (#2)**: `--config` path (CLI, local). Flows to
  `tomllib.load` → config dict. `tomllib` is safe (not `yaml.load`/`pickle`).
  No LOG-class sink.

- **NO-MATCH (#3)**: `--model` (CLI, local). Config value for model
  selection. No LOG-class sink.

- **NO-MATCH (#4)**: `--clone-dir` (CLI, local). Flows to
  `Path(clone_base_dir).expanduser().resolve()` → `mkdir`. No LOG-class sink.

- **NO-MATCH (#5)**: `--re-clone` (CLI, local). Boolean flag. No LOG-class sink.

- **NO-MATCH (#6)**: `--scan-id` (CLI, local). OTEL resource attribute
  string. No LOG-class sink.

- **NO-MATCH (#7)**: `--read-only`/`--no-read-only` (CLI, local). Boolean
  for scan prompt suffix. No LOG-class sink.

- **NO-MATCH (#8)**: `--enable-bash` (CLI, local). Boolean for SDK tool
  allow-list. No LOG-class sink.

- **NO-MATCH (#10)**: `--app-id` (CLI, local). Audit record field. Written
  to JSONL via `_serialize` → `_redact` → `os.open(0o600)`. No LOG-class sink.

- **NO-MATCH (#11)**: `--audit-actor` (CLI, local). Audit record field.
  Same path as #10. No LOG-class sink.

- **NO-MATCH (#12)**: `--audit-events-path`/`--audit-findings-path` (CLI,
  local). Flows to `AuditPaths.from_config` → `Path.expanduser().resolve()`
  → `_open_append` with `os.O_WRONLY|O_APPEND|O_CREAT` mode `0o600`
  (audit.py:339). Parent dir `chmod 0o700` (audit.py:335). No race
  condition (single-threaded), no resource exhaustion (append mode), no
  crypto, no integer overflow. CWE-732 (permissions) is mitigated, not a
  LOG-class finding.

- **NO-MATCH (#13)**: `--repo-property NAME=VALUE` (CLI, local). Parsed
  into `dict[str, str]` → `RepoProperties`. Emitted as audit finding-event
  `repo_properties` field via `_serialize` → `_redact`. No LOG-class sink.

- **NO-MATCH (#14)**: Env vars `VULNHUNT_*` (local). Overlay onto config
  dict via `_coerce` (config.py:342-353). `int()`/`float()`/`bool()`/`list`
  coercion — no overflow (Python arbitrary precision). No LOG-class sink.

- **NO-MATCH (#16)**: Config TOML file (local). `tomllib.load` → raw dict.
  Safe parser (no code execution). No LOG-class sink.

- **NO-MATCH (#17)**: GitHub API response — repo custom property values
  (external). Flows: `repo_properties.py:129` httpx GET → `resp.json()` →
  `_coerce_from_payload` (type validation: `isinstance(payload, list)`,
  `isinstance(entry, dict)`, `isinstance(prop, str)`) → `_stringify`
  (normalize to string) → `RepoProperties.values` →
  `build_finding_event(repo_properties=...)` → `_serialize` → `_clean` →
  `_redact` → JSONL file write.

  **ReDoS check (resource exhaustion, CWE-400):** The `redact()` function
  (_url.py:28-48) applies 4 regex passes to all string values in audit
  records, including #17 data:
  - `_BASIC_AUTH_RE = r"://[^@/]+@"` — simple negated class + `+`, no
    nested quantifier
  - `_BEARER_RE = r"(?i)(authorization\s*:\s*(?:bearer|token)\s+)(\S+)"` —
    `\S+` simple quantifier, non-overlapping alternation
  - `_QUERY_TOKEN_RE = r"(?i)([?&](?:access_token|token)=)([^&\s]+)"` —
    fixed-string alternation, simple quantifier
  - `_RAW_TOKEN_RE = r"(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sk-ant-)[A-Za-z0-9_-]+"` —
    fixed-prefix alternation, simple character class + `+`

  None exhibit nested quantifiers or overlapping alternation. No
  catastrophic backtracking. GitHub API response size is server-bounded.
  No unbounded allocation.

  No crypto, race, cache, credential-scope, integer-overflow, or
  prototype-pollution sink reached.

- **NO-MATCH (#18)**: Scan results dir contents — LLM-generated findings
  (second-order, model output from scanned code). Flows:
  `issues_extract.py:198` `readme.read_text()` → LLM `call_json` →
  `json.loads(block)` (_llm.py:450, safe — basic types only) →
  `_coerce_finding` → `Finding` dataclass → multiple consumers:

  1. **Issue rendering** (issues_render.py): `_sanitize_for_issue_body`
     (HTML escape + markdown metacharacter backslash-escaping). CROSS-CLASS
     (CWE-79, not LOG).
  2. **Dedup** (issues_dedup.py): `_build_user_msg` wraps in
     nonce-delimited `<untrusted-data>` envelope; issue body truncated to
     4000 chars (`_ISSUE_BODY_TRUNCATION_CHARS`); chunking bounded by token
     budget. `_KEY_RE = r"<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->""` —
     simple regex, no ReDoS.
  3. **Audit** (audit_extract.py): `build_finding_event` → `_serialize`
     → `_redact`. Same regex analysis as #17 — no ReDoS.

  **Integer overflow check:** `_canonical_vuln_id` calls
  `int(raw_number)` on LLM-emitted digits (issues_extract.py:131). Python
  handles arbitrary-precision integers — no overflow. Result formatted as
  `VULN-{int:03d}` — a long string for huge numbers, but no memory
  allocation issue (single string).

  **Crypto check:** `_compute_vulnfix_key` uses `hashlib.sha256`
  (issues_extract.py:121) for an idempotency key — not a security-sensitive
  use (no authentication, no integrity check relying on it).

  No LOG-class sink reached.

- **NO-MATCH (#19)**: Broker token file (internal). Flows:
  `token_client.py:97` `_read_broker_file` → `path.read_text()` →
  `json.loads()` → `_read_token_field` (validates `token` is non-empty str)
  → `BrokerTokenAuth.auth_flow` sets `Authorization: Bearer {token}` header
  per request.

  **Race condition check:** The retry-once on
  `FileNotFoundError`/`JSONDecodeError` (token_client.py:100-102) absorbs
  the atomic-rename window between the broker's tmpfile write and
  `os.rename`. This is correct race-condition handling, not a vulnerability.
  Single-threaded asyncio — no concurrent-access race.

  **Crypto check:** No TLS bypass, no weak algorithm, no hardcoded secret.
  The token comes from a file the operator/broker controls.

  No LOG-class sink reached.

### SAFE (LOG-class sinks reached, but effective guard / no new capability)

- **SAFE (build_settings.py:88, CWE-295)**: `NODE_TLS_REJECT_UNAUTHORIZED`
  is set to `""` in the env dict passed to the Claude Code subprocess
  (build_settings.py:80-89, reached via `runner.run_vulnhunt` →
  `build_claude_settings` and `_llm._send_prompt` → `build_claude_settings`,
  both production paths). This is the only TLS-rejection env var touched in
  the partition.

  **Gate 0 (intended behavior?)**: The line is grouped with the proxy
  env-var blank-outs (`http_proxy=""`, `https_proxy=""`, etc.) — its
  designed purpose is to CLEAR any inherited dangerous host value (e.g. a
  host shell exporting `NODE_TLS_REJECT_UNAUTHORIZED=0`), giving the
  subprocess a clean, TLS-validating network posture. The design intent is
  to KEEP TLS validation ON, not disable it.

  **Gate 1 (reachable?)**: `build_claude_settings` has 2 production call
  sites (runner.py:678, _llm.py:268). Reachable.

  **Gate 2a (attacker-controlled?)**: The value is a hardcoded string
  literal `""` set by the agent's own code — NOT attacker-controlled. No
  input from the inventory flows into this value. The only way it could be
  a vulnerability is if `""` accidentally disables TLS in Node.js (making
  the agent's own action the defect). Node.js disables TLS rejection only
  when `process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0'`; `""` does not
  match, so the subprocess keeps `tls.REJECT_UNAUTHORIZED = true`. The
  agent's blank-out is a defense, not a bypass.

  **Gate 2b (sanitization?)**: N/A — the value is a safe literal.

  **Gate 3 (new capability?)**: None. Even in the worst case the value is
  not attacker-controlled, so no attacker gains a MitM capability via this
  line. The agent's `resolve_verify` separately guarantees the httpx
  clients in this partition never use `verify=False`.

  **Disposition: SAFE** — defensive blank-out; `""` ≠ `"0"`; value is a
  hardcoded literal, not attacker-controlled. No CWE-295. (READ-ONLY mode
  precluded running a Node probe; the string-equality semantics of Node's
  `NODE_TLS_REJECT_UNAUTHORIZED` check are documented behavior, and the
  value is not `"0"`.)

### CROSS-CLASS (input reaches a sink for a DIFFERENT class group)

- **CROSS-CLASS (#9, issues.py:336/382/424, issues_fetch.py:92,
  repo_properties.py:129, publish.py:91/102/119/128, suspected class:
  INJ/NAV)**: `--issues-target-repo` (CLI, local) flows to
  `parse_owner_repo` → `owner`/`name` interpolated into GitHub API URL
  paths (`f"{api}/repos/{owner}/{name}/..."`). This is URL path
  interpolation — an INJ/NAV class concern, not LOG.

- **CROSS-CLASS (#1, publish.py:91/102/119/128, suspected class: INJ/NAV)**:
  `repo_url` also reaches `parse_owner_repo` → owner/name interpolation
  into GitHub API URL paths in publish.py. Same as #9 — INJ/NAV concern.

### DESIGN-INTENT

- **DESIGN-INTENT (#15)**: `ANTHROPIC_API_KEY` env var (local). The API
  key is an operator-supplied credential necessary for the application's
  core function (authenticating to the Anthropic API). It is read from
  config/env and passed to `ApiKeyTokenManager` (auth.py:45-58), which
  returns it verbatim. This is the designed authentication mechanism —
  not a hardcoded secret or a crypto vulnerability. The key is never logged
  (no `logger` call includes it) and never reaches a LOG-class sink.

---

## Absent-Input Analysis (CVB check)

For each security-critical input that gates a code block:

- **scan_token / reports_token absent**: `get_github_token` returns empty
  string. All callers check `if not token:` and raise/return early
  (issues.py:290, issues_fetch.py:68, repo_properties.py:119,
  publish.py:72, issues.py:618). **Fails closed.** Safe.
- **ssl_cert_path absent**: `resolve_verify` returns `True` (system trust
  store, auth.py:42). Secure default — TLS validation stays on. Safe.
- **broker_token_dir absent**: Falls back to config-supplied
  `scan_token`/`reports_token` (token_client.py:58-64). Safe.
- **config file absent**: `load_config` works if env vars supply all
  required fields. If neither source provides a required field, raises
  `ValueError` (config.py:377-380). **Fails closed.** Safe.
- **audit_writer absent (None)**: No audit emitted. By design — audit is
  optional. Does not bypass any security check. Safe.

No Conditional Validation Bypass (CVB) findings.

---

## Regex ReDoS Audit (CWE-400)

All regexes applied to attacker-controlled data (#17 GitHub API responses,
#18 LLM-generated findings, issue bodies from GitHub) were audited for
catastrophic backtracking:

| Regex | File:Line | Applied to | Nested quantifiers? | Verdict |
|-------|-----------|------------|---------------------|---------|
| `_BASIC_AUTH_RE = r"://[^@/]+@"` | _url.py:16 | audit content (#17/#18) | No | Safe |
| `_BEARER_RE = r"(?i)(authorization...)(\S+)"` | _url.py:18 | audit content (#17/#18) | No | Safe |
| `_QUERY_TOKEN_RE = r"(?i)([?&]...=)([^&\s]+)"` | _url.py:20 | audit content (#17/#18) | No | Safe |
| `_RAW_TOKEN_RE = r"(ghp_\|...)[A-Za-z0-9_-]+"` | _url.py:23 | audit content (#17/#18) | No | Safe |
| `_KEY_RE = r"<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->"` | issues_dedup.py:40 | issue bodies (#18) | No | Safe |
| `_VULN_FILE_RE = r"VULN[-_](\d+)"` | issues_extract.py:69 | filenames | No | Safe |
| `_PUNCTUATION_RE = r"[^\w\s-]"` | issues_render.py:57 | finding titles | No (no quantifier) | Safe |
| `_COMMIT_SHA_RE = r"^[0-9a-f]{7,40}$"` | clone.py:28 | commit SHA | No (fixed range) | Safe |
| `_TIMESTAMP_RE = r"(\d{4}-\d{2}-\d{2}-\d{6})$"` | _github.py:17 | dir names | No | Safe |
| `_SCAN_DATE_RE = r"(\d{4}-\d{2}-\d{2})-\d{6}"` | issues_extract.py:66 | dir names | No | Safe |

No ReDoS vulnerabilities found.

---

## Completeness Check

All 19 inputs in the inventory have a disposition:

| # | Disposition | Summary |
|---|-------------|---------|
| 1 | NO-MATCH + CROSS-CLASS | No LOG sink; reaches INJ/NAV URL interpolation |
| 2 | NO-MATCH | tomllib parse, no LOG sink |
| 3 | NO-MATCH | Model config, no LOG sink |
| 4 | NO-MATCH | Clone dir path, no LOG sink |
| 5 | NO-MATCH | Boolean flag, no LOG sink |
| 6 | NO-MATCH | OTEL attribute, no LOG sink |
| 7 | NO-MATCH | Boolean flag, no LOG sink |
| 8 | NO-MATCH | Boolean flag, no LOG sink |
| 9 | CROSS-CLASS | URL path interpolation → INJ/NAV |
| 10 | NO-MATCH | Audit field, no LOG sink |
| 11 | NO-MATCH | Audit field, no LOG sink |
| 12 | NO-MATCH | Audit file path, 0o600 mode, no LOG sink |
| 13 | NO-MATCH | Repo property dict, no LOG sink |
| 14 | NO-MATCH | Config env overlay, no LOG sink |
| 15 | DESIGN-INTENT | Operator-supplied API key, core function |
| 16 | NO-MATCH | TOML parse, no LOG sink |
| 17 | NO-MATCH | GitHub property values, redacted, no ReDoS, no LOG sink |
| 18 | NO-MATCH | LLM findings, sanitized/redacted, no ReDoS, no LOG sink |
| 19 | NO-MATCH | Broker token file, retry handles race, no LOG sink |
