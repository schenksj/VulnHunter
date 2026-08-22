# SG-1 INJ Trace Results

**Partition:** SG-1 (scan-mode agent)
**Class Group:** Injection (INJ)
**Codebase root:** `/Users/schenksj/tmp/x/hunting/vulnhunter`

---

## Dispositions

### Input #1: CLI positional arg `targets` (repo URL)
**SAFE** — reaches S1 (clone.py:118 `subprocess.run` git clone) and S2 (clone.py:148 `git remote set-url`) and F1 (clone.py:81 `Path / _derive_repo_name`). Defended by: (1) list-form argv with no `shell=True` (per pre-existing defense), (2) `_reject_option_like()` at clone.py:109 + `--` end-of-options separator at clone.py:119 (CWE-88 guard), (3) `inject_token()` host-matching at _url.py:114 prevents token injection to non-matching hosts (CWE-441 guard), (4) `_derive_repo_name()` regex `[^A-Za-z0-9._-]` → `_` at clone.py:52 strips path separators and `..` preventing path traversal (CWE-22 guard). Operator-controlled per threat model.

### Input #3: CLI flag `--config`
**NO-MATCH** — only consumed by `_resolve_config_path()` (__main__.py → config.py:312) to locate the TOML config file. Never reaches an INJ-class sink.

### Input #4: CLI flag `--model`
**NO-MATCH** — stored in `config.anthropic.model`, used in `_model_tag()` (runner.py:102) for prompt string injection and `_llm.call_json()` as an API parameter. Never reaches an INJ-class sink.

### Input #5: CLI flag `--clone-dir`
**SAFE** — flows to `Path(clone_base_dir).expanduser().resolve()` at clone.py:79 which resolves symlinks and normalizes the path, preventing path traversal. Used only as `base` dir for `mkdir` + target clone destination. Operator-controlled per threat model.

### Input #8: CLI flag `--repo-property NAME=VALUE`
**NO-MATCH** (INJ) — `NAME` and `VALUE` are stored in `RepoProperties.values` dict and forwarded to `build_finding_event()` via `repo_properties` kwarg (issues.py:100-130). The values are serialized to JSONL via `json.dumps()`, not shell/SQL/HTML sinks. **CROSS-CLASS** (input #8, sink: issues.py:100→audit.py `build_finding_event()`, suspected class: LOG, CWE-915) — operator-controlled field names could collide with built-in audit record fields in the findings event, constituting potential mass-assignment on the audit record. However, the threat model classifies CLI args as operator-controlled; the operator already controls the audit files they write to.

### Input #9: CLI flag `--issues-target-repo`
**NO-MATCH** — parsed by `parse_owner_repo()` (_github.py:35) which extracts exactly two path segments. The `api` base URL is always constructed from `config.github.host` (operator-controlled config), not from this input. Owner/name are URL path components consumed by GitHub's REST API routing, not INJ sinks.

### Input #10: CLI flag `--scan-id`
**NO-MATCH** — stored as a metadata string used in OTEL resource attributes and audit event fields. Never reaches an INJ-class sink.

### Input #11: Env var `VULNHUNT_*` (all config values)
**NO-MATCH** — consumed exclusively by `load_config()` (config.py:392). Each env var is type-coerced by `_coerce()` (config.py:342) per its destination field type. No env var value reaches an INJ-class sink without being consumed as a typed config attribute first. Operator-controlled per threat model.

### Input #12: Env var `VULNHUNT_GITHUB_SCAN_TOKEN`
**NO-MATCH** — stored as `config.github.scan_token`, retrieved via `get_github_token("scan", config)` (token_client.py:55), and set as `Authorization: Bearer <token>` header on httpx requests via `BrokerTokenAuth.auth_flow()` (token_client.py:90-93). Never interpolated into URLs, shell commands, or templates. Token injection via `inject_token()` (_url.py:80) is host-gated (CWE-441 defense).

### Input #13: Env var `VULNHUNT_GITHUB_REPORTS_TOKEN`
**NO-MATCH** — same path as #12 with role="reports". Retrieved, set as Bearer header, never reaches INJ sink.

### Input #14: Env var `VULNHUNT_GITHUB_BROKER_TOKEN_DIR`
**SAFE** — used as `Path(broker_dir)` in `_read_broker_file()` (token_client.py:96), then `broker_dir / f"{role}.json"` constructs a file path for `read_text()` (token_client.py:106). The role is a hardcoded `Literal["scan", "reports"]` enum, not attacker-controlled. The directory path itself is operator-controlled config.

### Input #15: Env var `VULNHUNT_OAUTH_CLIENT_SECRET`
**NO-MATCH** — sent as `client_secret` form field in `httpx.Client.post()` body (auth.py:88). URL-encoded by httpx, not an INJ sink.

### Input #16: Env var `VULNHUNT_TLS_SSL_CERT_PATH`
**NO-MATCH** — passed as `verify=` parameter to httpx Client (auth.py:39-42). httpx uses it as a CA bundle path for TLS validation. Not an INJ-class sink.

### Input #17: Config file (TOML) all `[sections]`
**NO-MATCH** — consumed by `tomllib.load()` (config.py:401) and resolved per-field via `_resolve()` (config.py:356). All values are operator-controlled per threat model. No individual TOML value reaches an INJ-class sink. `bedrock_base_url` (config.py:432) is forwarded to the Bedrock SDK client, not httpx directly. `oauth.token_endpoint` (config.py:445) is the target URL of an httpx POST — but operator-controlled, so DESIGN-INTENT for OAuth token acquisition.

### Input #19: Git repo URL (user-supplied) `repo_url`
**SAFE** — identical flow to input #1 (same `repo_url` reaches the same sinks in clone.py). Defended by the same set of guards: list-form argv, `_reject_option_like()`, `--` separator, `inject_token()` host matching, `_derive_repo_name()` regex sanitization. Operator-controlled per threat model.

### Input #26: Cloned repo file contents (attacker-controlled)
**SAFE** — most dangerous data flow per threat model. Flows: repo files → LLM scan session (S7, runner.py) → extracted findings → `_sanitize_for_issue_body()` (issues_render.py:136, pre-existing CWE-79 defense) → GitHub issue body (T1). Audit emission path: findings → `json.dumps()` (audit.py) → JSONL files (T3). The sanitizer at issues_render.py:104-118 applies `html.escape()` + backslash-escaping of `\`, `` ` ``, `[`, `]`, which covers HTML tags (`<img>`, `<a>`, `<!--`), markdown links (`[text](url)`), and inline code fences for the GitHub issue body context. JSONL emission uses `json.dumps()` which auto-escapes string values (immune to JSON injection). Pre-existing defense CWE-79 covers GitHub's rendered markdown context.

### Input #27: Cloned repo file paths (attacker-controlled)
**SAFE** — file paths enter the LLM scan as data references (S7). Path-derived strings appear in Finding `location` field, which flows through `_sanitize_for_issue_body()` (issues_render.py:141) before GitHub issue rendering (T1). Same defense chain as #26.

### Input #28: Scan results README.md (attacker-influence)
**SAFE** — read by `extract_findings()` (issues_extract.py:198), forwarded to LLM for structured extraction. Extracted Finding fields are all passed through `_sanitize_for_issue_body()` (issues_render.py:136-151) before GitHub issue rendering (T1). Same defense chain as #26.

### Input #29: Published report dir contents (attacker-influenced)
**SAFE** — same pipeline as #28. Downloaded from the publish destination, read as a scan report, finding extraction, sanitization, issue creation. Pre-existing CWE-79 defense applies.

### Input #31: Anthropic API key `api_key`
**NO-MATCH** — passed to `ApiKeyTokenManager` (auth.py:53) and consumed by the Claude Agent SDK as an API credential. Never reaches an INJ-class sink.

### Input #32: OAuth token endpoint URL `token_endpoint`
**DESIGN-INTENT** — used as the target URL of `httpx.Client.post()` at auth.py:83. The operator configures where their OAuth token endpoint lives; sending credentials to it is the application's designed purpose. If the operator sets a malicious endpoint, they are attacking themselves (operator-controlled per threat model).

### Input #33: Bedrock base URL `bedrock_base_url`
**NO-MATCH** — forwarded to the AWS Bedrock SDK client (not httpx directly). Operator-controlled config specifying the API base URL. DESIGN-INTENT — operator specifies where API calls route.

### Input #34: GitHub host `host`
**DESIGN-INTENT** — used in `api_base()` (_github.py:30) to construct GitHub API URLs (`https://{host}/api/v3` for GHE). Operator-controlled config specifying which GitHub Enterprise host to target. Also used in `inject_token()` host matching (_url.py:114). DESIGN-INTENT.

### Input #35: Publish destination repo URL `destination_repo`
**SAFE** — reaches `inject_token()` (publish.py:253) which validates scheme (http/https only, _url.py:108) and host matching (_url.py:114) before URL construction, then used in git subprocess list-form argv (publish.py:283-374) with absolute git executable path. Also reaches `parse_owner_repo()` for GitHub REST API URLs (publish.py:91) where api is always from `api_base(config.github.host)`. Operator-controlled per threat model.

---

## Absent-Input Analysis

All security-critical code blocks in the scan-mode agent properly fail closed when inputs are absent:

- **Token absence:** `_validate_modes()` (__main__.py:482-497) rejects inconsistent token/stage combinations before any work begins. `get_github_token()` (token_client.py:55) returns empty string for missing tokens; callers like `ensure_destination_repo()` (publish.py:72) and `fetch_open_issues_with_label()` (issues_fetch.py:67) raise clear errors. No conditional validation bypass.
- **Config file absence:** `_resolve_config_path()` (config.py:312) returns None; `load_config()` (config.py:399) proceeds with empty raw dict. Required fields raise `ValueError` via `_resolve(required=True)` (config.py:377). No fail-open.
- **CLI arg absence:** argparse `nargs="+"` on `targets` (__main__.py:109) requires at least one positional. No absent-input bypass.

No Conditional Validation Bypass candidates found.

---

## Summary

**CANDIDATE:** 0
**SAFE:** 13 (inputs #1, #5, #14, #19, #26, #27, #28, #29, #35 — with full defense chains cited)
**NO-MATCH:** 13 (inputs #3, #4, #8, #9, #10, #11, #12, #13, #15, #16, #17, #31, #33)
**DESIGN-INTENT:** 3 (inputs #32, #33, #34)
**CROSS-CLASS:** 1 (input #8 → LOG/CWE-915 mass-assignment on audit record, operator-controlled so low practical impact)

No INJ-class CANDIDATE findings. The codebase employs consistent defense-in-depth: all subprocess calls use list-form argv (no shell=True), the clone path has `_reject_option_like()` + `--` end-of-options + `_derive_repo_name()` regex sanitization, token injection is host-gated, and all attacker-influenced finding text reaching GitHub issue bodies passes through `_sanitize_for_issue_body()` with HTML + markdown escaping.
