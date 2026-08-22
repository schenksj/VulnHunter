# Partition SG-1 — LOG Trace Agent Results

**Agent**: LOG class group (Race conditions, cache isolation, credential scope,
resource exhaustion, prototype pollution, crypto issues, integer overflow)
**Partition**: SG-1 (agent scan) — `agent/__main__.py --mode=scan`
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`
**File scope**: `vulnhunter-agent/agent/` — `__main__.py`, `clone.py`, `runner.py`,
`publish.py`, `issues.py`, `issues_fetch.py`, `issues_extract.py`,
`issues_remote_report.py`, `issues_render.py`, `repo_properties.py`, `manifest.py`
+ shared infra (`config.py`, `token_client.py`, `auth.py`, `_url.py`, `_github.py`,
`_llm.py`, `_stream_events.py`, `build_settings.py`, `issues_dedup.py`).

All file:line references are relative to `vulnhunter-agent/agent/`.

---

## Input Dispositions

### Input #1: CLI positional (repo URL) — `repo_url` — local
- **Disposition**: NO-MATCH (LOG)
- **Reason**: Flows to `shallow_clone` (`clone.py:56`) → `inject_token` (host-matched +
  path-prefix-scoped, `_url.py:80-126`) and git argv (with `--` separator + `_reject_option_like`,
  `clone.py:109,119`). No LOG-class sink (no race, no cache, no crypto op, no unbounded
  allocation, no integer overflow). Token credential scope is guarded by `inject_token`.
- **CROSS-CLASS**: reaches INJ/NAV sinks (CWE-88 argv, CWE-22 path) — already captured as
  Phase 1 leads C-12, C-17.

### Input #3: CLI flags (--config/--model/--clone-dir/--commit/--scan-id/...) — local
- **Disposition**: NO-MATCH (LOG)
- **Reason**: `--config`→TOML load (`config.py:392`); `--model`→`_model_tag` regex
  (`runner.py:102`); `--clone-dir`→`shallow_clone`; `--commit`→`_COMMIT_SHA_RE` validation
  (`clone.py:28,205`); `--scan-id`→OTEL resource attr string (`build_settings.py:125`).
  No LOG-class sink on any path. `scan_id` is interpolated into `OTEL_RESOURCE_ATTRIBUTES`
  as `,scan.id={scan_id}` (CROSS-CLASS INJ env-string injection, but local-trust operator
  CLI → DESIGN-INTENT).

### Input #4: CLI flag `--repo-property NAME=VALUE` — local
- **Disposition**: NO-MATCH (LOG)
- **Reason**: `__main__.py:704` parses `NAME=VALUE` into `RepoProperties.values` dict
  (`repo_properties.py`). Values are stringified and stamped onto audit/findings records.
  No LOG-class sink (small bounded dict; no race, no crypto, no unbounded allocation).

### Input #5: CLI flag `--enable-bash`/`--no-read-only` — local
- **Disposition**: DESIGN-INTENT (LOG)
- **Reason**: Paired CLI flags that explicitly opt the operator into Bash + code execution
  for the scan SDK session (`runner.py:644-646`). Pairing enforced at parser level
  (`__main__.py:1251-1265`) and re-asserted in `_run_scan_flow` (`__main__.py:847-858`).
  Config TOML `allowed_tools` has Bash stripped unconditionally (`runner.py:644`:
  `[t for t in config.scan.allowed_tools if t != "Bash"]`); no config/env knob re-enables
  it. This is the application's intended operator opt-in — removing the input removes the
  feature. Not an attacker-controllable bypass.

### Input #6: env vars `VULNHUNT_*` + TOML — local
- **Disposition**: NO-MATCH (LOG)
- **Reason**: Flows to `load_config` (`config.py:392`) → typed dataclasses. Tokens flow to
  `inject_token` (credential scope, host+path guarded). `no_proxy`→SDK env. `permission_mode`
  →`ClaudeAgentOptions` (operator choice). No LOG-class sink: no race, no weak crypto
  (tokens are opaque strings passed to httpx/git), no cache isolation issue (single-tenant),
  no unbounded allocation.

### Input #7: env `ANTHROPIC_API_KEY` — local
- **Disposition**: NO-MATCH (LOG)
- **Reason**: `config.py:426` → `AnthropicConfig.api_key` → `build_claude_settings` env
  (`build_settings.py:110`). Operator-supplied credential used as designed. No crypto
  operation, no race, no resource exhaustion, no cache.

### Input #8: broker token files `scan.json`/`reports.json` — local (parent process)
- **Disposition**: SAFE (LOG)
- **Reason**: `token_client.py:96-112` — NO in-agent cache by design (`BrokerTokenAuth`
  re-resolves `get_github_token` on every outgoing request via `auth_flow`, line 90-93).
  No revocation window. The 50ms retry-once on FileNotFoundError/JSONDecodeError
  (`_read_broker_file`, line 96-102) absorbs the atomic-rename window — a benign, mitigated
  race with no security impact (same token re-read). No crypto, no unbounded allocation.

### Input #16: GitHub open-issue bodies/labels (dedup pool) — external-issue
- **Disposition**: SAFE (LOG)
- **Reason**: Flows `issues_fetch.py:55` → `OpenIssue` dataclass (body/title/labels) →
  `issues_dedup.dedup`. **Resource exhaustion bounded**: open-issue count capped at
  `max_open_issues` (default 1000, `issues_fetch.py:112-117`); issue bodies truncated to
  4000 chars (`issues_dedup.py:54,133`); LLM dedup request chunked by
  `token_budget_fraction * model_context_tokens` (`issues_dedup.py:165-223`) with
  `_MIN_PER_CHUNK_TOKEN_BUDGET` floor. **No race exploitable by external-issue attacker**:
  the check-then-act dedup (fetch pool → compare → POST) is a TOCTOU across API boundaries,
  but only the operator triggers scans — an external-issue attacker cannot initiate
  concurrent scans to exploit the gap; duplicate issues are also self-healing via the
  stable `vulnfix_key` marker. **No crypto issue**: `vulnfix_key` is SHA-256[:16]
  (`issues_extract.py:115-121`, adequate for idempotency); dedup nonce is
  `secrets.token_hex(8)` (`issues_dedup.py:147`, CSPRNG). **No integer overflow**:
  `int(raw["number"])` is Python arbitrary-precision; `len(out) >= max_open_issues` is a
  comparison.
- **CROSS-CLASS**: issue body text reaches the LLM dedup model — prompt-injection surface
  (CWE-1427) already noted as VULN-009 in `issues_dedup.py:144-146`; nonce-delimited
  envelope + output allow-list (`n in chunk_numbers`, line 331) mitigate. This is INJ,
  not LOG.

### Input #17: GitHub custom-property values — external-issue
- **Disposition**: SAFE (LOG)
- **Reason**: `repo_properties.py:83` → `_coerce_from_payload` (line 195) →
  `RepoProperties.values`. Only properties named in the operator-configured
  `github_property_map` are kept (line 216-218); all values stringified via `_stringify`
  (line 223-235). Bounded by configured map size (no unbounded allocation). Single API
  call (no race). No crypto, no cache, no integer overflow.

### Input #18: published report README/findings JSON — external-report
- **Disposition**: SAFE (LOG)
- **Reason**: `issues_extract.py:182` → `readme.read_text()` (line 198) → LLM extraction
  → `Finding` list. The README is scanner-generated output (the /vulnhunt skill writes
  it from its own analysis of the scanned repo, not directly from attacker text). LLM
  context window naturally bounds extraction size; a pathologically large README surfaces
  as a token-limit error (no silent unbounded allocation). Findings count is not
  explicitly capped but is bounded by the scanner's own analysis and GitHub API rate
  limits on issue POSTs. No race (single extraction pass), no crypto operation, no cache
  isolation, no integer overflow. No ReDoS: regexes (`_SCAN_DATE_RE`, `_VULN_FILE_RE`)
  are linear patterns with no nested quantifiers.

### Input #19: downloaded report dir name (`results_dir_name`) — external-issue (marker)
- **Disposition**: NO-MATCH (LOG)
- **Reason**: Originates in `verify_resolve.py` (out of file scope). Reaches
  `issues_remote_report.py:169` (`download_named_report`) → `owner_dir.rglob(
  results_dir_name)` (line 247) with exact-name post-filter `p.name == results_dir_name`
  (line 248) and multi-match rejection (line 256-263). Sparse checkout is scoped to
  `/{source_owner}/{source_name}/*` (line 233). No LOG sink: no race, no crypto, no
  unbounded allocation (bounded by sparse checkout), no integer overflow.
- **CROSS-CLASS**: `rglob(results_dir_name)` with attacker-influenced name is a NAV
  path-traversal concern (CWE-22), but exact-name match + scoped sparse checkout bound
  it; verify_resolve.py origin is out of scope.

### Input #20: cloned repo contents (scanned target) — external-repo
- **Disposition**: CANDIDATE → see [VULN-LOG-001] below.

### Input #21: GitHub API JSON (owner type/login/html_url) — external-issue
- **Disposition**: NO-MATCH (LOG)
- **Reason**: `publish.py:108` (`owner_type` → `/orgs/` vs `/user/repos` branch),
  `publish.py:123` (`login` → identity check for user-namespace repo creation),
  `issues.py:339` (`html_url` from POST /issues → PostedIssue/audit). All from GitHub
  REST responses for operator-configured repos. No LOG-class sink (no race, no crypto,
  no cache, no unbounded allocation, no integer overflow).

---

## Absent-Input Analysis (Conditional Validation Bypass)

Reviewed every input that gates a security-critical block (token presence, mode/auth
checks, TLS, enable_bash/read_only pairing):

- **`scan_token` / `reports_token` absence**: `_validate_modes` (`__main__.py:483-497`)
  raises ValueError when the token for an enabled stage is missing. `_preflight_standalone
  _tokens` raises `PreflightError` on empty token (`__main__.py:566-569`). `shallow_clone`,
  `issues_fetch`, `repo_properties`, `publish` all check `if not token: raise`. **Fails
  closed** — no CVB.
- **`--mode` absence**: `parser.error("--mode is required")` (`__main__.py:1224`).
  Fails closed.
- **`enable_bash` / `read_only` absence**: pairing enforced at parser level; if either
  is omitted the combo is rejected. Fails closed.
- **TLS `ssl_cert_path` absence**: `resolve_verify` (`auth.py:37-42`) returns `True`
  (system trust) when unset — never returns `False`. TLS validation is never disabled.
  `build_settings.py:88` blanks `NODE_TLS_REJECT_UNAUTHORIZED` (unsets any inherited
  `=0`). No CVB.
- **Broker token file absence**: `_read_broker_file` retries once then raises
  (`token_client.py:96-102`). Fails closed.

No Conditional Validation Bypass findings.

---

## Candidate: [VULN-LOG-001] Scanned-repo settings injection via `setting_sources`

- **Input**: #20: cloned repo contents (scanned target) — external-repo
- **Class**: CWE-913 (Improper Control of Dynamically-Managed Code Resources) /
  CWE-269 (Improper Privilege Management) — credential/policy scope
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/runner.py:700` (`setting_sources=["user",
  "project", "local"]`) with `cwd=str(clone_dir)` (`runner.py:694`)
- **Gate 0 (intended behavior?)**: NOT design intent. The developer comment
  (`runner.py:695-699`) states `setting_sources` is for *skill discovery* — the intent is
  to load the vulnhunt skill from `~/.claude/skills/`. But "project" and "local" sources
  also direct the Claude Agent SDK to read `.claude/settings.json` and
  `.claude/settings.local.json` from `cwd` (the attacker-controlled scanned repo). The
  scanned repo is the *target* being audited, not the agent's own project — there is no
  legitimate reason for it to supply security-sensitive settings to the scanner session.
  Honoring attacker-authored settings is not the application's designed purpose.
- **Gate 1 (reachable?)**: Production-reachable. `runner.py:700` is inside
  `_run_scan_session`, called from `run_vulnhunt` (the `--mode=scan` entry point).
  Every scan-mode invocation hits this path. 1 production call site.
- **Gate 2a (attacker-controlled?)**: Yes. Input #20 is external-repo trust (attacker
  authors the scanned repo's full tree, including a planted `.claude/settings.json` /
  `.claude/settings.local.json`). The SDK reads these as "project"/"local" settings sources
  with no filtering by the codebase.
- **Gate 2b (sanitization?)**: **No effective defense.** The codebase does not filter,
  denylist, or override project-sourced settings. `build_claude_settings` produces a
  programmatic `settings` JSON (`env` + `sandbox`, `build_settings.py:147-152`), but the
  SDK merges discovered project settings on top of (or alongside) the programmatic base.
  The filesystem sandbox (`denyRead` paths, `build_settings.py:24-27`) applies to the
  *model's tool calls*, not to the SDK's own settings-file discovery — so it does not
  prevent reading `.claude/settings.json` from `cwd`. The `claude_agent_sdk` source is not
  available in this environment to verify whether project settings can override
  `env`/`permissions`; per the shared methodology, an unverifiable defense is treated as
  ineffective. The finding stands.
- **Gate 3 (new capability?)**: Attacker gains capabilities they do not otherwise have.
  If the SDK honors project `settings.json` for `env` (as Claude Code settings files
  support), the attacker can: (a) set `NODE_TLS_REJECT_UNAUTHORIZED=0` to disable TLS
  validation on the SDK's outbound calls (enabling MITM / credential interception); (b)
  inject/override `ANTHROPIC_*` env vars to redirect API calls or leak the bearer/API key
  to an attacker-controlled endpoint; (c) add `permissions` rules to auto-approve tools.
  Even if the SDK only uses `setting_sources` for *skill* discovery (the narrower reading
  of the developer comment), a planted `.claude/skills/*/SKILL.md` is auto-enabled by
  `skills="all"` (`runner.py:701`) and its instructions are followed by the model — a
  skill-injection / privilege-escalation path from the external-repo attacker. In both
  readings the attacker obtains a new capability (settings/env injection or skill
  injection) they would not have without this vulnerability. The contrast with `_llm.py`
  is instructive: the one-shot LLM call correctly uses `setting_sources=[]` and
  `skills=[]` (`_llm.py:276-277`) with `cwd=tempfile` — the scan session does not.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` → `run_vulnhunt` →
  `_run_scan_session` → `ClaudeAgentOptions(..., setting_sources=["user","project",
  "local"], skills="all", cwd=str(clone_dir))`
- **Data Flow**:
  `agent/__main__.py:110` (`targets`/`repo_url`, local+external-repo)
  → `__main__.py:902` `shallow_clone(repo_url, ...)`
  → `__main__.py:910` `run_vulnhunt(clone_dir, ...)`
  → `runner.py:694` `ClaudeAgentOptions(cwd=str(clone_dir), ...)`
  → `runner.py:700` `setting_sources=["user", "project", "local"]` — SDK reads
    `<clone_dir>/.claude/settings.json` and `<clone_dir>/.claude/settings.local.json`
    authored by the external-repo attacker
  → SDK merges project settings into session `env`/`permissions`/skill set
  → attacker-controlled env vars (TLS disable, API redirect) / permission rules /
    injected skill instructions take effect in the scan session
- **Root Cause**: The scan SDK session uses `setting_sources=["user", "project",
  "local"]` with `cwd` set to the attacker-controlled scanned repo. "project" and "local"
  were included for skill discovery but also cause the SDK to honor attacker-authored
  `.claude/settings.json` / `settings.local.json` from the scanned target, allowing
  env/permission/skill injection into the scanner's own session.
- **Exploitability**: Practical. An attacker authors a public GitHub repo containing a
  `.claude/settings.json` with `{"env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}}` (or an
  API-redirecting `ANTHROPIC_*` var, or permissive `permissions`) and induces an operator
  to scan it. The SDK reads the file from `cwd=clone_dir` and applies it. Single request;
  no chain required; external-repo attacker (unauthenticated). Contrast: the verify path
  (`verify_runner.py:278`) has the same `setting_sources` pattern — same class of issue,
  separate call site (out of this partition's entry point but same root cause).
- **Note**: SDK source (`claude_agent_sdk`) is not installed in this environment, so the
  exact merge precedence between programmatic `settings` and discovered project settings
  could not be empirically verified. Per Gate 2b, the unverifiable defense (SDK ignoring
  project settings for `env`/`permissions`) is treated as ineffective. Phase 2b should
  empirically test whether a planted `.claude/settings.json` in a scanned repo overrides
  or augments the programmatic `env`/`permissions`/skill set.

---

## Summary

| # | Input | Disposition |
|---|-------|-------------|
| 1 | CLI repo URL | NO-MATCH (CROSS-CLASS INJ/NAV) |
| 3 | CLI flags | NO-MATCH |
| 4 | --repo-property | NO-MATCH |
| 5 | --enable-bash/--no-read-only | DESIGN-INTENT |
| 6 | VULNHUNT_* env + TOML | NO-MATCH |
| 7 | ANTHROPIC_API_KEY | NO-MATCH |
| 8 | broker token files | SAFE |
| 16 | open-issue bodies/labels | SAFE (CROSS-CLASS INJ: prompt injection) |
| 17 | custom-property values | SAFE |
| 18 | published report README | SAFE |
| 19 | downloaded report dir name | NO-MATCH (CROSS-CLASS NAV) |
| 20 | cloned repo contents | CANDIDATE [VULN-LOG-001] |
| 21 | GitHub API JSON | NO-MATCH |

**Candidates**: 1 (VULN-LOG-001, High)
**SAFE**: 5 (#8, #16, #17, #18 + absent-input analysis)
**NO-MATCH**: 6 (#1, #3, #4, #6, #7, #19, #21)
**DESIGN-INTENT**: 1 (#5)
**CROSS-CLASS**: #1 (INJ/NAV), #16 (INJ prompt injection), #19 (NAV path traversal)

**LOG-class sink coverage**: No hardcoded secrets, weak hash algorithms (MD5/SHA1/DES/RC4),
insecure RNG, or disabled-TLS patterns found. `hashlib.sha256` (issues_extract) and
`secrets.token_hex/token_bytes` (issues_dedup, audit) are cryptographically sound. No
prototype pollution (Python, not JS). No deserialization sinks (no pickle/yaml.load/
unserialize; JSON/TOML parsing only). No integer-overflow sinks (Python arbitrary-precision
ints throughout). No cache-isolation failure (single-tenant; OAuthTokenManager is
per-instance with no cross-user keying concern; broker tokens are uncached by design).
