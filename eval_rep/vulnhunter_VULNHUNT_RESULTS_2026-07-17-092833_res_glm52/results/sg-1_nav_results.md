# Partition SG-1 — NAV Trace Results

**Agent**: NAV (Navigation/Auth) trace agent for partition SG-1
**Entry point**: `agent/__main__.py --mode=scan` (`_amain` → `_run_scan_flow`)
**Class group focus**: CSRF, IDOR, auth bypass, conditional validation bypass,
identity spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution.

**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`
**File prefix**: `vulnhunter-agent/agent/` (all paths below are relative to this prefix
unless otherwise noted).

## Trust model recap (Phase 1)

App-layer auth = NONE, caller-identity binding = NONE, per-resource
authorization = NONE. Highest-reachability attacker = an unauthenticated
external party who authors/influences GitHub issues, scanned-repo contents, or
published reports consumed by scan mode; or the operator (local CLI args/env/config).

## Partition shape (why most NAV classes are structurally N/A)

This is a **CLI tool with no inbound HTTP surface**. A repo-wide grep for
`FastAPI|Flask|uvicorn|HTTPServer|app.route|listen|bind|aiohttp.web|starlette`
returns zero hits in production source. Consequently:

- **CSRF (CWE-352)** — N/A. No state-changing HTTP endpoints receive
  cross-origin requests.
- **Missing-Auth-on-endpoint (CWE-306)** / **Missing Auth Assessment** — N/A.
  No inbound endpoints. All *outbound* GitHub API calls carry a Bearer token
  (scan/reports role via `BrokerTokenAuth`, `token_client.py:67-93`).
- **Auth-helper coverage audit** — N/A. No web handlers/controllers; nothing
  analogous to route middleware or guards.

The NAV-relevant work therefore reduces to: (a) IDOR/confused-deputy on the
outbound GitHub/git calls that carry the operator's service token, (b) identity
& security-signal spoofing into the audit stream, (c) mass-assignment-style
field injection into audit finding records, and (d) conditional-validation-bypass
(absent-input / fail-open analysis).

---

## Input dispositions

### #1 — CLI positional (repo URL), `repo_url`, local
**DESIGN-INTENT** (IDOR / confused-deputy). Trace:
`__main__.py:797` `repo_url = args.targets[0]` →
`shallow_clone(repo_url, …, github_token=get_github_token("scan", config), …)`
(`__main__.py:902-909`; `clone.py:56-167`) → `inject_token(repo_url, token,
github_host, allowed_path_prefixes=None)` (`clone.py:98-103`; `_url.py:80-126`).
Also → `publish_results(source_repo_url=repo_url)` (`__main__.py:943`) →
`_parse_owner_repo` → `source_owner/source_name` path segment in the publish
destination (`publish.py:242,327-338`), and → `build_report_url_for_local_scan`
(`__main__.py:960-966`) → `_build_report_url` (`issues_render.py:68-89`), and →
`post_issues(target_repo_url=… or repo_url)` (`__main__.py:1052-1054`).

The resource ID (owner/repo) is operator-chosen and reaches GitHub API/git
operations under the **operator's own scan token**. GitHub enforces per-token
authorization server-side. The token is injected only on host match
(`_url.py:114`); for the scan clone `allowed_token_path_prefixes` is `None`
(operator's own target — no prefix restriction is appropriate). No external
attacker controls this ID. This is the tool's designed purpose — Gate 0
eliminates. IDOR Gate (a): operator owns/authorizes the target by construction.

The `parse_owner_repo` non-rejection of `..` (`_github.py:35-56`) is a
path-traversal concern, not a NAV one → **CROSS-CLASS (INJ, CWE-22)** — Phase 1
leads C-12/C-13.

### #3 — CLI flags (`--config/--model/--clone-dir/--commit/--scan-id/…`), local
**NO-MATCH** for NAV. `--model` → SDK model selection (`runner.py:551,691`);
`--clone-dir` → filesystem path; `--scan-id` → OTEL resource attribute
(`build_settings.py:124-125`); none reach an auth/identity/authorization sink.
`--commit` (verify-mode) → git argv after `_COMMIT_SHA_RE` + `_reject_option_like`
+ `--` guard (`clone.py:205-208,250-276`) → **CROSS-CLASS (INJ, CWE-88)** —
Phase 1 lead C-17 (well-defended baseline, not NAV).

### #4 — CLI flag `--repo-property NAME=VALUE`, local
**SAFE** (mass-assignment / CWE-915). Trace:
`__main__.py:704-724` `_cli_repo_properties` → `RepoProperties(values)`
→ `_resolve_repo_properties` (`__main__.py:727-752`) → threaded as
`audit_repo_properties` into `post_issues` (`__main__.py:1065`) →
`_emit_finding_opened` (`issues.py:68-133`) →
`audit.build_finding_event(..., repo_properties=props.values)`
(`audit.py:723-795`).

The mass-assignment-adjacent sink is `audit.py:792-794`:
```python
for key, value in (repo_properties or {}).items():
    if value:
        record[key] = value
```
executed **after** the schema fields (`severity`, `status`, `cwe`, `title`,
`finding_id`, `repo_slug`, `app_id`, `github_issue_url`, …) are placed on
`record` — so a colliding key would *override* a schema field. However:

- **Gate 2a (attacker-controlled?):** the **key** (field name) is
  `name.strip()` from the CLI (`__main__.py:717-723`) — operator-controlled,
  local trust. The highest-reachability *external* attacker cannot set the
  field name. The operator IS the authorized party for every field on the
  record by definition. No unauthorized field → no CWE-915 finding under this
  threat model.
- **Latent risk (not a CANDIDATE):** the post-schema merge lets a misconfigured
  CLI `--repo-property severity=X` (or `--repo-property finding_id=…`) overwrite
  security-relevant audit fields. Harmless against the external attacker (they
  cannot pass CLI args) but worth a deny-list of reserved field names in
  `build_finding_event` as defense-in-depth. Surfacing here so Phase 2b can see
  it; not promoted because Gate 2a eliminates it for the audited threat model.

### #5 — CLI flags `--enable-bash` / `--no-read-only`, local
**NO-MATCH** for NAV. Controls the SDK tool allow-list / code-execution
capability (`runner.py:644-665`). Pairing enforced at parser (`__main__.py:1251-1265`)
and re-asserted in `_run_scan_flow` (`__main__.py:847-858`); both fail closed.
This is an RCE-capability concern, not an auth/identity sink →
**CROSS-CLASS (INJ/RCE)** — Phase 1 lead C-2. (Confirmed well-mitigated: `Bash`
is unconditionally stripped from `config.scan.allowed_tools` at
`runner.py:644` and can only be re-added by the CLI flag; there is **no** TOML/env
knob — `config.py:524-543` comment + code confirm.)

### #6 — env vars `VULNHUNT_*` + TOML, local
**SAFE** / **NO-MATCH** for NAV. Resolves to `AgentConfig` fields (tokens, model,
paths, `repo_aliases`, `permission_mode`). Token literals → `get_github_token`
(`token_client.py:55-64`) used as Bearer credentials; role selection
("scan"/"reports") is code-determined, not input-controlled. The one
NAV-adjacent knob is `config.scan.permission_mode` (default `acceptEdits`,
config-settable, `config.py:546-547`) → `ClaudeAgentOptions(permission_mode=…)`
(`runner.py:691`). An operator *could* set `bypassPermissions` via TOML, but
(a) that is the operator configuring their own scan permission policy — Gate 0
intended-behavior / Gate 2a operator-controlled, and (b) the external attacker
cannot touch config. The companion `--enable-bash` Bash strip is confirmed
un-bypassable by config (see #5). No external input reaches an authz decision.

### #7 — env `ANTHROPIC_API_KEY`, local
**NO-MATCH** for NAV. `config.anthropic.api_key` → `ApiKeyTokenManager`
(`auth.py:45-58`) → `get_valid_token()` returns it verbatim → forwarded to the
SDK as `ANTHROPIC_API_KEY` env (`build_settings.py:110`) or `ANTHROPIC_AUTH_TOKEN`
for Bedrock. This is a credential, not an authorization-decision sink; no
identity is asserted from it.

### #8 — broker token files `scan.json`/`reports.json`, local (parent process)
**NO-MATCH** for NAV. `get_github_token` → `_read_broker_file`
(`token_client.py:96-102`) reads only the `token` field; the broker file's
`app_id`/`expires_at` fields are **not** read into any identity/assertion path
(audit `app_id`/`actor` come from `config.audit`, not the broker file). Token
role is code-selected. Missing-file handling fails closed (raises after one 50ms
retry, `token_client.py:100-102`); `BrokerTokenAuth` re-resolves per request so
no stale-credential cache. No confused-deputy: the token goes to
operator-chosen GitHub destinations only (host-matched by `inject_token`).

### #16 — GitHub open-issue bodies/labels (dedup pool), external-issue
**CROSS-CLASS (INJ)** for the LLM surface; **NO-MATCH** for NAV.
`issues_fetch.py:170-183` `_coerce` → `OpenIssue.body/title/labels` →
`issues_dedup.dedup` (`issues.py:920-927`). Two sub-flows:

1. **Key-pass** (`issues_dedup.py:103-115`): regex `<!-- vulnfix-key: HEX -->`
   over issue bodies. A malicious issue authored on the target repo could carry
   a forged `vulnfix-key` matching a real finding's key (16-hex SHA-256 prefix
   of location|cwe|root_cause, `issues_extract.py:115-121`), causing that
   finding to be skipped as a "duplicate" — **finding suppression**. This is a
   logic/availability/integrity concern, not an authentication or identity
   spoofing sink → not NAV (LOG/logic territory).
2. **Semantic pass** (`issues_dedup.py:226-336`): issue title/body (truncated
   4 KB) fed to the Haiku→Sonnet dedup LLM inside a nonce-delimited
   `<untrusted-data nonce="…">` envelope with explicit data-only instructions
   (`issues_dedup.py:137-162, 64-96`). Output is allow-listed to
   chunk-present issue numbers (`issues_dedup.py:315-334`). This is a prompt-
   injection surface → **CROSS-CLASS (INJ, CWE-1427)** (defended by nonce
   envelope + output allow-list; residual risk is the INJ agent's call).

No auth/identity assertion flows from issue bodies; dedup is pure content
matching. Not IDOR (issue `number`/`html_url` come from GitHub's trusted API
response and are not attacker-controlled).

### #17 — GitHub custom-property values, external-issue
**SAFE** (mass-assignment / security-signal-spoofing / CWE-915).
`repo_properties.py:83-220` `fetch_from_github` → `GET /repos/{owner}/{name}/properties/values`
with the **scan-role** token → `_coerce_from_payload` (`repo_properties.py:195-220`)
→ `RepoProperties.values` → (same sink as #4) `audit.build_finding_event`
`record[key]=value` (`audit.py:792-794`).

- **Field NAME (key) is operator-controlled:** `field_name = property_map.get(prop)`
  where `property_map = config.repo_properties.github_property_map` (a TOML
  table, `config.py:277-286,841`). GitHub only supplies `property_name` (matched
  against the map) and `value`. Unmapped properties are dropped
  (`repo_properties.py:216-218`). The external attacker controls the **value**
  of fields the operator explicitly configured to pull — which is the feature's
  stated purpose (repo-owner metadata about their own repo).
- **Gate 2a:** external attacker cannot choose a key that collides with
  `severity`/`status`/`finding_id`/etc. unless the operator mapped a property
  to that reserved name — an operator misconfiguration, not an external attack.
- No in-codebase risk/authorization decision reads these values; they are
  metadata stamped onto the outbound findings JSONL for downstream ingest.

DESIGN-INTENT (operator-configured metadata tags). Same latent reserved-name
collision note as #4 applies; not exploitable by the external attacker.

### #18 — published report README / findings JSON, external-report
**CROSS-CLASS (INJ)** / **CROSS-CLASS (LOG)**; **NO-MATCH** for NAV.
`issues_extract.py:182-294` `extract_findings` reads `results_dir/README.md`
(`:198`) → Haiku→Sonnet→scan-model LLM extraction
(`_EXTRACTOR_SYSTEM`, `:72-105`) → `_coerce_finding` (`:149-179`) → `Finding`
fields (title, cwe, severity, location, root_cause, …). Flows to:
- GitHub issue bodies via `issues_render.render_body`
  (`issues_render.py:121-170`) — attacker-influenced fields are passed through
  `_sanitize_for_issue_body` (HTML-escape + markdown-link metachar escaping,
  `issues_render.py:104-118`) → **CROSS-CLASS (INJ, CWE-79)** (defended).
- Audit finding events via `build_finding_event` (`audit.py:723-795`) —
  severity/cwe/location are emitted raw (strings pass `_redact` token-stripping
  only, `audit.py:356-369`). An attacker-controllable README could shape
  `cwe`/`severity`/`root_cause` in the audit trail → **CROSS-CLASS (LOG,
  audit-trail manipulation)**.

Neither sink is a NAV auth/identity/authorization decision. The PoC/exploit-test
paths come from filesystem enumeration (`issues_extract.py:134-146`), not LLM
output — no path injection from the model.

### #19 — downloaded report dir name (`results_dir_name` / `rel_path_in_dest`), external-issue
**CROSS-CLASS (INJ, CWE-22)** — Phase 1 lead C-13.
`issues_remote_report.py:152-163` `download_latest_report` computes
`rel_path_in_dest = str(newest.relative_to(workdir))` from filesystem
enumeration of the publish destination → `build_report_url_for_remote_report`
(`issues.py:1073-1088`) → `f"{dest}/blob/{publish_branch}/{rel_path_in_dest}/README.md"`
(`issues.py:1088`). Attacker-controlled directory names under the publish
destination could carry `..`/special segments into the blob URL embedded in a
GitHub issue body. This is URL/path construction → INJ (path traversal / URL
injection), not an authz decision. Not NAV. (`render_clean_scan_body` only
percent-encodes `(` `)` for markdown-link safety, `issues_render.py:238` — does
not neutralize `/`/`..`/`#`/`?`, reinforcing INJ classification.)

### #20 — cloned repo contents (scanned target), external-repo
**CROSS-CLASS (INJ/RCE)** — Phase 1 lead C-2. Repo tree is consumed by the
`/vulnhunt` SDK skill (`runner.py:499-789`; SDK `cwd=clone_dir`, `runner.py:694`),
not by the agent's own auth/identity code. The RCE concern (repo contents →
Bash when `--enable-bash`) is INJ/RCE territory; the agent layer's Bash-strip
defense (`runner.py:644-646`) and CLI-only `--enable-bash` are confirmed. No NAV
sink in the agent code receives repo contents.

### #21 — GitHub API JSON (`owner_type`/`login`/`html_url`), external-issue
**SAFE** (identity/authz correctly enforced; inputs trusted). Three sub-flows:

1. `publish.py:102-128` `ensure_destination_repo`: `owner_type =
   owner_resp.json().get("type")` (from `GET /users/{owner}` where `owner` is
   from `publish.destination_repo` config — operator). `owner_type` selects
   `/orgs/{owner}/repos` vs `/user/repos`. The `User` branch performs an
   **authorization check**: `me = GET /user; if me.json().get("login") != owner:
   raise PublishError` (`publish.py:122-128`) — refuses to create a repo in a
   namespace the token does not authenticate as. GitHub server-side enforces
   org membership for the `Organization` branch. No bypass: `owner_type`/`login`
   come from GitHub's authenticated API (trusted channel), and `owner` is
   operator-configured.
2. `html_url` from the POST-issue response (`issues.py:339`, `_create_issue`) →
   `PostedIssue.url`, audit `github_issue_url`, and `_issue_number_from_url`
   (`issues.py:838-853`) → issue number for the close-back PATCH. GitHub-generated
   response URL over an authenticated channel — trusted; the int-parse fails
   hard (raises `IssuePostError`) on anything non-numeric.
3. `OpenIssue.html_url` (`issues_fetch.py:181`) from the issues-list response →
   `CleanScanOutcome.url` / audit — GitHub-generated, trusted; used as a URL,
   not an identity assertion.

No external-attacker-controlled value reaches an authz decision here.

---

## Absent-input / Conditional-Validation-Bypass analysis (mandatory)

Enumerated every security-critical block gated on input **presence**:

- Token-presence gates: `_ensure_all_labels` (`issues.py:290-293` raise),
  `_post_clean_scan_notice_inner` (`issues.py:618-624` return skipped),
  `fetch_open_issues_with_label` (`issues_fetch.py:67-71` raise),
  `ensure_destination_repo` (`publish.py:72-75` raise),
  `_validate_token_compatibility` (`publish.py:207-211` raise),
  `download_latest_report` (`issues_remote_report.py:100-104` raise),
  `download_named_report` (`issues_remote_report.py:198-202` raise),
  `_required_roles`/`_validate_modes` (`__main__.py:504-520,454-497` raise).
  **All fail closed** (raise or skip) when the token is absent. No `if token:
  validate();` without an `else { deny }`.
- `--enable-bash`/`--no-read-only` pairing: enforced at parser
  (`__main__.py:1251-1265`) and re-asserted (`__main__.py:847-858`); both
  invariants raise on mismatch. Fail closed.
- Broker-mode preflight skip (`__main__.py:808` `if not broker_token_dir:`)
  is **not** fail-open: in broker mode the trusted parent process already
  minted tokens and refreshes every 30s; on-demand reads fail closed
  (`token_client.py:100-102`).
- `config.issues.semantic_dedup` toggle (`issues_dedup.py:361`) skips the LLM
  pass but leaves key-marker dedup intact — not a security-critical validation.
- `if audit_writer is not None:` gates only audit *emission*, never
  authorization.

**No Conditional-Validation-Bypass candidate.** No companion-input pattern
(credential A used unconditionally while A's validation only runs when B is
present) was found.

## Authentication-branch enumeration

Single auth path per outbound destination: GitHub API via Bearer token
(`BrokerTokenAuth` re-resolves `get_github_token` per request,
`token_client.py:67-93`), role selected in code ("scan" vs "reports"). No
multi-auth branching, no weaker-credential branch, no bearer-less identifier
used as sole access control. Anthropic side: `ApiKeyTokenManager` or
`OAuthTokenManager` (`auth.py:45-126`), both cryptographically verified
(OAuth client-credentials; API key verbatim). No unauthenticated branch.

## Authorization-helper coverage audit

N/A — no web handlers/controllers; nothing analogous to route guards. The
authorization controls that *do* exist are token-path-prefix guards
(`_url.py:63-77` `_path_is_authorized`; `verify_resolve.py:103` for verify-mode
additional-repo clones) and the publish cross-user-namespace check
(`publish.py:122-128`), both read and verified enforced.

## Summary table

| # | Disposition | Reason |
|---|---|---|
| 1 | DESIGN-INTENT (+ CROSS-CLASS INJ C-12/C-13) | Operator-chosen resource ID under operator's own token; GitHub enforces authz. `..` non-rejection is INJ. |
| 3 | NO-MATCH (+ CROSS-CLASS INJ C-17) | No NAV sink; `--commit`→git argv is INJ (defended). |
| 4 | SAFE | Mass-assignment sink `audit.py:792-794`; key operator-controlled (Gate 2a). Latent reserved-name collision noted. |
| 5 | NO-MATCH (+ CROSS-CLASS INJ/RCE C-2) | SDK tool-list capability; not auth/identity. Bash strip confirmed. |
| 6 | SAFE / NO-MATCH | Config→credentials/permission_mode; operator-controlled, no external reach to authz decision. |
| 7 | NO-MATCH | Credential only. |
| 8 | NO-MATCH | Broker token accessor; no identity field read; fails closed. |
| 16 | NO-MATCH for NAV (+ CROSS-CLASS INJ) | Dedup content-matching, not authz; body→LLM is prompt-injection INJ. Forged-key suppression is logic, not NAV. |
| 17 | SAFE (DESIGN-INTENT) | `record[key]=value`; key operator-configured, value is the feature. No external key control. |
| 18 | NO-MATCH for NAV (+ CROSS-CLASS INJ/LOG) | README→LLM→fields; issue body CWE-79 (defended), audit fields = LOG. No authz sink. |
| 19 | CROSS-CLASS (INJ CWE-22) C-13 | `rel_path_in_dest`→blob URL; path/URL injection, not authz. |
| 20 | NO-MATCH for NAV (+ CROSS-CLASS INJ/RCE C-2) | Repo tree consumed by SDK skill, not agent auth code. |
| 21 | SAFE | owner_type/login feed a correctly-enforced authz check; html_url is trusted GitHub output. |

**NAV CANDIDATES: 0.** All flows are design-intent operator-controlled resource
IDs/identity, correctly-enforced authz checks, trusted GitHub-API outputs, or
belong to a different class group (INJ path-traversal/prompt-injection/RCE, LOG
audit-trail). Two latent defense-in-depth notes surfaced for Phase 2b:
(1) `audit.build_finding_event` post-schema `record[key]=value` merge could
collide with reserved audit field names — recommend a reserved-name deny-list;
(2) forged `vulnfix-key` markers in attacker-authored issues can suppress
findings via dedup — recommend the key marker carry an HMAC/signed prefix
rather than a bare SHA-256 prefix of attacker-predictable inputs.
