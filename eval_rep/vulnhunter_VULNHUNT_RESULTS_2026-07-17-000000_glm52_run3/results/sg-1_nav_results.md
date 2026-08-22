# SG-1 NAV Trace Results

Partition: SG-1 (scan mode) — `python -m agent --mode=scan <repo_url>`
Codebase: CLI tool (no HTTP endpoints). First-party Python under `vulnhunter-agent/` (import root `agent/`).
Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
Mode: READ-ONLY / static only.

## Summary

This partition is a **CLI tool**, not a web service. There are no HTTP routes, no
request bodies/DTOs, no CSRF-protected state-changing endpoints, and no multi-tenant
authorization boundary. The authenticated principal is the **local operator** who runs
the CLI with their own GitHub token. Per the threat model, inputs #1-16,19 are
local-operator trust; #17 is external (GitHub API response); #18 is second-order (LLM
output from scanned code). The threat model explicitly contemplates that the scanned
repo (#1) and its content may be untrusted/attacker-controlled.

NAV-relevant sink analysis:
- **owner/name interpolated into GitHub API URL paths** (`publish.py`, `issues.py`,
  `repo_properties.py`, `issues_fetch.py`) — these are resource identifiers (IDOR sinks
  per the Resource ID Gate), but the operator supplies the repo URL and acts with their
  own GitHub token. GitHub enforces per-token authorization server-side. The operator IS
  the resource owner — no trust boundary is crossed. DESIGN-INTENT.
- **app_id / actor** written to audit JSONL (`audit.py`) — identity/attribution fields,
  but the operator setting their own attribution in a CLI audit stream is the designed
  function. No separate authenticated session to cross-check against. DESIGN-INTENT.
- **Authorization header** (`token_client.py:92`) — set from the operator's own token
  (standalone) or broker-minted token (broker mode). No attacker-controlled value flows
  into a security-signal/identity header.
- **No outbound security-signal headers** derive from attacker-controlled input.
- **No conditional validation bypass (CVB):** token absence fails closed (preflight
  raises in standalone mode at `__main__.py:566`; broker file missing raises at
  `token_client.py:108-111`). No security check is gated on the *presence* of a
  companion input such that omitting it skips validation.
- **ONE CANDIDATE** found: #17 — unfiltered mass-assignment merge of external
  GitHub custom-property values into findings-event records can overwrite protected
  record fields (CWE-915). See VULN-001.

## Input Dispositions

### #1: CLI positional `repo_url` (`__main__.py:797`)
- **Disposition: DESIGN-INTENT**
- Flows to `parse_owner_repo(repo_url)` (`_github.py:35`) → (owner, name) interpolated
  into GitHub API URL paths (`publish.py:91,102,119,122,128`,
  `issues.py:241,256,268,336,382,424`, `repo_properties.py:129`, `issues_fetch.py:92`)
  and into `clone.py:118` subprocess git clone.
- Resource ID Gate (CWE-639): the operator chooses which repo to scan and supplies
  their own GitHub token (`scan_token` / broker). The operator IS the authenticated
  principal and resource owner. GitHub enforces per-token authorization server-side.
  No IDOR — no trust boundary is crossed. The repo URL selecting the target is the
  tool's core designed purpose.
- Confused-deputy / token-injection (CWE-441): `shallow_clone` is called with
  `allowed_token_path_prefixes=None` (`__main__.py:902-909`), so `inject_token`
  (`_url.py:80-126`) attaches the scan token to any URL matching `config.github.host`.
  This is by design for the operator-chosen primary repo. `inject_token` still
  enforces the host-match guard (`_url.py:114`) so the token cannot leak to a
  non-matching host. Not a confused-deputy finding for the primary clone.
- Gate 0: removing this input removes the tool's primary function.

### #2: CLI `--config` (config path, `config.py:319`)
- **Disposition: NO-MATCH** — config file path; loads TOML into config dataclass
  (`config.py:392 load_config`). Does not reach any NAV sink
  (identity/auth/authorization/security-signal).

### #3: CLI `--model` (`__main__.py:551`)
- **Disposition: NO-MATCH** — selects LLM model for SDK calls + prompt tag
  (`runner.py:551,132-213`). Does not reach NAV sinks.

### #4: CLI `--clone-dir` (`__main__.py:901`)
- **Disposition: NO-MATCH** — filesystem base dir for clone (`clone.py:79`). Does not
  reach NAV sinks.

### #5: CLI `--re-clone` (`__main__.py:906`)
- **Disposition: NO-MATCH** — boolean flag controlling clone cache behavior
  (`clone.py:84`). No NAV sink.

### #6: CLI `--scan-id` (`__main__.py:914`)
- **Disposition: NO-MATCH** — OTEL resource attribute string (operator-controlled,
  local trust). Does not reach identity/auth sinks; no security decision depends on it.

### #7: CLI `--read-only`/`--no-read-only` (`__main__.py:846`)
- **Disposition: NO-MATCH** — controls scan prompt + SDK tool list. Not an authz
  decision on a resource ID; no NAV sink. The `--enable-bash`/`--no-read-only`
  pairing is invariant-checked and fails closed (`__main__.py:847-858,1251-1265`).

### #8: CLI `--enable-bash` (`__main__.py:916`)
- **Disposition: NO-MATCH** — SDK tool allow-list toggle. Paired with `--read-only`
  and invariant-checked at `__main__.py:847-858,1251-1265` (parser.error / RuntimeError
  on mismatch — fail-closed). Not an identity/authorization sink for NAV. Intentionally
  CLI-only with no TOML equivalent so config cannot silently re-enable code execution.

### #9: CLI `--issues-target-repo` (`__main__.py:1053`)
- **Disposition: DESIGN-INTENT**
- Flows to `parse_owner_repo` (`_github.py:35`) → (owner, name) → GitHub issues API URL
  paths (`issues.py:241,256,268,336,382,424`). Same analysis as #1: operator-supplied
  target repo, operator's own `scan_token`, GitHub enforces server-side authz. The
  operator choosing where to post issues (incl. cross-posting to a central issues repo)
  is the tool's designed function.
- Resource ID Gate satisfied by operator-ownership + server-side GitHub authorization.

### #10: CLI `--app-id` (`__main__.py:679` → `audit.app_id`)
- **Disposition: DESIGN-INTENT**
- Flows to `audit._common_scan_fields` (`audit.py:377`) → `app_id` field in audit JSONL
  records. This is an identity/attribution field in the audit stream.
- Identity spoofing analysis (CWE-290): in a CLI tool the operator IS the authenticated
  principal. There is no separate verified session/token to cross-check `app_id` against.
  The operator setting their own app identifier for their own audit trail is the designed
  function — `audit.py` docstring states "The two streams follow caller-supplied
  schemas." No trust boundary is crossed.
- Gate 0: removing this input removes the audit attribution feature.

### #11: CLI `--audit-actor` (`__main__.py:681` → `audit.actor`)
- **Disposition: DESIGN-INTENT**
- Flows to `audit._common_scan_fields` (`audit.py:377`) → `actor` field in audit JSONL
  records. Same analysis as #10: operator self-attribution in a CLI audit stream. No
  impersonation boundary exists — the operator attributes their own actions to
  themselves. No security check is gated on `actor` presence (no CVB).

### #12: CLI `--audit-events-path`/`--audit-findings-path` (`__main__.py:673-676`)
- **Disposition: NO-MATCH** — flows to `AuditPaths.from_config`
  (`audit.py:176-180`, `.expanduser().resolve()`) → `os.open` (`audit.py:339`,
  mode 0o600). This is a file-write path (filesystem sink), not an
  identity/auth/authorization/security-signal sink for the NAV class group.

### #13: CLI `--repo-property NAME=VALUE` (`__main__.py:712`)
- **Disposition: SAFE**
- Parsed into `RepoProperties` values dict (`__main__.py:704-724`), merged
  (CLI > GitHub > blank, `repo_properties.py:61-80`) and stamped onto findings-event
  records via the `build_finding_event` repo_properties merge at `audit.py:792-794`.
- This DOES reach the same mass-assignment merge sink as #17 (see VULN-001): the merge
  at `audit.py:792-794` (`record[key] = value`) is unfiltered and could overwrite
  protected record fields if `NAME` collides with a protected field name. However, #13
  is **operator-controlled (local trust)**: the operator supplies both the field NAME
  and VALUE. Gate 2a (attacker-controlled) fails — this is a self-attack (operator
  overwriting their own record fields), not an attacker capability. No trust boundary
  is crossed.
- Sanitizer-sink note: the merge has no protected-field blocklist, but for #13 that is
  a self-misconfiguration concern, not a vulnerability.

### #14: Env vars `VULNHUNT_*` (`config.py:371`)
- **Disposition: DESIGN-INTENT** — operator's own environment populating config fields.
  The operator loading their own config is by design; no trust boundary crossed. No NAV
  sink reached (config values feed non-identity fields like paths, model names, token
  strings which are themselves operator credentials, not spoofed identity).

### #15: Env `ANTHROPIC_API_KEY` (`config.py:426`)
- **Disposition: NO-MATCH** — SDK auth credential. Not a NAV sink (it IS the
  credential, not a spoofed identity; no authorization decision depends on it beyond SDK
  access).

### #16: Config TOML file (`config.py:401` → `raw` dict)
- **Disposition: DESIGN-INTENT**
- Populates config dataclass fields including `audit.actor`, `audit.app_id`,
  `github.scan_token`, `github.reports_token`, `repo_properties.github_property_map`,
  etc. Explicit field-by-field mapping in `load_config` (`config.py:392-872`) — NOT a
  catch-all mapper. The frozen dataclass is constructed with named arguments.
- Mass assignment analysis (CWE-915 / Request Body Gate): the Request Body Gate targets
  request bodies (DTOs/structs/models) deserialized from HTTP requests. A TOML config
  file read at CLI startup is NOT a request body — there is no HTTP endpoint, no
  caller/actor distinction, no cross-endpoint field-injection surface. The operator
  loading their own config file is the designed function.
- Identity fields (`actor`, `app_id`) from config: same as #10/#11 — operator
  self-attribution. Token fields are the operator's own credentials.
- `github_property_map` (config) controls the field NAMES used by the #17 merge — this
  is the operator-controlled key set evaluated in VULN-001.
- Gate 0: removing this input removes the config-loading feature.

### #17: GitHub API response — repo custom property values (`repo_properties.py:129`)
- **Disposition: CANDIDATE → VULN-001 (CWE-915)** — see full writeup below.
- External (attacker-influenced) input. Traced forward:
  `fetch_from_github` (`repo_properties.py:83`) GETs
  `/repos/{owner}/{name}/properties/values` (owner/name from operator repo_url #1) →
  response parsed by `_coerce_from_payload` (`repo_properties.py:195-220`) into
  `RepoProperties.values` (key = operator-mapped emitted field name, value =
  attacker-controlled GitHub property value) → merged into findings-event records via
  `build_finding_event` repo_properties merge at `audit.py:792-794`
  (`record[key] = value`).
- The merge runs AFTER the record is built with protected fields (severity, status,
  cwe, id, title, location, root_cause, app_id, repo_slug, report_id, etc. at
  `audit.py:763-791`) and has **no protected-field blocklist**. When the operator's
  `github_property_map` maps a GitHub custom property to a colliding field name, the
  attacker-controlled value OVERWRITES the scanner's protected field value in the
  findings JSONL stream.

### #18: Scan results dir contents — LLM-generated findings (`issues_extract.py`)
- **Disposition: NO-MATCH (for NAV)**
- Second-order attacker-controlled (model output from scanned code). Traced forward:
  `extract_findings` (`issues_extract.py:182`) reads `README.md` → Haiku/Sonnet
  extracts structured `Finding` objects (`issues_extract.py:149`) → posted as GitHub
  issue title/body (`issues.py:960-976`) and emitted to audit findings JSONL
  (`audit_extract.py:60-99` → `audit.build_finding_event`).
- Finding fields populate the findings-event record via **explicit named-argument
  assignment** in `build_finding_event` (`audit.py:763-791`) — NOT via the unfiltered
  `repo_properties` merge. So #18 does NOT hit the VULN-001 mass-assignment sink
  (that merge is fed only by `repo_properties`, which #18 does not touch). The finding
  fields ARE the scanner's own (fallible) output being recorded by design.
- The owner/name for issue posting comes from #9/#1 (operator repo_url), not from
  finding content. `finding.id` is validated by `_VULN_ID_RE` (`audit.py:699`) before
  use in audit `event_id` descriptors (`audit.py:138-155,682-692`). No NAV sink
  (identity/auth/authorization/security-signal header).
- CROSS-CLASS note: finding content reaching GitHub issue title/body is an INJ-class
  content-injection concern (CWE-79), mitigated by `_sanitize_for_issue_body`
  (`issues_render.py:104-118`, html.escape + markdown metachar escaping). Routed to
  INJ agent. Not a NAV finding.

### #19: Broker token file (`token_client.py:97`)
- **Disposition: NO-MATCH**
- Internal trust. `get_github_token` (`token_client.py:55`) reads
  `{broker_dir}/{role}.json` → `token` field only (`_read_token_field`,
  `token_client.py:105-112`; the file's `app_id` field is ignored) → `Authorization:
  Bearer {token}` header (`token_client.py:92`). This is the operator's own service
  credential, not a spoofed identity. No authorization decision is made based on file
  content beyond "is a token present."
- CVB check: if the broker file is absent, `_read_broker_file` retries once then
  raises (`token_client.py:100-102` → `_read_token_field` raises ValueError on
  missing/empty token, `token_client.py:108-111`). `BrokerTokenAuth.auth_flow`
  re-resolves on every outgoing request (`token_client.py:90-93`) and propagates the
  exception. Fail-closed. No conditional validation bypass.

## Absent-Input / CVB Analysis

- **Token absence (standalone):** `_preflight_standalone_tokens` raises
  `PreflightError` if `get_github_token` returns empty for a required role
  (`__main__.py:562-569`). Preflight runs before any scan operation
  (`__main__.py:808-811`). Fail-closed.
- **Token absence (broker):** `_read_token_field` raises on missing/empty `token`
  field (`token_client.py:108-111`); `BrokerTokenAuth.auth_flow` propagates the
  exception on every outgoing request (`token_client.py:90-93`). Fail-closed.
- **Preflight skipped in broker mode** (`__main__.py:808`): the broker's initial mint
  is trusted as proof of credentials. Token freshness is re-resolved per-request by
  `BrokerTokenAuth` so a stale/missing token surfaces at the request boundary. No
  validation is skipped that would allow an unauthenticated operation to proceed.
- **`audit.actor` / `audit.app_id` absence:** no security check gated on these fields;
  they default to `None` and are dropped from records (`audit.py:356-363`). No CVB.
- **`repo_url` absence:** `main()` validates `len(args.targets) == 1` for scan mode
  (`__main__.py:1229-1233`) before `_amain` runs. Fail-closed.
- **Companion-input pattern:** no security-critical credential A is used
  unconditionally while validation of A only runs when companion B is present. Token
  use and token validation are co-located (preflight for standalone; per-request
  resolution for broker). No CVB.

No conditional validation bypass findings.

## Post-Trace Audit: Authorization Helper Coverage

N/A for this partition. This is a CLI tool with no HTTP route handlers, auth
decorators, or sibling controller modules. Authorization is enforced by GitHub's
server-side token-scopes model (the operator's own token). There are no in-codebase
authorization helper functions (`Can*`, `Has*Permission`, `check*Access`,
`require*Role`, `authorize*`) to compare across handlers — grep confirmed none exist.

All outbound GitHub API clients attach auth:
- `publish.py:84-89` — `auth=BrokerTokenAuth("reports", config)`
- `repo_properties.py:137-142` — `auth=BrokerTokenAuth("scan", config)`
- `issues_fetch.py:85-90` — `auth=BrokerTokenAuth("scan", config)`
- `issues.py:297-302, 653-658, 694-699, 936-941` — `auth=BrokerTokenAuth("scan", config)`
- `__main__.py:570-577` (preflight) — explicit `Authorization: Bearer {token}` header

No unauthenticated GitHub API call sites found.

## CROSS-CLASS Notes

- **INJ (URL path):** owner/name interpolation into GitHub API URL paths
  (`_github.py:parse_owner_repo` → `publish.py`, `issues.py`, `repo_properties.py:129`,
  `issues_fetch.py:92`) could be an INJ-class concern (URL path injection) if the values
  contained path-special characters — but the source is operator-controlled repo_url
  (local trust), not external/second-order input (#17/#18 do not reach these URL
  paths). Not flagged as CROSS-CLASS from external inputs.
- **INJ (subprocess argv):** `clone.py:118,148,224,250,275` and `publish.py:_run` /
  `issues_remote_report.py:_run` git subprocess sinks (CWE-88 arg/option injection) are
  INJ-class. Guards present: `--` end-of-options separator, `_reject_option_like`
  (`clone.py:31-41`), `_COMMIT_SHA_RE` (`clone.py:28`). Routed to INJ agent.
- **INJ (issue body content):** #18 finding fields → GitHub issue title/body
  (`issues_render.py:104-170`), mitigated by `_sanitize_for_issue_body`. Routed to INJ
  agent.
- **LOG (audit trail):** #18 finding fields → audit JSONL text fields. LOG-class
  (audit content), mitigated by `_redact` (`_url.py:28-48`) and `_truncate_freetext`
  (`audit.py:711-715`). Routed to LOG agent.

---

## VULN-001

#### [VULN-001] Unfiltered mass-assignment merge of external repo-property values overwrites protected findings-record fields
- **Input**: #17 — GitHub API response (repo custom-property values), `repo_properties.py:129`
- **Class**: CWE-915: Improperly Controlled Modification of Dynamically Determined Object Attributes (mass assignment)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/audit.py:792-794` (`record[key] = value` in `build_finding_event`)
- **Gate 0 (intended behavior?)**: NOT exempt. The repo_properties feature is designed to
  stamp operator-defined **metadata** tags (e.g. owning team, component) onto findings
  records. Overwriting the scanner's own protected security fields (severity, status,
  cwe, id) is NOT the feature's intent — it is an unguarded side effect of the catch-all
  dict merge. The merge acts as an unfiltered mapper (per the Request Body Gate: "A
  handler that ... forwards remaining fields via a catch-all function has an unfiltered
  mapper — every field NOT explicitly extracted is a candidate").
- **Gate 1 (reachable?)**: Production-reachable. `build_finding_event` is called from
  `audit_extract.build_finding_events` (`audit_extract.py:113`) and
  `issues._emit_finding_opened` (`issues.py:103-130`), both on the scan flow's
  findings/audit emission path (`__main__.py:1037-1048` and `__main__.py:1056-1068`).
  Grep confirms multiple production call sites; no dead code.
- **Gate 2a (attacker-controlled?)**: Yes, conditionally. The VALUE reaching the merge
  is attacker-controlled: #17 is an external GitHub API response whose values are set by
  the repo owner. The threat model explicitly contemplates scanning untrusted/
  attacker-controlled repos, so the repo owner (attacker) controls the custom-property
  values that flow through `_coerce_from_payload` (`repo_properties.py:195-220`) into
  the merge. The field NAME (dict key) is operator-controlled (from
  `config.repo_properties.github_property_map`, loaded at `config.py:845-855`); the
  attacker cannot introduce arbitrary new field names (`_coerce_from_payload` only emits
  `field_name = property_map.get(prop)` — unmapped properties are skipped,
  `repo_properties.py:216-218`). So the attacker controls the VALUE but not the KEY.
  Attacker-control of the value is sufficient for Gate 2a to pass.
- **Gate 2b (sanitization?)**: No effective sanitization for the mass-assignment vector.
  `_stringify` (`repo_properties.py:223-235`) only normalizes to string/joins lists;
  `_redact` (`_url.py:28-48`, applied in `audit._clean`) strips basic-auth/token
  patterns. Neither prevents the overwrite of protected record fields. The merge at
  `audit.py:792-794` has **no protected-field blocklist** and runs AFTER the record is
  populated with protected fields (`audit.py:763-791`: event_id, event_time, repo_slug,
  app_id, report_id, opened_at, transitioned_at, github_issue_url, id, title, cwe,
  severity, status, location, root_cause, entry_point, data_flow, exploit_test,
  proposed_fix, files). A colliding key overwrites the scanner's value verbatim.
- **Gate 3 (new capability?)**: Yes, conditionally. Without this path the attacker (repo
  owner) has NO direct input into the findings-event record's protected fields — the
  scanner's LLM produces severity/CWE/status from its analysis. WITH this path, when
  the operator's `github_property_map` maps a GitHub custom property to a protected
  field name (e.g. `severity`, `status`, `cwe`), the attacker directly controls that
  field's value in the findings JSONL stream — potentially downgrading a real
  vulnerability's severity, mislabeling its CWE, or spoofing its status so a downstream
  SOC/triage pipeline mis-triages or drops it. That is a new capability (attacker-
  controlled overwrite of a protected security field in the audit trail) that does not
  exist without the operator misconfiguration. The new outcome: security signal
  spoofing / audit-trail manipulation in the findings stream. Note the prerequisite
  (operator must map a GitHub property to a protected field name) genuinely limits
  exploitability — hence Low severity.
- **Entry Point**: `python -m agent --mode=scan <repo_url>` → `_run_scan_flow`
  (`__main__.py:789`) → `_resolve_repo_properties` (`__main__.py:822`) →
  `repo_properties.fetch_from_github` (`repo_properties.py:83`) → values threaded to
  `audit_extract.build_finding_events` / `issues._emit_finding_opened` →
  `audit.build_finding_event` merge.
- **Data Flow**: GitHub API `GET /repos/{owner}/{name}/properties/values`
  (`repo_properties.py:129`) → `_coerce_from_payload` (`repo_properties.py:195-220`,
  `values[field_name] = _stringify(entry.get("value"))`) → `RepoProperties.values`
  (`repo_properties.py:220`) → `resolve()` overlay (`repo_properties.py:61-80`) →
  `build_finding_events(..., repo_properties=props)` (`audit_extract.py:95,143`) /
  `_emit_finding_opened(..., repo_properties=audit_repo_properties)` (`issues.py:77,128`)
  → `audit.build_finding_event(..., repo_properties=repo_properties.values)`
  (`audit.py:746`) → unfiltered merge `record[key] = value` (`audit.py:792-794`) →
  `AuditWriter.emit_finding` (`audit.py:222`) → `_serialize`/`_clean` (`audit.py:350`)
  → JSONL file write (`audit.py:339 os.open`, `audit.py:272 fh.write`).
- **Root Cause**: `build_finding_event` builds the findings record with explicit
  protected fields then performs a catch-all `record[key] = value` merge of
  `repo_properties` without a protected-field blocklist. When an external
  (attacker-controlled) property value is mapped (via operator config) to a colliding
  field name, it overwrites the scanner's protected field.
- **Exploitability**: Low-to-Medium practicality. Requires (a) operator to configure
  `github_property_map` mapping a GitHub custom property to a protected findings-record
  field name (a misconfiguration the code does not prevent), AND (b) the operator
  scanning an attacker-controlled repo whose custom property carries the spoofed value.
  The attacker cannot independently choose which field to overwrite (field name is
  operator-controlled), but once the operator maps to a protected field, the attacker
  controls its value unconditionally. No PoC executed (read-only/static mode); the
  data flow and the absence of a blocklist are verified by source reading.
- **Fix**: Namespace repo_properties under a dedicated sub-key (e.g.
  `record["repo_properties"][key] = value`) OR add a protected-field blocklist in the
  merge loop (`audit.py:792-794`) that skips keys colliding with the record's reserved
  fields (event_id, event_time, repo_slug, app_id, report_id, opened_at,
  transitioned_at, github_issue_url, id, title, cwe, severity, status, location,
  root_cause, entry_point, data_flow, exploit_test, proposed_fix, files). The former is
  preferable as it is robust against future protected-field additions.
