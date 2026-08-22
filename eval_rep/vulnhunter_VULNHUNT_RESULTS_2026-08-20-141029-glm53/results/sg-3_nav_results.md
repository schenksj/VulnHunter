# SG-3 NAV Trace Results (issues + audit stage)

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution.
Repo root: `/Users/schenksj/tmp/x/vulnhunter`. All paths below relative to
`vulnhunter-agent/` unless absolute.

Inputs assigned: #10-12, 19, 20, 24, 31-34, 37.

---

## Disposition Summary

| # | Input | Disposition |
|---|---|---|
| 10 | `--issues/--no-issues` CLI flag | DESIGN-INTENT |
| 11 | `--issues-target-repo` CLI flag | DESIGN-INTENT |
| 12 | `--notify-clean-scan` CLI flag | DESIGN-INTENT |
| 19 | `--audit*` / `--app-id` / `--audit-actor` CLI flags | DESIGN-INTENT |
| 20 | `--repo-property NAME=VALUE` CLI flag (repeatable) | DESIGN-INTENT (shared sink covered by VULN-002) |
| 24 | TOML config → AgentConfig | DESIGN-INTENT (shared sink covered by VULN-002) |
| 31 | `Link: rel="next"` pagination URLs | SAFE (NAV) |
| 32 | open-issue bodies/titles/labels (dedup pool) | CANDIDATE VULN-001 + CROSS-CLASS (INJ) |
| 33 | repo custom-property values + properties_url | CANDIDATE VULN-002 |
| 34 | preflight response body/headers (PAT-vs-App) | SAFE (NAV) |
| 37 | findings JSON (LLM+repo-derived) | NO-MATCH (NAV) + CROSS-CLASS (INJ, LOG) |

---

## Candidates

### [VULN-001] Forged `vulnfix-key` marker in open issues suppresses security findings (dedup trust-marker spoofing)
- **Input**: #32 — open-issue bodies/titles/labels (dedup pool), `agent/issues_fetch.py:100-117,170-183`
- **Class**: CWE-290 (security signal spoofing — unverified trust marker; CWE-345 insufficient verification of data authenticity)
- **Severity**: Medium
- **Location**: sink at `agent/issues_dedup.py:103-115` (`_key_pass`) → `agent/issues.py:942-957` (skip posting)
- **Gate 0 (intended behavior?)**: The design intends the `<!-- vulnfix-key: ... -->` marker as a
  cross-scan idempotency key written by the scanner. The vulnerability is precisely that the
  marker's authenticity is unverifiable — any issue in the dedup pool is trusted as scanner-authored.
  Security-signal-spoofing exemption applies; not dismissible as "dedup by design."
- **Gate 1 (reachable?)**: Production path: `__main__.py:1056` → `post_issues` →
  `issues_fetch.fetch_open_issues_with_label` (`issues.py:914`) → `issues_dedup.dedup`
  (`issues.py:920`) → `_key_pass`. 2 production callers of `fetch_open_issues_with_label`
  (dedup pool `issues.py:914`, clean-scan lookup `issues.py:679`).
- **Gate 2a (attacker-controlled?)**: Yes. Issue bodies come from the GitHub API
  (`issues_fetch.py:99-117`); per the partition threat model, anyone who can write
  issues/labels on the target repo controls pool content. The pool is scoped only by
  `state=open` + `dedup_label` (default `"vulnhunter"`, `config.py:666-668`) — no
  authorship restriction (`issues_fetch.py:93-98`).
- **Gate 2b (sanitization?)**: None. `_KEY_RE` (`issues_dedup.py:40`) is an anchored
  format regex over hex — it validates shape, not provenance. Nothing binds the marker to
  the scanner's identity, and the scanner itself publishes each finding's key in the posted
  issue footer (`issues_render.py:158` `IDEMPOTENCY_KEY` → template marker), so every
  previously-posted finding's key is public and copyable.
- **Gate 3 (new capability?)**: Durable, silent suppression of security findings. Baseline
  for an attacker with label/triage rights: close the posted issue (visible GitHub history;
  a later re-scan re-posts because the pool is `state=open` only). With a forged marker:
  copy the key from any posted issue, open a decoy labeled issue containing
  `<!-- vulnfix-key: K -->`, close (or let a fix close) the original — every subsequent
  scan that re-finds the same vulnerability (same location|cwe|root_cause → same K,
  `issues_extract.py:115-121`) skips both the issue POST and the `finding_opened` audit
  event (`issues.py:942-957`, `issues.py:68-132`). New outcome: the vulnerability stops
  being tracked with no visible action against the original issue.
- **Entry Point**: scan CLI (`python -m agent <repo>`) with issues stage enabled.
- **Data Flow**: GitHub API response → `issues_fetch.py:111 _coerce` (body kept verbatim,
  `:170-183`) → `issues.py:920 dedup()` → `issues_dedup.py:109 _extract_keys(issue.body)`
  → `:113-114 by_key[f.vulnfix_key]` → `issues.py:928-930 duplicate_map` →
  `issues.py:943-957` finding skipped (no issue POST, no `finding_opened` audit event).
- **Root Cause**: The dedup key-pass treats an HTML-comment marker found in *any* open
  labeled issue as scanner-authored. The marker is an unauthenticated public value (bare
  SHA-256 prefix over attacker-predictable inputs, disclosed by the scanner itself), so
  the "is this finding already reported" trust decision is forgeable by anyone who can
  add an issue to the dedup pool.
- **Exploitability**: Practical for any previously-reported finding whose key is public
  in an existing issue body. Pre-planting markers for *not-yet-reported* findings requires
  predicting the exact LLM-authored location/cwe/root_cause strings (64-bit SHA-256 prefix)
  — impractical; the exploit is strongest against re-found/reintroduced vulnerabilities.
- **Fix direction**: restrict key-pass matches to issues authored by the scanner's own
  GitHub identity (compare `user.login` against the token's identity), or replace the bare
  hash with an HMAC keyed by a scanner-held secret so a public marker cannot be forged by
  a third party.

### [VULN-002] Target-repo custom-property values merged unvalidated into the security findings stream (metadata spoofing / schema-field shadowing)
- **Input**: #33 — repo custom-properties values + `properties_url`, `agent/repo_properties.py:143,213-219`
- **Class**: CWE-290 (security signal spoofing — remote values stamped into security records; CWE-915-adjacent field injection via operator keying)
- **Severity**: Medium
- **Location**: sink at `agent/audit.py:792-794` (`for key, value in (repo_properties or {}).items(): record[key] = value`)
- **Gate 0 (intended behavior?)**: The operator intends free-form metadata tags for routing/triage.
  But the operator controls only the *field names* (via `[repo_properties].github_property_map`,
  `config.py:876-882`); the *values* are supplied by the target repo's property writers —
  the party being scanned. The scanned party stamping chosen values into the scanning org's
  security findings stream breaks the trust binding the feature assumes. Security-signal
  exemption applies.
- **Gate 1 (reachable?)**: Production path: `__main__.py:821-824` (audit on) →
  `__main__.py:751 fetch_from_github` (map configured) → `repo_properties.py:143` GET →
  `_coerce_from_payload` (`:195-220`) → `__main__.py:1037-1048` / `issues.py:981-990` /
  `audit_extract.py:113` / `verify.py:709` → `audit.py:723 build_finding_event` → merge at
  `audit.py:792-794`. Opt-in (empty map by default) but fully wired.
- **Gate 2a (attacker-controlled?)**: Yes per the partition threat model — anyone who can set
  repo custom properties (target-repo admins/maintainers). Values pass `_stringify`
  (`repo_properties.py:223-235`) which accepts any string (or comma-joined list) with no
  content restriction. CLI overrides win only per-field (`repo_properties.py:61-80`);
  any mapped field not CLI-overridden takes the GitHub value.
- **Gate 2b (sanitization?)**: None at the sink. `_redact` (`audit.py:356-369`) strips
  basic-auth URLs only; no length cap (unlike `_truncate_freetext`, which applies only to
  notes/evidence fields), no charset validation, and — critically — no denylist on the
  merge keys: `record[key] = value` executes after the record is built, so a mapped field
  name equal to any schema key (`severity`, `status`, `app_id`, `repo_slug`,
  `github_issue_url`, ...) silently overwrites the scanner-derived value. Field *names*
  are operator-chosen, so shadowing requires operator misconfiguration; value spoofing
  under legitimate tag names (e.g. `owner_team`, `app_id_tag` per `config.example.toml:210-212`)
  requires nothing but the attacker writing the property.
- **Gate 3 (new capability?)**: The target-repo admin gains a write channel into the scanning
  org's findings/audit stream: misattribution of ownership/team/app metadata used for triage
  routing, arbitrarily large untruncated strings into ingest, and (with a colliding map key)
  overwrite of core record fields. Baseline: the target-repo admin has no other write path
  into the findings JSONL (it is written locally by the scanner, `audit.py:327-347`, 0o600).
  New capability confirmed. Bounded by: feature is opt-in, field names operator-chosen, and
  findings themselves (title/severity of the scan output) are not attacker-named.
- **Entry Point**: scan CLI with `[audit]` enabled and `[repo_properties].github_property_map` configured.
- **Data Flow**: target-repo custom properties (set by repo admins) → GitHub API
  `GET /repos/{o}/{r}/properties/values` (`repo_properties.py:143`) → `_coerce_from_payload`
  (`:209-219`, values passed through `_stringify`) → `RepoProperties.values` →
  `__main__.py:752 resolve()` → `build_finding_events` (`audit_extract.py:95`) /
  `_emit_finding_opened` (`issues.py:128`) → `audit.py:792-794` unvalidated merge into the
  findings JSONL consumed by downstream ingest.
- **Root Cause**: Remote, target-controlled strings are merged into security findings records
  with no value validation, length cap, or reserved-key protection at the merge point; the
  merge runs after the record is constructed, so mapped names can shadow schema fields.
- **Exploitability**: Requires (a) operator opt-in via the property map and (b) attacker
  ability to set the mapped custom property on the target repo. Both are realistic in
  scan-other-orgs deployments; in scan-your-own-org deployments the property writers are
  colleagues (Phase 2b may downgrade to Low for that deployment class).
- **Fix direction**: denylist schema-reserved keys at the merge point in `audit.py:792`,
  cap/validate property value length and charset, and document that GitHub property values
  are untrusted remote content in the findings stream.
- Note: the `properties_url` field of the response payload is never read (only
  `property_name`/`value`, `repo_properties.py:213-219`) — no sink, no finding.

---

## Per-Input Dispositions

### #10 — `--issues/--no-issues` (agent/__main__.py:181/189) — DESIGN-INTENT
Local CLI toggle resolving to `config.issues.enabled` (`__main__.py:447-450`). Threat model
profiles the local CLI user as full trust (attacker profile (a)). Gates stage execution only;
absent → config default (documented default: enabled). No auth/identity decision derives
from it. Feature parameter (Gate 0: removing it removes the ability to skip posting).

### #11 — `--issues-target-repo` (agent/__main__.py:196) — DESIGN-INTENT
Operator redirect of where issues are filed (`__main__.py:1052-1054`: CLI >
`config.issues.target_repo` > scanned repo). The local operator already owns the scan token
and could point the whole run anywhere; no trust boundary crossed. Not attacker-reachable
under the threat model.

### #12 — `--notify-clean-scan` (agent/__main__.py:202/211) — DESIGN-INTENT
Operator toggle layered onto `IssuesConfig.notify_clean_scan` (`__main__.py:695-701`),
consumed at `issues.py:892-907`. Absent → config default (true). Receipt content is
scanner-rendered from local state (`issues.py:637-647`); the flag gates only whether the
receipt is posted. No security check is skipped.

### #19 — `--audit/--no-audit`, `--audit-events-path`, `--audit-findings-path`, `--audit-stdout`, `--app-id`, `--audit-actor` (agent/__main__.py:302-353) — DESIGN-INTENT
Layered over `[audit]` config (`__main__.py:666-684`), consumed by
`audit.writer_from_config` (`__main__.py:781`) and threaded into event builders as
`app_id`/`actor` identity fields. The only principal who can set these is the local operator,
who is also the audit stream's owner — "identity spoofing" here is the operator attributing
their own runs, which is the feature. Absent-input check: `--no-audit` disables emission
entirely (observability opt-out, not an auth bypass; the audit stream protects nothing at
runtime). Output paths are operator-local; `AuditWriter` tightens perms to 0o600/0o700
(`audit.py:327-347`).

### #20 — `--repo-property NAME=VALUE` (agent/__main__.py:363) — DESIGN-INTENT (sink shared with VULN-002)
Parsed at `__main__.py:704-724` (NAME=VALUE, non-empty name), resolved CLI-over-GitHub at
`repo_properties.py:61-80`, merged into findings records at `audit.py:792-794` — the same
sink as VULN-002. The CLI source is the trusted local operator (their own stream); the
untrusted-source variant of this sink is VULN-002's GitHub path. No independent NAV finding
from the CLI side. (Key-injection via CLI NAME — e.g. `--repo-property severity=x` — is
possible but operator-initiated; documented under VULN-002's fix direction as a reserved-key
denylist covering both sources.)

### #24 — TOML config → AgentConfig (agent/config.py:412-530) — DESIGN-INTENT
Operator-owned local file supplying tokens, `audit.actor`/`app_id`, property-map field names,
labels, dedup settings. Config-setter = the trusted principal who already holds the GitHub
tokens and the LLM credentials; per Gate 3, a principal who can write config.toml can already
do everything the config enables (including running the scan itself). The one place config
keys meet an untrusted-value merge (property map → `audit.py:792`) is VULN-002. No
environment-classification bypass conditions in the issues/audit stage.

### #31 — `Link: rel="next"` pagination URLs (_github_verify.py:311-329,384-395; issues_fetch.py:99) — SAFE (NAV)
- Trace: `_next_link` (`_github_verify.py:384-395`) extracts the URL between `<`/`>` from the
  response `Link` header and it becomes the next GET target (`:329`, `:380`) on a client
  whose auth is the scan-role token (`BrokerTokenAuth`).
- Gate 2a: not attacker-controlled in this codebase's trust model. The `Link` header is
  generated by the API host itself (GitHub / configured GHE host, TLS-verified via
  `resolve_verify(config.tls)`); issue/comment *content* cannot influence pagination URLs.
  The partition's remote-content tag for this input overstates control — no code path lets
  an issue author steer `next_url`.
- No NAV sink: the URL is fetched, never copied into any identity, authorization, or
  security-signal field; no outbound trust headers are derived from it.
- Bounds exist regardless: page cap and byte budget (`_github_verify.py:313-328`), event-page
  cap (`:372-379`).
- Note for the record: `issues_fetch.py` does NOT parse `Link` headers at all — pagination
  there is page-number based (`issues_fetch.py:91-120`); `issues_fetch.py:99` consumes only
  `resp.json()` bodies. The inventory's Link-header reference is verify-mode only.
- If a future reviewer wants the "credentials attached to server-supplied URL" pattern
  audited, it is a confused-deputy/SSRF-adjacent concern, not one of my assigned classes,
  and its source is the authenticated API server itself.

### #34 — preflight response body/headers, PAT-vs-App classification (agent/__main__.py:577-606) — SAFE (NAV)
- Trace: `_preflight_standalone_tokens` (`__main__.py:523-590`) GETs
  `/installation/repositories` per required role; on 401/403 the decision to raise vs
  continue hinges on `_is_pat_on_app_endpoint` (`__main__.py:602-606`), a substring check of
  the response BODY for `"authenticate with an installation access token"`.
- Absent-input (CVB) check: body absent/empty → marker not found → `_is_pat_on_app_endpoint`
  returns False → `PreflightError` raised (`__main__.py:583-584`). **Fails closed.** The same
  holds for every non-401/403 status: only 200/404/403-with-marker proceed.
- Gate 2a: the response originates from the TLS-verified configured API host
  (`api_base(config.github.host)`); no issue-author or scanned-repo influence reaches it.
- Gate 3: even if the classification erred (false pass), preflight is a fail-fast diagnostic —
  every subsequent GitHub call (`BrokerTokenAuth` on issues/labels/properties clients, the
  explicit header at `__main__.py:570-574`) is independently authenticated and authorized by
  GitHub per request. No capability is gained by a false "preflight ok".
- 404 accepted without body inspection (`__main__.py:583`): same Gate 3 result — worst case
  a bad token surfaces later as 401s on real calls. Not a vulnerability.
- Diagnostic headers/body in the error message (`__main__.py:620-649`) never include the
  token itself (fingerprint only, `__main__.py:652-663`) — no credential disclosure.

### #37 — findings JSON, ids/titles/severity/paths/exploit text (issues_extract.py:273-285, 151-177) — NO-MATCH (NAV), CROSS-CLASS below
Traced every consumer of `Finding`/`ExtractedReport`:
- `finding.id` → `audit.finding_id_for` (`audit.py:138-155`, regex-validated `VULN-\d+`,
  coerced to `unknown`) and `_short_vuln` (`audit.py:682-692`) — validation present, and
  neither is an auth/identity decision.
- `severity` → findings-event `severity` (`audit.py:775`, lowercased) and issue body field —
  a report-content field about the attacker's own code; its derivation from scanned-repo
  content is the scanner's core function (Gate 0), with no authorization semantics attached.
- `poc_path`/`exploit_test_path` come from filesystem enumeration of `results_dir/{poc,exploit_tests}`
  (`issues_extract.py:134-146`), relativized safely (`audit_extract.py:147-159`
  `resolve().relative_to()` with fallback) — no traversal, no NAV sink.
- `title`/`root_cause`/etc. → issue body and findings records — no identity, authz, or
  trust-decision sink in my class group.
Second-order note: the README the LLM extracts from is scanner-authored over scanned-repo
content; steering the extraction output (e.g. severity wording) is prompt-injection over
scan input — the INJ agent's territory, not a NAV capability.

**CROSS-CLASS (#37)**:
- INJ: finding text → `issues_render.py:104-118 _sanitize_for_issue_body` (html.escape +
  markdown metachar escaping) → POST issue body (`issues.py:327-337`) — CWE-79 sink,
  sanitization present at `issues_render.py:115-118`; and README content → extractor LLM
  prompt (`issues_extract.py:200-219`) — CWE-1427 sink, no envelope on this path (unlike
  dedup's nonce envelope).
- LOG: finding fields → findings/audit JSONL (`audit.py:350-369 _serialize`: `_redact` on
  every string, `json.dumps` escapes newlines so JSONL line-injection is not possible;
  `notes`/`evidence_text` capped at 1000 chars, `audit.py:708-715`; untruncated fields like
  `title`/`root_cause` are size-only concerns).

**CROSS-CLASS (#32, semantic-dedup path)**: open-issue titles/bodies (truncated to 4000
chars, `issues_dedup.py:54,133`) → `_build_user_msg` LLM prompt (`issues_dedup.py:137-162`).
Prompt-injection sink (CWE-1427) — mitigations present: per-call nonce envelope
(`issues_dedup.py:147-160`), system-prompt data-only instruction (`:88-96`), and output
allow-list bounding results to chunk-present issue numbers (`:315-334`, including the
bool-is-int filter). Residual: a successful injection can only mark a finding as duplicate
of an existing open issue (suppression — same impact family as VULN-001's key path) or
return garbage that fails validation. Reported for the INJ agent; VULN-001 already covers
the suppression outcome via the deterministic path.

---

## Mandatory Post-Trace Checks

### Absent-input / Conditional Validation Bypass analysis
Security-critical blocks in scope, each checked for fail-closed behavior when inputs are absent:
- Preflight (`__main__.py:560-584`): absent body/status → `PreflightError`. Fails closed. (See #34.)
- `get_github_token("scan")` empty: `_ensure_all_labels` raises (`issues.py:290-293`);
  clean-scan path returns skipped (`issues.py:618-624`); `fetch_open_issues_with_label`
  raises (`issues_fetch.py:67-71`); `fetch_from_github` returns blank/drops fields
  (`repo_properties.py:118-126`). All fail closed.
- `_emit_finding_opened` early-return when `audit_writer is None or not report_id`
  (`issues.py:87`): observability emission, not a security check — post authorization is
  GitHub-side per request. Not CVB.
- `config.issues.semantic_dedup=false` skips only the LLM pass; the key pass and posting
  still run (`issues_dedup.py:361-378`) — feature toggle, not a validation bypass.
- Companion-input pattern: none found — no path where credential A is used unconditionally
  while A's validation runs only when companion B is present. Token checks are unconditional
  at each stage boundary.
- Boolean-gate trap: `_resolve_repo_properties` presence checks
  (`__main__.py:744-750`) gate only whether a *local-trust* fetch happens; the stored
  values are traced under #20/#33.

### Authentication branch enumeration (preflight multi-credential branches)
- 200 (installation token): cryptographically accepted by GitHub. Produces no local identity.
- 404: accepted as "endpoint exercised" — pass-through, no credential derived.
- 403 + body marker (classic/fine-grained PAT): branch keyed on GitHub's documented message
  (`__main__.py:599-606`). No identity asserted locally; downstream identity is always the
  per-request Bearer token.
- Other 401/403: raise. No weaker-credential branch mints or asserts any identity; all
  branches defer authorization to GitHub on every real call. No finding.

### Authorization Helper Coverage audit (sibling handlers)
All outbound GitHub call sites in my file scope attach `BrokerTokenAuth("scan", ...)` and
most also pre-check `get_github_token`:
`issues.py:297-302` (+ check `:290`), `issues.py:653-658` (+ check `:618`),
`issues.py:694-699` (same check upstream), `issues.py:936-941`, `issues_fetch.py:85-90`
(+ check `:67`), `repo_properties.py:137-142` (+ check `:118`), `__main__.py:570-577`
(explicit Authorization header). No sibling handler bypasses authentication; the only
client without a local pre-check (`issues.py:936`) still authenticates every request and
GitHub enforces 401 → per-finding failure (fail closed server-side). No CWE-306/862 gap.

### Missing Auth Assessment (all-NONE threat model)
No network listeners exist; every entry point is a local CLI invocation (Phase 1). The
"endpoints" are outbound API clients, all authenticated as above. Not applicable beyond the
coverage audit above.

---

## Notes / Scope Boundaries
- VULN-001's impact is bounded by the fact that the published report (publish repo) and the
  findings JSONL stream still record the finding — suppression affects GitHub issue tracking
  and `finding_opened` events only.
- Secondary observation (not promoted to a finding, documented design): on the clean-scan
  append path the audit event records `to_status="CLOSED"` while the commented-on issue is
  actually open (`issues.py:752-767` vs docstring `:172-181`) — an attacker-created decoy
  open clean-scan-labeled issue can redirect the receipt comment; the receipt content itself
  is scanner-rendered and truthful, and the asymmetry is explicitly documented.
- Cross-partition note: `verify.py` also consumes `repo_properties` (`verify.py:428,725`) —
  VULN-002's sink analysis covers those callers via the same `build_finding_event` merge.
