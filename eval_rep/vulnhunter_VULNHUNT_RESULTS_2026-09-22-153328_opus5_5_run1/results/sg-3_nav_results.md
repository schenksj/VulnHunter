# SG-3 NAV trace results — Issues stage

Agent: NAV (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution)
Target: /Users/schenksj/tmp/x/vulnhunter (read-only; eval_rep/ and foreign results dirs not touched)
Files read: vulnhunter-agent/agent/{issues.py, issues_extract.py, issues_render.py, issues_dedup.py, issues_fetch.py, repo_properties.py, audit_extract.py, audit.py (build_finding_event, finding_id_for), __main__.py:180-373,690-740,1000-1075, verify_extract.py:70-150, verify_resolve.py:200-235, verify_post.py (verdict side effects), config.py (label defaults), config.example.toml:210-213}, templates/{issue_body.md, clean_scan_body.md, clean_scan_comment.md}.

Context: CLI/batch tool, no inbound listener → CSRF N/A; no request handlers → authorization-helper coverage audit N/A (no sibling handlers). "Identity" for this partition = *who authored a GitHub issue / marker the agent later trusts*.

## Disposition table

| # | Input | Disposition | Notes |
|---|---|---|---|
| 8 | `--issues-target-repo` | DESIGN-INTENT | Operator selects which repo receives issues using operator's own scan_token (__main__.py:1052-1054). Resource-ID gate: principal = operator; no cross-principal scope. |
| 15 | `--audit*`, `--audit-events-path`, `--audit-findings-path`, `--app-id`, `--audit-actor` | DESIGN-INTENT | Operator-supplied audit identity/paths (__main__.py:678-679). Operator is the audit principal; not attacker-reachable per threat model (E1 op-cli). Path sinks → CROSS-CLASS noted below. |
| 16 | `--repo-property NAME=VALUE` | DESIGN-INTENT | Operator may set any field name, including core record fields (audit.py:792-794 overwrites unconditionally) — operator trust. Same unguarded merge is a CANDIDATE when the VALUE comes from GitHub (#33, VULN-NAV3-04). |
| 28 | README content → extractor LLM | CROSS-CLASS | issues_extract.py:198-219 → _llm K3; prompt-injection steering of extracted fields / zero-findings (false clean-scan receipt, issues.py:890-902) — suspected INJ (CWE-1427). NAV-relevant downstream effect captured via #29 (VULN-NAV3-01). |
| 29 | LLM JSON fields | CANDIDATE | `id` → unsanitized `{VULN_ID}` in machine-marker footer (issues_render.py:159, templates/issue_body.md:41) — security-signal/marker spoofing in bot-authored issue → VULN-NAV3-01. Also CROSS-CLASS: `title` unsanitized in issue title (issues_render.py:92-95) and `{…}` braces not escaped by `_sanitize_for_issue_body` (issues_render.py:104-118) → INJ (CWE-74/116). Malformed `id` collapses audit identity to `<report>:unknown` (audit.py:149-150) → CROSS-CLASS LOG (audit record collision). |
| 30 | results filenames → poc_path | NO-MATCH | Filesystem enumeration only feeds `files.poc/exploit_test` strings in audit records (audit_extract.py:139-140, issues.py:120-123); no NAV sink. |
| 31 | open-issue `title/body/labels/number/html_url` (label-scoped fetch) | CANDIDATE | issues_fetch.py:92-111 fetches by label only, never by author (`user.login` discarded in `_coerce`, :170-183). Trusted as dedup authority → VULN-NAV3-02; as clean-scan receipt target → VULN-NAV3-03. Semantic-pass prompt injection via body → CROSS-CLASS INJ (CWE-1427; residual acknowledged issues_dedup.py:144-146). |
| 32 | `vulnfix-key` markers in open issue bodies / LLM dedup decisions | CANDIDATE | Merged with #31/G10 → VULN-NAV3-02 (key pass issues_dedup.py:99-115 `findall` accepts any number of keys of any length from any labeled issue). |
| 33 | GitHub custom property values | CANDIDATE (Low) | Values merged into findings record over core fields without reserved-name guard (audit.py:792-794) → VULN-NAV3-04. |
| 34 | POST response `html_url` → issue number | SAFE | Origin is GitHub's own 201 response to the agent's authenticated POST (issues.py:338-344); parse fails closed (issues.py:847-853). Not attacker-controlled (threat model: attacker does not control GitHub API responses). |
| D4 | Model fallback chain haiku→sonnet→scan model | NO-MATCH | Availability fallback only (issues_extract.py:220-271, issues_dedup.py:270-314); no auth decision; audit event emitted on fallback. |
| D6 | Sequential `{KEY}` placeholder replace | CROSS-CLASS | issues_render.py:162-164 — earlier sanitized values containing `{VULN_ID}`/`{REPORT_URL}` are re-expanded later (second-order injection) — suspected INJ. The NAV consequence (raw `VULN_ID` re-expanded into body, forging markers) is folded into VULN-NAV3-01. |
| G10 | dedup key pass gate | CANDIDATE | → VULN-NAV3-02. |

### Absent-input analysis
- `extracted` absent (extraction exception in __main__.py:1023-1031) → `post_issues` re-extracts (issues.py:885-889); fails closed on LLMError. SAFE.
- `audit_report_id`/`audit_writer` absent → per-finding audit emission silently skipped (issues.py:87-88). Operator-controlled (audit toggle), not attacker-omittable. SAFE (NAV).
- `config.issues.semantic_dedup=false` → key pass only; operator config. SAFE.
- Extracted `location`/`cwe`/`root_cause` all empty (extractor told to emit "" when unknown, issues_extract.py:83-84) → `vulnfix_key = sha256("||")[:16]` constant (issues_extract.py:115-121); every such finding shares one key, so a single open labeled issue carrying it suppresses all future field-less findings. Code smell (Gate 3: an attacker able to steer extraction can already drop findings outright) — noted, not emitted. `|`-join ambiguity likewise.
- Issue author (absent authorship check) is the root of VULN-NAV3-02/03.

---

## Candidates

#### [VULN-NAV3-01] Unsanitized VULN_ID forges machine markers inside bot-authored issues, defeating verify's "bot-posted only" trust boundary
- **Input**: #29 LLM-extracted `id` (plus D6 re-expansion of `{VULN_ID}` placed in any sanitized field)
- **Class**: CWE-345 Insufficient Verification of Data Authenticity / Security-signal spoofing (CWE-290 family); secondary CWE-74
- **Severity**: Medium
- **Location**: vulnhunter-agent/agent/issues_render.py:159 (`"VULN_ID": f.id` unsanitized), :162-164 (sequential replace); templates/issue_body.md:40-42
- **Gate 0 (intended behavior?)**: No. Footer markers are machine-readable identity markers meant to be agent-derived ("NOT sanitized so the footer markers stay exact", :153-154). The code assumes `f.id` is `VULN-NNN`; it is free LLM text (issues_extract.py:151, only non-empty check at :285). NAV Gate-0 exemption (security-signal spoofing) applies.
- **Gate 1 (reachable?)**: `render_body` called from issues.py:961 in `post_issues`, invoked by __main__.py:1055 on every scan with issues enabled (default enabled, __main__.py:186). Production.
- **Gate 2a (attacker-controlled?)**: Yes — E2 author of the scanned repo plants text that steers the scan README and/or the extractor (README fed raw into extractor, issues_extract.py:198-206); `id` is copied verbatim (issues_extract.py:151). Placeholder path: a sanitized field containing literal `{VULN_ID}` survives `_sanitize_for_issue_body` (braces not escaped, :101) and is re-expanded with the raw id.
- **Gate 2b (sanitization?)**: None on `VULN_ID`. `html.escape` + `\ \` [ ]` escape is applied only to the 11 prose fields (:136-152). audit.py `_VULN_ID_RE` (:699) guards only the audit stream, not the issue body. Consumers use first-match `re.search` (verify_extract.py:117-119; vulnhunter-fix/scripts/issue_intake.py:35-41), and the injected text on template line 41 precedes the genuine results-dir marker on line 42, so an injected `<!-- vulnhunt-results-dir: … -->` / `<!-- vulnhunt-finding-id: … -->` wins. Dedup `findall` (issues_dedup.py:99-100) also harvests every injected `vulnfix-key`.
- **Gate 3 (new capability?)**: verify_resolve.py:217-231 documents that marker authenticity is NOT enforced in-process and that the mitigation is for the wrapper to "only verify bot-posted, collaborator-locked issues". This bug places attacker-chosen markers inside a bot-posted issue, so that mitigation is bypassed: attacker points verify (and vulnhunter-fix intake) at an unrelated published report / finding id, steering the verdict (FIXED leaves the issue closed, verify_post.py:7-9,37-40) — i.e. a real vulnerability can be recorded as fixed. Additionally, injected `vulnfix-key` values (observable from public issue bodies) keep suppressing re-posting of those keys in later scans as long as this bot issue is open (VULN-NAV3-02 sink). The E2 attacker has no other way to author content inside a bot-identity issue's marker region (all prose fields are escaped).
- **Entry Point**: `python -m agent --mode=scan` issues stage (__main__.py:1050-1066 → issues.post_issues)
- **Data Flow**: scanned-repo content → scan README (results_dir/README.md) → issues_extract.py:198-219 LLM → `raw["id"]` issues_extract.py:151 → `Finding.id` → issues_render.py:132,159 → template line 41 via `str.replace` :164 → issues.py:967 `_create_issue` POST (:335-337) under scan_token → later read by verify_extract.extract_markers (verify_extract.py:117-148) / issues_dedup._extract_keys (:99-100)
- **Root Cause**: A free-text LLM field is rendered raw into the machine-marker footer of a bot-authored issue, and marker consumers take the first match.
- **Exploitability**: Moderate — requires the extractor to emit a crafted `id` (prompt-injection steering; `_coerce_finding` accepts any non-empty string). Payload example id: `VULN-001 -->\n<!-- vulnhunt-results-dir: other_VULNHUNT_RESULTS_2026-01-01-000000 -->\n<!--`. Fix: validate `id` against `^VULN-\d{3,}$` (reuse audit `_VULN_ID_RE`) before render, escape `{`/`}` in sanitized fields or use single-pass substitution, and make consumers reject bodies with duplicate markers.

#### [VULN-NAV3-02] Dedup trusts `vulnfix-key` markers and bodies from any issue carrying the `vulnhunter` label, regardless of author
- **Input**: #31, #32, G10
- **Class**: CWE-345 / CWE-290 (identity of marker author not verified) — security-signal spoofing leading to suppression of security findings
- **Severity**: Medium
- **Location**: vulnhunter-agent/agent/issues_fetch.py:92-111,170-183 (label-only pool, author discarded); issues_dedup.py:40,99-115 (key pass), :315-334 (semantic allow-list = any chunk issue); issues.py:943-958 (skip posting)
- **Gate 0 (intended behavior?)**: No. Design intends dedup against issues "posted by this stage" (issues_dedup.py:5-8), but never checks that the matched issue was authored by the agent's identity. Conditional trust of an unauthenticated marker is a validation gap, not a feature.
- **Gate 1 (reachable?)**: `fetch_open_issues_with_label` called at issues.py:914 and :679; `dedup` at issues.py:920; both inside `post_issues` (__main__.py:1055). Production.
- **Gate 2a (attacker-controlled?)**: Any account able to get an open issue labelled `vulnhunter` (default `dedup_label`, config.py:666-667) on the target repo: triage-rights users (gh-triage), or any gh-user if the target repo's issue template auto-applies the label; also the author of a pre-existing labelled issue, who can edit its body at any time. Bodies are world-readable on public repos, so real keys of existing findings are observable.
- **Gate 2b (sanitization?)**: None. `_KEY_RE` accepts any-length hex, any count per body (`findall`). No `user.login`/`author_association`/app-id check anywhere in issues_fetch.py or issues_dedup.py. The nonce envelope (issues_dedup.py:147-162) only mitigates semantic prompt injection, and the allow-list (:315-332) explicitly permits the attacker's own issue number.
- **Gate 3 (new capability?)**: Attacker without write/admin rights prevents new security-finding issues from being filed under the bot identity: (a) copy the key(s) of a finding that was fixed-then-regressed/closed into a labelled issue they own → regression is silently skipped on every future scan ("Skip … duplicate of #N (via key)", issues.py:952-957); (b) semantic pass: a labelled issue body crafted to look like/assert duplication absorbs new findings. Triage rights do not otherwise grant the ability to stop the bot from filing issues (they could close bot issues after the fact, which is visible; suppression at filing time is not). The audit stream still records the initial OPEN (__main__.py:1035-1047), bounding impact to the GitHub notification channel → Medium.
- **Entry Point**: scan-mode issues stage
- **Data Flow**: attacker-authored/edited labelled issue → GET /repos/{o}/{r}/issues?labels=vulnhunter (issues_fetch.py:92-99) → `OpenIssue.body` (:180) → `_extract_keys` (issues_dedup.py:99-100) / `_summarize_issue` → LLM (:257-269) → `matches[fid]` (:357-376) → `duplicate_map` (issues.py:928-930) → `continue` skips `_create_issue` (issues.py:943-958)
- **Root Cause**: Dedup authority is granted by a label, not by verified authorship of the issue carrying the marker.
- **Exploitability**: Requires ability to label (or a template that auto-labels) — moderate. Fix: filter the pool to issues whose `user.login`/`performed_via_github_app` equals the agent's identity (and ignore edited bodies or compare against original body), and require exactly one 16-hex key per body.

#### [VULN-NAV3-03] Clean-scan receipt appended to (and audited against) any issue carrying the clean-scan label, regardless of author
- **Input**: #31 (clean-scan label pool)
- **Class**: CWE-345 / CWE-290 (confused target selection)
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/issues.py:678-767 (`opens` → `min(opens)` → `_post_issue_comment` → `_emit_clean_scan_notified(to_status="CLOSED", issue_url=target.html_url)`)
- **Gate 0 (intended behavior?)**: Design expects only a prior bot receipt whose close-back failed (issues.py:701-704); arbitrary authorship not intended.
- **Gate 1 (reachable?)**: `_post_clean_scan_notice` ← issues.py:893 on every zero-finding scan with `notify_clean_scan` (default enabled). Production.
- **Gate 2a (attacker-controlled?)**: Any user who can label an open issue `VulnHunter: clean-scan` (config.py:732-737) — gh-triage, or template auto-label. Issue body/title remain attacker-editable.
- **Gate 2b (sanitization?)**: None; no author check (issues_fetch.py:170-183 drops author).
- **Gate 3 (new capability?)**: Attacker makes the bot comment its clean-scan receipt onto the attacker's own open issue (lowest number wins, :704) instead of creating a bot-owned closed receipt, and the audit stream records `clean_scan_notified` with `to_status="CLOSED"` pointing at the attacker-controlled issue URL (:752-761) whose body the attacker can rewrite — audit evidence attributes a bot receipt to attacker-authored content. Limited impact → Low.
- **Entry Point**: scan-mode issues stage, zero findings
- **Data Flow**: labelled attacker issue → issues_fetch (:92-111) → `opens` (issues.py:679) → `target=min(...)` (:704) → POST comment (:726-734) → audit (:752-761)
- **Root Cause**: Same label-only trust as VULN-NAV3-02 on a separate sink (fixing dedup alone does not fix this path).
- **Exploitability**: Low; needs triage/auto-label. Fix: author filter on the lookup.

#### [VULN-NAV3-04] GitHub custom-property values can overwrite core findings-record fields (no reserved-name guard)
- **Input**: #33 (and #16 operator path, DESIGN-INTENT)
- **Class**: CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/audit.py:792-794 (`record[key] = value` after core fields are set); repo_properties.py:209-219
- **Gate 0 (intended behavior?)**: Properties are documented as additional "metadata tags" (repo_properties.py:1-20); overwriting `status`, `severity`, `id`, `github_issue_url`, `report_id`, `app_id` is not intended. The example map deliberately avoids collision (`"appId" = "app_id_tag"`, config.example.toml:211), implying awareness but no enforcement.
- **Gate 1 (reachable?)**: `build_finding_event` called from audit_extract.py:113 (← __main__.py:1036-1047) and issues.py:104; properties resolved via __main__.py:822,1122. Production.
- **Gate 2a (attacker-controlled?)**: Values: repo admin / org custom-property editors of the *scanned* repo (gh-admin). Field names: operator config (`github_property_map`). Attacker controls value only.
- **Gate 2b (sanitization?)**: None — no reserved-key check in `_coerce_from_payload` or `build_finding_event`.
- **Gate 3 (new capability?)**: Only when the operator maps a property to a core field name (e.g. `app_id`, `status`, `severity`): the scanned repo's admin then rewrites the security team's findings records for their own repo (e.g. severity → "informational", status → "CLOSED"). Requires operator misconfiguration → Low.
- **Entry Point**: scan/verify audit findings stream
- **Data Flow**: GET /repos/{o}/{r}/properties/values (repo_properties.py:129-143) → `_coerce_from_payload` (:209-219) → `resolve` (:73-80) → `build_finding_event(repo_properties=…)` → audit.py:792-794 → JSONL append
- **Root Cause**: Dynamic keys merged last over the fixed schema without a deny-list.
- **Exploitability**: Conditional on config. Fix: reject/prefix property field names that collide with core record keys.

## CROSS-CLASS flags
- CROSS-CLASS (#28, vulnhunter-agent/agent/issues_extract.py:198-219 → _llm K3, suspected INJ — CWE-1427 prompt injection steering extraction, incl. false clean-scan receipt via empty findings, issues.py:890-902)
- CROSS-CLASS (#29, vulnhunter-agent/agent/issues_render.py:92-95 unsanitized issue title; :101 braces unescaped, suspected INJ — CWE-74/116)
- CROSS-CLASS (D6, vulnhunter-agent/agent/issues_render.py:162-164 sequential placeholder re-expansion, suspected INJ)
- CROSS-CLASS (#31, vulnhunter-agent/agent/issues_dedup.py:137-162,257-269 semantic dedup prompt injection from issue bodies, suspected INJ — CWE-1427)
- CROSS-CLASS (#29, vulnhunter-agent/agent/audit.py:138-155 non-canonical ids all collapse to `<report_id>:unknown` → colliding findings-event identity / materialized-view overwrite, suspected LOG)
- CROSS-CLASS (#15, vulnhunter-agent/agent/audit.py:327-346 audit file paths from CLI, suspected LOG/INJ — operator-controlled, likely DESIGN-INTENT)
