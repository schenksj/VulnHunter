# SG-3 (Issues stage) — LOG trace results

Class group: race conditions, cache/identity isolation, credential scope, resource exhaustion,
prototype pollution (n/a — Python), crypto, integer overflow.
Mode: READ-ONLY. Files read: issues.py, issues_extract.py, issues_render.py, issues_dedup.py,
issues_fetch.py, repo_properties.py, audit_extract.py, audit.py, _llm.py, token_client.py, _github.py,
__main__.py (issues/audit wiring 185-220, 700-730, 960-1100), templates/*.md.

## Disposition table

| # | Disposition | Detail |
|---|---|---|
| 8 `--issues-target-repo` | SAFE (LOG) / CROSS-CLASS NAV | op-cli. Credential scope: scan token is always sent to `api_base(config.github.host)` (issues.py:932-933, _github.py:24-32); URL host is discarded by `parse_owner_repo` (_github.py:43-56) so no token-to-foreign-host leak via this flag. Path segments (`..`, `%2F`) unvalidated into `{api}/repos/{owner}/{name}/...` (issues.py:241,256,336,382,424; issues_fetch.py:92) → CROSS-CLASS (NAV, issues.py:336, path-segment injection) — operator-controlled, low. |
| 15 `--audit*` flags | SAFE | op-cli. Audit files opened O_APPEND 0o600, dir 0o700 (audit.py:327-347). ULID generator not thread-safe (audit.py:62-64) but single asyncio loop — no concurrent emitters found. No race. Path choice = operator. |
| 16 `--repo-property NAME=VALUE` | DESIGN-INTENT | op-cli. Merged into findings record with `record[key]=value` (audit.py:792-794) — can overwrite core keys (`id`, `status`, `severity`) but only by the operator who owns the audit stream. |
| 28 README → extractor | CANDIDATE (LOG-1) + CROSS-CLASS INJ | Fail-open to clean-scan receipt, see VULN-LOG-1. Extractor prompt has no untrusted-data envelope (issues_extract.py:200-206, contrast issues_dedup.py:147-161) → CROSS-CLASS (INJ, issues_extract.py:209, CWE-1427). README size unbounded into prompt (resource) — README is scan-agent output; cost only → SAFE for CWE-400. |
| 29 LLM JSON fields | CANDIDATE (LOG-2, LOG-3, LOG-4) + CROSS-CLASS INJ | `vulnfix_key` collision (LOG-2); duplicate-id suppression in dedup/post (LOG-3); audit identity collapse to `:unknown` (LOG-4). Unsanitized `VULN_ID` into `<!-- vulnhunt-finding-id: {VULN_ID} -->` + sequential `str.replace` placeholder re-expansion (issues_render.py:153-164) → CROSS-CLASS (INJ, issues_render.py:159, CWE-74) — allows planting extra `<!-- vulnfix-key: X -->` markers that feed G10. Integer: `int()` on LLM-supplied `VULN-<digits>` (issues_extract.py:131,155-157; audit.py:155) raises ValueError on >4300 digits → issues stage aborts (exit 4). Gate 3: same outcome (stage failure) already reachable by making extractor emit non-JSON → eliminated (noted only). |
| 30 results filenames | SAFE | `_VULN_FILE_RE` + `int()` on filename digits (≤255 chars, below int-str limit) (issues_extract.py:141-145; audit_extract.py:53-56). Paths only relativized/rendered. Path handling out of LOG scope. |
| 31 open-issue API response | CANDIDATE (LOG-5, G10) + CROSS-CLASS INJ | Key pass trusts any labeled issue body regardless of author (LOG-5). Semantic pass: issue text steers LLM duplicate decision (bounded to chunk issue numbers, issues_dedup.py:315-332) → CROSS-CLASS (INJ, issues_dedup.py:259, CWE-1427; residual risk acknowledged in code comment at 144-146). Resource: `max_open_issues` cap (issues_fetch.py:112-117), body truncated to 4000 chars (issues_dedup.py:54,133), chunked by token budget → SAFE for CWE-400. |
| 32 vulnfix-key markers / dedup decisions | CANDIDATE (see LOG-5) | Same sink as #31 key pass. Model-emitted `issue_numbers` filtered to `int`, non-bool, in chunk (issues_dedup.py:326-332) → SAFE for fabricated numbers. Malformed LLM output (`parsed` is a list) → AttributeError at issues_dedup.py:316 → stage abort (fail-closed, DoS only; not new capability). |
| 33 repo custom properties | SAFE | Values land only under operator-configured field names (repo_properties.py:216-219); gh-admin of target repo sets them; values not length-capped but downstream is operator's audit sink. No authorization decision uses them. |
| 34 `html_url` → issue number | SAFE | Response from GitHub (trusted); `int(tail)` with ValueError→IssuePostError (issues.py:837-852). |
| D4 model fallback chain | SAFE | Fallback triggers on any LLMError incl. parse failure (_llm.py:476-551); extractor/dedup have third tier to scan model. Each tier re-parses & re-validates; non-dict extractor output raises (issues_extract.py:273-277). No security check skipped on fallback. `_extract_json_block` takes FIRST balanced object (_llm.py:221-247) — attacker-echoed JSON earlier in model output wins → folded into CROSS-CLASS INJ (#28). |
| D6 template placeholder map | CROSS-CLASS (INJ) | issues_render.py:162-164 / 254-256 sequential replace: sanitized TITLE containing `{VULN_ID}` / `{REPORT_URL}` is re-expanded with unsanitized values (html.escape does not touch `{}`). INJ class. |
| G10 dedup key pass | CANDIDATE (LOG-5) | See below. |
| K3 _llm one-shot | SAFE | `tools=[]`, `allowed_tools=[]`, `setting_sources=[]`, temp cwd (_llm.py:269-279) — no capability for injected text beyond output steering. |
| K23 audit append | SAFE | 0o600/O_APPEND; `_redact` on all strings (audit.py:350-368). Free text not length-capped for findings events (only `_truncate_freetext` on notes) — size bounded by LLM output; operator sink. |

Race-condition review: `_ensure_label` GET→POST handles concurrent-create 422 via re-GET (issues.py:266-277). Clean-scan receipt check-then-create (issues.py:678-770): two concurrent clean scans on same repo can each see no open receipt and both create — but both close immediately and next scan comments on lowest (self-heal). No security invariant (count-controlled resource) violated → SAFE. Token no-cache per request (token_client.py:90-93) → no stale-credential caching issue. Crypto: `secrets.token_hex(8)` nonce (issues_dedup.py:147), `secrets.token_bytes` ULID (audit.py:79) — SAFE; SHA-256 truncated to 64 bits for vulnfix_key is idempotency not auth — see LOG-2 for the real problem (input framing, not hash strength).

Absent-input analysis: (a) finding without `id` is silently dropped (issues_extract.py:285-287) → if all dropped, flow falls into clean-scan receipt (fail-open) → LOG-1. (b) extractor JSON missing `duplicates` key → no duplicates → all posted (fail-safe direction). (c) repo properties fetch failure → blank (metadata only, acceptable). (d) `location`/`cwe`/`root_cause` absent (`""` per schema) → constant key → LOG-2.

---

## Candidates

#### [VULN-LOG-1] Extractor failure/steering fails open into a "No Findings — no action required" closed receipt; no cross-check against on-disk finding count
- **Input**: #28 README content → extractor; #29 `id` field (absent-input)
- **Class**: CWE-636 Not Failing Securely / CWE-754 Improper Check for Unusual Conditions
- **Severity**: Medium
- **Location**: vulnhunter-agent/agent/issues.py:889-907 (`if not extracted.findings:` → `_post_clean_scan_notice`); issues_extract.py:281-288
- **Gate 0**: Clean receipt is designed for genuinely clean scans; emitting it when the report contains confirmed findings is not intended. Not design.
- **Gate 1**: `post_issues` called from __main__.py:1056 (production scan path, issues default-enabled; notify_clean_scan default-enabled per help text __main__.py:209-210). 1 prod caller.
- **Gate 2a**: README is written by the scan agent that ingests untrusted repo content; findings quote attacker code/strings. Extractor (Haiku) receives raw README with no untrusted-data envelope (issues_extract.py:200-206). Extractor output `{"findings":[]}` or findings with empty `id` are attacker-steerable and also occur non-adversarially (model error).
- **Gate 2b**: No sanity check. `count_findings_from_disk` exists (audit_extract.py:38-57) and is used for `scan_completed.findings_count` (runner.py:832) but is never compared with `len(extracted.findings)` before posting a clean receipt. Findings lacking `id` dropped with a warning only (issues_extract.py:285-287).
- **Gate 3**: New outcome: the bot posts, under the operator's identity, an issue stating "detected no exploitable vulnerabilities. No action is required" (templates/clean_scan_body.md:3) and auto-closes it (issues.py:793-800), and no finding issues/audit OPEN events are produced, while the published README still lists confirmed findings with PoCs. Steering the weaker, un-enveloped extractor is a lower bar than suppressing the finding in the scan agent's own report. LOG rule: bypass of a system invariant (reported findings ⇒ tracked issues).
- **Entry Point**: `python -m agent --mode=scan` (issues stage), also `--no-scan --issues` with downloaded report
- **Data Flow**: README.md (issues_extract.py:198) → user_msg (200-206) → `_llm.call_json_with_fallback` (209) → `parsed["findings"]` (273) → id filter drops (285-287) → `ExtractedReport(findings=[])` (290) → issues.py:889 `not extracted.findings` → `_post_clean_scan_notice` (892) → `_create_issue` + `_close_issue` (issues.py:769-800)
- **Root Cause**: Zero-findings is inferred solely from LLM extractor output with no corroboration against deterministic artifacts (poc/, exploit_tests/, README summary table).
- **Exploitability**: Requires prompt-injection text surviving into README, or ordinary extractor malfunction; single scan.

#### [VULN-LOG-2] `vulnfix_key` identity is ambiguous: unescaped `|` framing and empty-field constant key collapse distinct findings, which the key pass then suppresses
- **Input**: #29 `location`, `cwe`, `root_cause`
- **Class**: CWE-694 Use of Multiple Resources with Duplicate Identifier / cache-key collision (LOG cache-key completeness)
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/issues_extract.py:115-121; consumed at issues_dedup.py:103-115
- **Gate 0**: Key is meant to be unique per vulnerability; collisions are unintended.
- **Gate 1**: `_compute_vulnfix_key` ← `_coerce_finding` ← `extract_findings` (__main__.py:1022, issues.py:885). Production.
- **Gate 2a**: All three components are LLM-extracted from attacker-influenced README; schema instructs `""` when undeterminable (issues_extract.py:83-84).
- **Gate 2b**: None. `f"{location}|{cwe}|{root_cause}"` — `|` not escaped (location `a|CWE-89` + cwe `` ≡ location `a` + cwe `CWE-89|`...). When all three are empty every such finding across every scan hashes to the constant `sha256("||")[:16]`. Key excludes title/entry_point/data_flow, so two different sinks with same location string + CWE + boilerplate root_cause collide.
- **Gate 3**: Once any open labeled issue carries the colliding key, every later distinct finding with that key is skipped as "duplicate via key" (issues.py:942-957) and never filed; semantic pass is also bypassed for it (issues_dedup.py:362). Outcome: real finding silently not tracked. Weak attacker leverage (must steer LLM text) — Low.
- **Entry Point**: scan → issues stage
- **Data Flow**: README → extractor JSON → `_coerce_finding` (issues_extract.py:159-161,178) → `_compute_vulnfix_key` (120) → `render_body` IDEMPOTENCY_KEY (issues_render.py:158) on issue N; later scan: `_key_pass` (issues_dedup.py:108-114) → `duplicate_map` (issues.py:927-929) → skip (942-957)
- **Root Cause**: Identity key built from free-text LLM fields with non-injective concatenation and no non-empty requirement.
- **Exploitability**: Mostly accidental; adversarial use requires precise text steering.

#### [VULN-LOG-3] Dedup/post decisions keyed on LLM-emitted `finding.id` — duplicate ids make a new finding inherit another finding's "duplicate" verdict
- **Input**: #29 `id`
- **Class**: CWE-694 Duplicate Identifier
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/issues_dedup.py:114,362,375; issues.py:927-929,942
- **Gate 0**: Unintended.
- **Gate 1**: `dedup` ← `post_issues` (issues.py:919). Production.
- **Gate 2a**: `id` is LLM output steerable via README; no uniqueness check in `extract_findings` (issues_extract.py:281-288).
- **Gate 2b**: None — `matches[f.id]`, `remaining = [f ... if f.id not in matches]`, `duplicate_map = {d.finding_id: d}` all key on the string id.
- **Gate 3**: A genuinely new finding sharing an id with a key-matched duplicate is skipped and excluded from semantic review — distinct vulnerability never filed. Attacker who can steer README could arguably omit the finding outright (comparable outcome) → likely Code Smell unless Phase 2b shows the id-duplication path is reachable by a weaker steering primitive than omission.
- **Data Flow**: extractor JSON id → Finding.id (issues_extract.py:151,163) → `_key_pass` matches[f.id] (issues_dedup.py:114) → `dedup` remaining filter (362) → issues.py:927 duplicate_map → 942 skip
- **Root Cause**: No uniqueness enforcement / non-unique map key.
- **Exploitability**: Low.

#### [VULN-LOG-4] Audit findings-stream identity collapses: any non-`VULN-\d+` id → `<report>:unknown`; `VULN-1`/`VULN-001`/`VULN-0001` normalize to one id
- **Input**: #29 `id`
- **Class**: CWE-694 Duplicate Identifier (audit integrity)
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/audit.py:138-155 (`finding_id_for`), used by audit_extract.py:117 and issues.py:89
- **Gate 0**: Docstring says intent is schema validity; merging distinct findings is a side effect, not intent.
- **Gate 1**: `build_finding_events` ← __main__.py:1037 (scan, `--audit`); `_emit_finding_opened` ← issues.py:981. Production when audit enabled.
- **Gate 2a**: LLM `id`; extractor accepts any truthy id (issues_extract.py:285) including `vuln-001`, `VULN-001a`, `SG3-LOG-1`, and `_coerce_finding` uses case-insensitive match (155) while `_VULN_ID_RE` is case-sensitive anchored (audit.py:699).
- **Gate 2b**: None — coercion to `unknown` is by design of the helper but merges records.
- **Gate 3**: Downstream materialized views keyed on `id` (per docstring audit.py:146-148) retain one record per collided id → confirmed findings disappear from the audit/findings system of record while `scan_completed.findings_count` (disk-based) disagrees. Audit-trail manipulation is listed as High impact category but attacker leverage is indirect (LLM steering) and the published README remains → Low.
- **Data Flow**: extractor id → Finding.id → `finding_id_for(report_id, finding.id)` (audit_extract.py:117) → `build_finding_event` `"id": finding_id` (audit.py:~775) → `emit_finding` JSONL (__main__.py:1047-1048)
- **Root Cause**: Lossy identity normalization without uniqueness guarantee.

#### [VULN-LOG-5] (G10) Dedup key pass accepts `vulnfix-key` markers from any open labeled issue body regardless of author — hidden HTML-comment marker suppresses future findings
- **Input**: #31/#32 open-issue `body` (gh-user author of a labeled issue; bot-posted issues via CROSS-CLASS INJ `VULN_ID`)
- **Class**: CWE-345 Insufficient Verification of Data Authenticity
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/issues_dedup.py:40,99-115; issues_fetch.py:170-183 (author `user.login` discarded)
- **Gate 0**: Key pass intends to match issues *this stage posted* (docstring issues_dedup.py:5-8: "every issue body posted by this stage carries…"); accepting keys from arbitrary authors is not intended.
- **Gate 1**: `_key_pass` ← `dedup` ← `post_issues` (issues.py:919). Production.
- **Gate 2a**: Issue bodies are authored by any GitHub user; an issue author can edit their own body at any time. Pool requires the `dedup_label` (default `vulnhunter`, config.py:666-667) — needs triage to apply, or an issue template that auto-applies it (not in this codebase). Alternatively, attacker-steered `VULN_ID` in a bot-posted issue plants an extra marker (issues_render.py:159, template line `<!-- vulnhunt-finding-id: {VULN_ID} -->`).
- **Gate 2b**: None: no author check (bot identity), no check that only one marker exists, regex `[0-9a-f]+` any length (verify_extract.py:78 uses strict `{16}` — inconsistent), HTML comment invisible when rendered.
- **Gate 3**: Attacker who knows a key (keys are visible in the raw body of any prior bot issue, incl. closed ones, and are stable per the design claim) can pre-register it in a labeled open issue; the scanner then silently skips filing the matching finding (e.g., a regression of a previously fixed vuln). Requires label + key predictability → Low.
- **Data Flow**: GitHub issue body (issues_fetch.py:180) → `OpenIssue.body` → `_extract_keys` (issues_dedup.py:99-100) → `by_key` (108-110) → `matches` (113-114) → issues.py:927-957 skip
- **Root Cause**: Idempotency marker is trusted as authoritative without binding it to the bot's own authorship.

---

## CROSS-CLASS summary
- CROSS-CLASS (#28, issues_extract.py:209, INJ — CWE-1427 extractor prompt injection, no data envelope; first-JSON-block selection _llm.py:221)
- CROSS-CLASS (#29/D6, issues_render.py:159 & 162-164, INJ — unsanitized VULN_ID in HTML comment + sequential placeholder re-expansion; render_title unsanitized issues_render.py:92-95)
- CROSS-CLASS (#31, issues_dedup.py:259, INJ — semantic dedup steering, residual acknowledged)
- CROSS-CLASS (#8, issues.py:336 / issues_fetch.py:92 / repo_properties.py:129, NAV — owner/name path segments unvalidated; operator-controlled)
