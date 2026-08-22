# SG-3 INJ Trace Results (issues + audit stage)

Agent: INJ trace agent, partition SG-3. Inputs: #10-12, 19, 20, 24, 31-34, 37.
File scope: `vulnhunter-agent/agent/{issues,issues_extract,issues_fetch,issues_dedup,issues_render,audit_extract,repo_properties}.py` (+ shared nodes `_github.py`, `config.py`, `auth.py`, `token_client.py`, `_llm.py`, `audit.py`, `__main__.py` for assigned input origins).

## Disposition Summary

| # | Input | Disposition |
|---|---|---|
| 10 | `--issues/--no-issues` | SAFE (boolean stage toggle) |
| 11 | `--issues-target-repo` | SAFE (local-trust CLI; feature parameter) |
| 12 | `--notify-clean-scan` | SAFE (boolean feature toggle) |
| 19 | audit CLI flags | SAFE (local-trust; JSON-serialized fields / local file paths) |
| 20 | `--repo-property NAME=VALUE` | SAFE (local-trust; JSON-serialized audit fields) |
| 24 | TOML config `raw` → AgentConfig | SAFE (operator config; URL metachars quoted/encoded at sinks) |
| 31 | `Link: rel="next"` pagination URLs | SAFE (not attacker-controllable in threat model) |
| 32 | open-issue bodies/titles/labels | DESIGN-INTENT (LLM dedup prompt, documented bounded residual) + CROSS-CLASS (LOG) |
| 33 | repo custom-property values + `properties_url` | SAFE for INJ + CROSS-CLASS (LOG) |
| 34 | preflight response body/headers | NO-MATCH for INJ + CROSS-CLASS (LOG) |
| 37 | findings JSON (ids, titles, severity, paths, exploit text) | CANDIDATE ×2 (issue-body injection) + DESIGN-INTENT (dedup prompt) + CROSS-CLASS (LOG) |

---

## Candidates

### [VULN-001] Unsanitized `Finding.id` breaks out of HTML-comment marker → arbitrary markdown injection in posted GitHub issue body
- **Input**: #37 — findings JSON from `extract_findings` (LLM output over scanned-repo-derived README; 2nd-order attacker-influenced per partition threat model profile (c))
- **Class**: CWE-79 (markdown/HTML injection in security-issue body, stored, posted under operator identity)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues_render.py:159` (`"VULN_ID": f.id`, explicitly NOT sanitized) rendered into `vulnhunter-agent/agent/templates/issue_body.md` footer line `<!-- vulnhunt-finding-id: {VULN_ID} -->`; POSTed at `vulnhunter-agent/agent/issues.py:335-337` (`_create_issue` → `POST /repos/{o}/{r}/issues`)
- **Gate 0 (intended behavior?)**: No. The sibling Finding fields ARE sanitized (`issues_render.py:104-118`, "Neutralize attacker-influenced Finding text ... (CWE-79)"), proving the design intent is that Finding text must not carry active markdown into the issue body. `VULN_ID` is excluded only "so the footer markers stay exact" — an injection channel, not a feature.
- **Gate 1 (reachable?)**: Production path confirmed: `__main__.py:1056` → `post_issues` (issues stage enabled by default) → `issues.py:960-965` → `render_body` → `_create_issue`. Single production call site for `render_body` (issues.py:961).
- **Gate 2a (attacker-controlled?)**: `id` is `str(raw.get("id", "")).strip()` from the extractor LLM's JSON (`issues_extract.py:151-157`) with **no format validation** (only non-empty check at `issues_extract.py:285-287`). The extractor reads `results_dir/README.md` (`issues_extract.py:198`), whose content is derived from the scanned repo — the 2nd-order attacker-influence premise the partition establishes for #37. A crafted repo can steer the LLM to emit a malicious `id` string.
- **Gate 2b (sanitization?)**: None on this field. Empirically verified: a sanitized field escapes the same payload (`VULN-001 --> [click](https://evil.com)` → `VULN-001 --&gt; \[click\](https://evil.com)`), but `VULN_ID` is inserted raw, so `id = "VULN-001 --> [click](https://evil.com) <!--"` renders the footer line as `<!-- vulnhunt-finding-id: VULN-001 --> [click](https://evil.com) <!-- -->` — the comment closes early and arbitrary markdown is injected. Contrast: the audit stream validates this exact field against `_VULN_ID_RE = ^VULN-\d+$` precisely to defend against "a hostile or LLM-malformed source" (`audit.py:699`, `audit.py:149-155`, `audit.py:762`) — the issues renderer has no equivalent.
- **Gate 3 (new capability?)**: The 2nd-order attacker's baseline is bounded field text (sanitized to literal words inside table cells). Via the breakout they inject **arbitrary markdown** — clickable links, images (tracking pixels), `@mentions`, headings, fake sections — into a "Security Finding" issue posted under the operator's scan-token identity (credible phishing/spoofing surface for repo maintainers), and corrupt the machine-readable markers consumed by cross-scan dedup/verify tooling. GitHub's own HTML allowlist bounds this below script execution, hence Medium not High.
- **Entry Point**: `python -m agent --mode=scan <repo>` with issues stage enabled (default).
- **Data Flow**: scanned repo content → scan README (`results_dir/README.md`) → `issues_extract.extract_findings` LLM JSON (`issues_extract.py:209-219`) → `raw["id"]` unvalidated (`issues_extract.py:151`) → `Finding.id` → `post_issues` (`issues.py:942`) → `render_body` fields `VULN_ID` raw (`issues_render.py:159`) → template replace into `<!-- vulnhunt-finding-id: ... -->` (`issues_render.py:162-164`) → `httpx POST json={"body": body}` (`issues.py:335-337`) → GitHub renders issue body.
- **Root Cause**: `Finding.id` is rendered unescaped into an HTML-comment marker while every adjacent attacker-influenced field is sanitized; nothing constrains `id` to the `VULN-\d+` shape the marker format assumes.
- **Exploitability**: High mechanism / bounded impact. Craft a scanned repo whose content steers the extractor to emit `id` containing `-->`; the marker closes and the remainder of the string renders as live markdown in the posted issue. One-shot, no user interaction needed for posting; victim interaction needed for link-click impact.

### [VULN-002] `_sanitize_for_issue_body` does not neutralize structural characters for the GitHub-markdown sink (newline/table breakout, autolinks, mentions, references)
- **Input**: #37 — Finding text fields (title, location, root_cause, data_flow, exploit_description, exploit_impact, fix_strategy, severity_rationale)
- **Class**: CWE-79 (markdown content injection, sanitizer-sink mismatch)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/issues_render.py:104-118` (sanitizer) rendered into table cells / paragraphs of `vulnhunter-agent/agent/templates/issue_body.md` (LOCATION/ROOT_CAUSE/DATA_FLOW etc. at template rows 6-13; EXPLOIT_DESCRIPTION as standalone paragraph); posted at `vulnhunter-agent/agent/issues.py:335-337`.
- **Gate 0 (intended behavior?)**: No — the sanitizer exists precisely to make these fields render as literal text; characters that change rendering structure defeat that intent.
- **Gate 1 (reachable?)**: Same production path as VULN-001 (every posted finding issue).
- **Gate 2a (attacker-controlled?)**: Yes (2nd-order, same as VULN-001).
- **Gate 2b (sanitization?)**: Sanitizer exists but is incomplete for the sink context. Empirically verified (runnable): `html.escape(s, quote=False)` escapes `& < >`; backslash-escaping covers `` \ ` [ ] ``. Verified pass-throughs: `"\n| **Status** | Fixed: not a real vuln |\n"` (newline + `|` survive → injects forged table rows / breaks out of the field cell); `"see https://evil.com and @admin #123"` (bare URL → GFM autolink = clickable attacker link; `@admin` → mention notification under operator identity; `#123` → cross-reference). Sanitizer-sink mismatch per shared rules → CANDIDATE, not SAFE.
- **Gate 3 (new capability?)**: Structure spoofing inside a trusted security issue (fake "Status: Fixed" rows, appended sections), clickable attacker-controlled URLs, and mention notifications — beyond the literal-field rendering the sanitizer is documented to enforce.
- **Entry Point**: same as VULN-001.
- **Data Flow**: extractor LLM JSON fields → `_coerce_finding` (`issues_extract.py:162-175`) → `render_body` fields via `_sanitize_for_issue_body` (`issues_render.py:136-151`) → template replace (`issues_render.py:162-164`) → POST body (`issues.py:335-337`) → GitHub markdown rendering.
- **Root Cause**: The sanitizer covers HTML metacharacters and markdown link/code metacharacters but not line breaks, `|` (table rows), `@`/`#` (GFM extensions) or bare-URL autolinking.
- **Exploitability**: Trivial to trigger (embed newline + `|` row in any finding field via the 2nd-order channel); impact bounded to content spoofing/link injection because GitHub strips raw HTML.
- **Related vector (same family, separate code point — fix differs)**: `_github_anchor` (`issues_render.py:60-65`) keeps whitespace other than spaces (only `" "`→`"-"`), so a title containing `\n` leaks a newline into the `REPORT_URL` fragment built at `issues_render.py:132-133` — structure breakout with word-char-only payloads. Weaker than the main vector; recommend fixing alongside (strip all whitespace, not just spaces).
- **Note**: `render_title` (`issues_render.py:92-95`) inserts `f.title` raw into the issue **title**; GitHub renders issue titles as plain text (no markdown/HTML), so this is not currently exploitable beyond raw text display — no separate candidate recorded.

---

## Per-Input Dispositions (detail)

### #10 `--issues/--no-issues` (agent/__main__.py:181/189) — SAFE
Boolean tristate resolved in `_resolve_modes` (`__main__.py:447-451`); gates stage execution only. No value flows to any sink. Absent → falls back to `config.issues.enabled` (fail-closed default: enabled). No INJ sink.

### #11 `--issues-target-repo` (agent/__main__.py:196) — SAFE
Flows to `target_repo_url` (`__main__.py:1052-1054`) → `parse_owner_repo` (`_github.py:35-56`, takes first two non-empty path segments) → owner/name used as path segments in GitHub API URLs (`issues.py:241,256,336,382,424`; `issues_fetch.py:92`). Trust level: local CLI user (full trust per threat model — Gate 0: choosing the repo to file against is the feature). Not attacker-controlled → SAFE.

### #12 `--notify-clean-scan` (agent/__main__.py:202/211) — SAFE
Boolean → `config.issues.notify_clean_scan` (`__main__.py:695-701`) → gates the clean-scan receipt branch (`issues.py:892-907`). No value reaches a sink. Clean-scan receipt body fields are all local-trust (repo slug, app_id, timestamps, report_url from config/CLI, commit sha from git).

### #19 audit CLI flags (agent/__main__.py:302-353) — SAFE
- `--audit/--no-audit`, `--audit-stdout`: booleans.
- `--audit-events-path` / `--audit-findings-path`: local file paths → `AuditPaths.from_config` (`audit.py:176-180`, expanduser+resolve) → append-only JSONL opened 0o600 (`audit.py:325-348`). Operator-chosen local write location is the feature (Gate 0).
- `--app-id` / `--audit-actor`: strings → audit record fields, serialized via `json.dumps` (`audit.py:350-353`) — no injection context.
Local trust + JSON serialization → SAFE.

### #20 `--repo-property NAME=VALUE` (agent/__main__.py:363) — SAFE
Parsed in `_cli_repo_properties` (`__main__.py:704-724`); values merged in `repo_properties.resolve` (`repo_properties.py:61-80`); consumed only as `repo_properties=props.values` → `audit.build_finding_event` (`audit.py:792-794`) → JSONL via `json.dumps`. Record **keys** are operator-chosen (CLI name or `github_property_map` value from config); remote GitHub responses supply values only (see #33). Local trust + JSON serialization → SAFE.

### #24 TOML config `raw` → AgentConfig (agent/config.py:412-530) — SAFE
Operator-controlled config (threat model: local full trust). In-scope INJ sinks fed by config:
- `[issues].labels` → label name into URL **path** — properly `quote(label, safe="")` at `issues.py:240` (percent-encodes `/ ? & # %`; note `.` survives quoting, so a literal `..` label is dot-segment material, but it is operator-config and yields at worst a wrong API call).
- `dedup_label` / `clean_scan_label` → httpx `params=` (`issues_fetch.py:93-98`) — encoded by httpx.
- `[github].host` → `api_base` (`_github.py:24-32`) — operator-chosen GHE host is the feature.
- `[audit]` paths → local JSONL writes; `[repo_properties].github_property_map` → record keys.
All feature parameters, all local trust → SAFE (Gate 0).

### #31 `Link: rel="next"` pagination URLs — SAFE
- `issues_fetch.py:99`: the response object is consumed only via `resp.json()` (`issues_fetch.py:100`); the **Link header is never read** in the issues-fetch path (page-counter pagination, `issues_fetch.py:92-120`). Input does not reach any sink here.
- `_github_verify.py:311-329, 384-395` (`_next_link` → next_url followed at `_github_verify.py:291` and `:353` via an authenticated `httpx.AsyncClient` from `make_client(token, ...)` at `_github_verify.py:591-599`): the URL extracted from the `Link` header is a GET target carrying the GitHub token in `Authorization`. **Gate 2a fails**: an issue/label author cannot control response headers — the `Link` header is synthesized by the TLS-authenticated API host from the request URL (whose owner/repo/name components are local-trust). MITM is blocked by `verify=True` default (`auth.py:53-58 resolve_verify`; only an operator-configured CA-bundle path changes it). **Gate 3 fails**: the API host that could forge the header is the same host the token is already sent to on every request. Following server pagination is the designed REST pattern (Gate 0). Not attacker-controlled within the threat model → SAFE.

### #32 open-issue bodies/titles/labels (issues_fetch.py:100-117, 170-183) — DESIGN-INTENT (+ CROSS-CLASS LOG)
Flows (all consumers exhausted):
1. `_key_pass` regex over bodies (`issues_dedup.py:99-115`) — anchored `_KEY_RE`, data-only, no sink. Key forgery requires triage-level write to place labeled issues, and the same credential already allows closing/deleting the bot's posted issues (same suppression outcome) → no new capability.
2. `_summarize_issue` → dedup LLM user message (`issues_dedup.py:129-162`) → `call_json_with_fallback` (`issues_dedup.py:259`). This is prompt injection (CWE-1427) into the dedup model — **DESIGN-INTENT with documented, bounded residual**: nonce-delimited `<untrusted-data>` envelope (`issues_dedup.py:147-162`), system-prompt data-only instruction, and an output allow-list filtering model responses to chunk-present issue numbers (`issues_dedup.py:315-332`). The code itself documents the residual as VULN-009/CWE-1427 ("residual steering is bounded to chunk-present issue numbers"). Residual capability (suppression of a finding's issue by an attacker with issue-write on the target repo) is achievable with the same credential by closing/deleting the posted issue — Gate 3 eliminates escalation.
3. `target.number` (int-coerced) → URL path (`issues.py:424`) — type-constrained, safe. `target.html_url` → logs/audit/stdout only.
4. `logger.info` / `print_summary` — **CROSS-CLASS (LOG)**: issue titles/html_url at `issues.py:952-957, 747-751`; `issues_fetch.py:122-128`.
No INJ-class sink reached by #32 beyond the documented-and-mitigated LLM envelope.

### #33 repo custom-property values + `properties_url` (repo_properties.py:143, 213-219) — SAFE for INJ (+ CROSS-CLASS LOG)
`fetch_from_github` → `_coerce_from_payload` (`repo_properties.py:195-220`) → `RepoProperties.values` (remote values under operator-configured field names). Consumers: `audit.build_finding_event(..., repo_properties=props.values)` (`issues.py:128`, `__main__.py:1045`) → JSONL via `json.dumps` (safe serialization; control chars escaped inside JSON strings, one record per line — no JSONL line injection); `logging.info("Resolved repo properties: %s")` (`__main__.py:825-828`). Record keys come only from CLI/config — remote responses cannot select keys, so no record-field override (e.g. overwriting `severity`) is reachable. `properties_url`: **never read anywhere in the codebase** (grep across `vulnhunter-agent/` — zero usages); that component flows nowhere. No INJ sink → SAFE; flag the `logging.info` line and audit JSONL content to **CROSS-CLASS (LOG)** for their adjudication.

### #34 preflight response body/headers (__main__.py:577-606) — NO-MATCH for INJ (+ CROSS-CLASS LOG)
`resp.text` is used only for the boolean PAT-classification check `_is_pat_on_app_endpoint` (`__main__.py:602-606` — marker substring match, no sink) and for the diagnostic error string `_format_preflight_failure` (`__main__.py:620-649`: `resp.text[:500]` + diagnostic header values interpolated into `PreflightError`), which surfaces via `logging.exception("Run failed: %s", exc)` (`__main__.py:1314`). No URL construction, no HTML/markdown, no command/file sink. **CROSS-CLASS (LOG)**: sink `__main__.py:620-649` → `__main__.py:1314` (remote response body/headers into log output). Note: `_is_pat_on_app_endpoint` fail-closed semantics verified — a missing marker makes 401/403 raise (deny).

### #37 findings JSON (issues_extract.py:273-285, 151-177) — CANDIDATE ×2 + DESIGN-INTENT + CROSS-CLASS
All consumers exhausted:
1. GitHub issue body/title POST → **VULN-001** and **VULN-002** above (the only INJ-class sinks reached).
2. Dedup LLM prompt (`_summarize_finding` at `issues_dedup.py:118-126`) → same nonce-envelope/mitigation/residual treatment as #32 → DESIGN-INTENT (documented VULN-009 residual, output allow-list bounded).
3. Audit findings events (`audit_extract.py:60-144` → `audit.build_finding_event`) → JSONL via `json.dumps`; `vuln_id` format-validated by `_VULN_ID_RE` (`audit.py:149-155, 762`) — safe.
4. `scan_manifest.json` via `write_manifest` (`manifest.py:49-105`) — JSON serialization + jsonschema validation, atomic local write — safe.
5. `poc_path`/`exploit_test_path` — from filesystem enumeration (`issues_extract.py:134-146`), not the LLM; consumed only by `relativize` → audit/manifest JSON. No file operation performed on them in this stage.
6. Logs/stdout — **CROSS-CLASS (LOG)**: `logger.info("Posted %s → %s", ...)` (`issues.py:980`), `print_summary` (`issues.py:1006-1051`), `FailedIssue(error=...)` carrying `resp.text[:300]` from GitHub error responses (`issues.py:346, 358`) → stdout at `issues.py:1043`.

---

## Absent-Input Analysis (mandatory)

Checked every input gating a security-relevant block:
- #19 `--audit` absent → config default enabled (audit stays ON) — fail closed.
- #10/#12 absent → config defaults (stages enabled) — feature toggles, not security checks.
- #34 preflight: transport error → `PreflightError` (`__main__.py:578-582`); 401/403 without PAT marker → raise (`__main__.py:583-584`); missing token → raise (`__main__.py:565-569`). Fail closed; no `if (cookie) {validate()}` pattern.
- #31 Link header absent → pagination loop terminates (`_github_verify.py:290` `while url`, `issues_fetch.py:118-120` `if not batch: break`).
- `get_github_token` empty → `IssuesStageError`/skip (`issues.py:290-293, 618-624`; `issues_fetch.py:67-71`; `repo_properties.py:118-126`).
- Boolean-gate trap check: no presence-check blocks extract-and-store patterns on these inputs.
**No Conditional Validation Bypass findings.** No multi-auth endpoints (local CLI tool) — authentication branch enumeration N/A.

## Cross-Class Flags (for other agents)

| Input | Sink | Class |
|---|---|---|
| #32 | `issues.py:952-957` logger.info with finding/issue ids+numbers; `issues.py:1014-1043` print_summary (titles, URLs) | LOG |
| #34 | `__main__.py:620-649` → `__main__.py:1314` logging.exception with remote body/headers | LOG |
| #33 | `__main__.py:825-828` logging.info with resolved property values; audit JSONL content | LOG |
| #37 | `issues.py:980, 1043` logger/print with finding ids, titles, GitHub error-body excerpts (`issues.py:346,358`) | LOG |

No NAV-class (authz/IDOR) sinks observed for these inputs: all GitHub operations are gated on the `scan` token with no per-resource ownership model applicable (single-tenant CLI). CWE-915/CWE-639 not triggered (no request-body DTOs / resource-ID authorization flows in this stage).
