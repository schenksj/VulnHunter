# SG-3 Issues stage — INJ trace results

Scope: vulnhunter-agent/agent/{issues,issues_extract,issues_render,issues_dedup,issues_fetch,repo_properties,audit_extract,audit,_github}.py + templates/*.md. READ-ONLY, no code executed. eval_rep/ and foreign results dirs not touched.

## Dispositions

| # | Input | Disposition | Notes |
|---|---|---|---|
| 8 | `--issues-target-repo` (op-cli) | SAFE (Gate 2a) | → parse_owner_repo (_github.py:35-56) → URL path at issues.py:241,256,268,336,382,424; issues_fetch.py:92. parse_owner_repo does not reject `..`/`%2F`/`?` (SSH form keeps `?`), so path-segment injection into GitHub API URLs is mechanically possible, but the value is operator CLI (threat model: attacker does not control). No INJ finding; noted for any automation that wraps the CLI. |
| 15 | `--audit*`, `--audit-events-path`, `--audit-findings-path`, `--app-id`, `--audit-actor` | DESIGN-INTENT | Paths → AuditPaths.from_config (audit.py:176-180) → _open_append (audit.py:327-347, 0o600, mkdir parents). Operator picks where the audit files go by design. app_id/actor → JSON-serialized (json.dumps), redacted; no injection. |
| 16 | `--repo-property NAME=VALUE` | DESIGN-INTENT | __main__.py:704-724 → repo_properties.resolve → audit.build_finding_event (audit.py:792-794) `record[key]=value` — NAME can overwrite reserved record keys (`id`, `severity`, `status`), but the operator sets it. JSON-encoded, so no injection. |
| 28 | Results README content → extractor LLM | NO-MATCH | Goes into the K3 prompt (_llm tools=[]) only; no INJ sink. Its influence flows on as #29. CROSS-CLASS (LOG) for prompt-injection steering of the extractor (CWE-1427): issues_extract.py:200-206 wraps the README without a nonce envelope, unlike dedup. |
| 29 | Extractor JSON fields | **CANDIDATE** ×2 | VULN-SG3-INJ-001 (raw `id` → issue body), VULN-SG3-INJ-002 (sanitizer scope gap on 11 fields + `render_title`). Audit/findings stream: json.dumps + redact + `finding_id_for` regex (audit.py:138-155, 682-708) → SAFE for that sink. |
| 30 | poc/ and exploit_tests/ filenames | SAFE | issues_extract.py:134-146 regex → `str(f)`; only reaches audit JSON via relativize (audit_extract.py:147-159), and json.dumps escapes it. Not placed in the issue body. |
| 31 | Open issues title/body/labels (GitHub) | NO-MATCH (INJ) / CROSS-CLASS | Only reaches the dedup LLM prompt (issues_dedup.py:137-162, nonce envelope) and the key regex. No INJ sink. CROSS-CLASS (NAV/LOG, issues_dedup.py:99-115 and 316-334): anyone who can put an issue under the `vulnhunter` label can suppress new findings, through a forged key marker or semantic steering (CWE-345/1427). |
| 32 | `vulnfix-key` markers + LLM dedup decisions | CROSS-CLASS (NAV/LOG) | issues_dedup.py:40 `[0-9a-f]+` accepts any length. A match makes issues.py:942-958 skip the post. This is suppression of findings, not injection. VULN-SG3-INJ-001 amplifies it: an attacker-influenced finding can plant arbitrary raw markers in a bot-authored, `vulnhunter`-labeled issue. |
| 33 | GitHub custom property values | SAFE (INJ) / DESIGN-INTENT | repo_properties.py:195-235 → record[field]=value (audit.py:792-794). The operator config chooses the field names and the repo admin chooses the values. JSON-encoded, so no injection. |
| 34 | `html_url` from GitHub response | SAFE | issues.py:838-853 `int()` parse. Trusted origin (GitHub API). |
| D4 | Model fallback chain | NO-MATCH | Selects the model only. No INJ sink. |
| D6 | Sequential `{KEY}` placeholder replace | **CANDIDATE (amplifier, folded into VULN-SG3-INJ-001)** | issues_render.py:162-164. Sanitized fields keep `{`/`}`, so a TITLE/ROOT_CAUSE value of `{VULN_ID}` is later replaced with the raw, unescaped `f.id`. That puts attacker HTML at line 1 of the body, before all three machine markers. The clean-scan map (issues_render.py:242-256) holds only operator/config values: SAFE. |
| G10 | Dedup key pass | CROSS-CLASS (NAV/LOG) | See #31/#32. |
| K14 extra | `RESULTS_DIR_NAME`, `REPORT_URL`, `SCAN_DATE`, `REPORT_ACCESS_MESSAGE` | SAFE | results_dir.name comes from the runner timestamp. REPORT_URL is built from config, the operator repo URL and the commit. The anchor goes through `_github_anchor` (strips everything outside `[\w\s-]`). |
| K15 | Clean-scan receipt body/comment | SAFE | All CleanScanContext values come from config, the results dir name, skill_version or the clock. report_url parens are encoded. |
| K16 | Label ensure | SAFE | `quote(label, safe="")` at issues.py:240. Labels come from config. |

Absent-input analysis: no auth gates in this partition (outbound-only CLI). If `id` is absent, extract skips the finding (issues_extract.py:285-287). If `vulnfix_key` is empty, the key pass is skipped (issues_dedup.py:113). Fails closed.

---

#### [VULN-SG3-INJ-001] Unsanitized extractor `id` in the issue body lets attackers inject raw HTML/markdown and forge machine markers (second-order into verify / vulnhunter-fix)
- **Input**: #29 (`id` field of extractor JSON) + D6 (sequential placeholder substitution)
- **Class**: CWE-74 (Injection into downstream markup) / CWE-79 (third-party markup injection in a bot-authored GitHub issue)
- **Severity**: Medium (proposed). The attacker is unauthenticated (the author of the scanned repo) and forges markers consumed by the fix/verify pipelines. It could rise to High if Phase 2b shows the vulnhunter-fix path accepts `../` from the forged results-dir marker (issue_intake.py:40-42 `[^\s<>]+`).
- **Location**: vulnhunter-agent/agent/issues_render.py:159 (`"VULN_ID": f.id`) with the substitution loop at :162-164; template templates/issue_body.md:1,41
- **Gate 0**: Not intended. The code explicitly sanitizes the other finding fields for CWE-79 (issues_render.py:104-118, 135-152). `VULN_ID` is exempt only "so the footer markers stay exact", which assumes it is a machine value of the form `VULN-NNN`. Nothing enforces that shape.
- **Gate 1**: Reachable. render_body is called from issues.py:961 (post_issues). post_issues is called from __main__ (scan path) and from the verify path. It is production code, on by default (issues enabled).
- **Gate 2a**: Attacker-controlled. `id` is LLM output (issues_extract.py:151 `fid = str(raw.get("id","")).strip()`, no regex) extracted from the results README. The scan agent writes that README while processing untrusted repo content (TB2/TB5). A malicious repo can steer the scan agent or the extractor to emit an id such as `VULN-001 --><img src=https://evil/x>\n@org/security-team\n<!-- vulnhunt-results-dir: other_VULNHUNT_RESULTS_x -->\n<!--`. The only check is truthiness (issues_extract.py:285). `_canonical_vuln_id` is used only for the file lookup and leaves `fid` unchanged.
- **Gate 2b**: None on this field. `_sanitize_for_issue_body` is deliberately not applied. D6 makes it worse: the sanitized fields keep `{` and `}`, so a TITLE of `{VULN_ID}` (substituted before VULN_ID in dict order, issues_render.py:136 vs :159) becomes a placeholder that the later iteration fills with the raw id. That puts raw HTML on line 1 of the body (template line 1 `## Security Finding: {CWE} — {TITLE}`), before the `vulnfix-key` marker too.
- **Gate 3**: New capability. The attacker gets (1) arbitrary GitHub-sanitized HTML/markdown (tracking images, links, @team mentions that notify) in an issue posted under the operator's bot identity in the target repo, and (2) forged `vulnfix-key`, `vulnhunt-finding-id` and `vulnhunt-results-dir` markers that appear before the legitimate ones. Both consumers use `re.search` (first match wins): vulnhunter-agent/agent/verify_extract.py:117-119 and vulnhunter-fix/scripts/issue_intake.py:65-67. So the verify stage can be pointed at another scan's results dir (verify_extract's regex bounds it to a `*_VULNHUNT_RESULTS_*` basename), and vulnhunter-fix's intake accepts any `[^\s<>]+` value, `../` included (issue_intake.py:40-42). A forged `vulnfix-key` in a `vulnhunter`-labeled open issue also feeds issues_dedup._key_pass (issues_dedup.py:99-115) and can suppress future findings with that key. Without this flaw, the repo author cannot write into bot-authored issue bodies or set their markers.
- **Entry Point**: `python -m agent --mode=scan` issues stage (and the verify-path re-post)
- **Data Flow**: untrusted repo → scan agent writes results/README.md → issues_extract.py:198 read → :200-219 LLM → :151 `fid` (no validation) → Finding.id → issues.py:961 render_body → issues_render.py:132 (anchor sanitized) / :159 raw `VULN_ID` → :162-164 `str.replace` (D6 re-substitution via `{VULN_ID}` in sanitized fields) → issues.py:967 `_create_issue` → :335-337 POST `/repos/{owner}/{name}/issues` with body
- **Root Cause**: An LLM-derived value treated as a trusted machine identifier is placed raw in the body. Single-pass sequential placeholder replacement lets earlier (sanitized) values introduce later placeholders.
- **Exploitability**: Practical. It needs the scan or extract LLM to emit a crafted id (prompt injection via repo content, the core threat actor). No privileges on the target repo are needed.
- **Fix**: validate `f.id` against `^VULN-\d{1,4}$` at issues_extract.py:151 (drop the finding or coerce it otherwise). Render the template in one pass (e.g. `re.sub(r"\{([A-Z_]+)\}", lambda m: fields.get(...), template)`) so substituted values are never re-scanned. Escape `{`/`}` in sanitized fields.

#### [VULN-SG3-INJ-002] Issue-body sanitizer leaves mentions, autolinks and table/newline breakout (and the title) unescaped
- **Input**: #29 (title, cwe, cwe_name, severity, location, root_cause, data_flow, exploit_description, exploit_impact, fix_strategy, severity_rationale)
- **Class**: CWE-116 / CWE-79 (third-party markup injection, sanitizer scope mismatch)
- **Severity**: Low. GitHub's HTML sanitizer caps the impact at spoofed content, phishing autolinks and mention/notification abuse under the bot identity.
- **Location**: vulnhunter-agent/agent/issues_render.py:101-118 (`_MD_ESCAPE_CHARS = ("\\", "`", "[", "]")` + html.escape), issues_render.py:92-95 (`render_title`, unsanitized)
- **Gate 0**: Not intended. The docstring says the function neutralizes attacker text (CWE-79).
- **Gate 1**: Same reachability as 001 (issues.py:960-961).
- **Gate 2a**: LLM-derived from an attacker-influenced README (same as 001).
- **Gate 2b**: Checked by reading the source (option a). html.escape(quote=False) handles `& < >`. The markdown escape covers only `\ \` [ ]`. Left through: `@user`/`@org/team` mentions (notifications), bare `https://` autolinks (GitHub auto-links them, so phishing links work without `[]`), `#123`/`GH-` cross-refs (backlink spam onto other issues), and `|` plus newlines inside the table cells (template lines 7-11). Those let a value close the table and inject headings or fake "Status"/"Proposed Fix" sections that look authoritative. The issue title (render_title) gets no escaping. GitHub renders titles as limited markdown, so the title impact is minimal.
- **Gate 3**: The attacker gains the ability to ping arbitrary users/teams and plant clickable phishing URLs and forged remediation guidance in bot-authored security issues, which readers trust.
- **Entry Point**: scan issues stage
- **Data Flow**: issues_extract.py:162-178 → issues_render.py:136-152 `_sanitize_for_issue_body` → :162-164 → issues.py:967 POST
- **Root Cause**: The sanitizer allow/deny set covers HTML and link syntax but not GitHub-specific active markdown (mentions, autolinks, refs) or table structure.
- **Fix**: collapse newlines and escape `|` in table fields. Neutralize `@` and `#` (e.g. zero-width joiner or backslash). Wrap long free-text fields in fenced blocks outside the table. Defang `http(s)://`.

## CROSS-CLASS flags
- CROSS-CLASS (#31/#32/G10, issues_dedup.py:99-115 & :316-334 → issues.py:942-958, suspected NAV/LOG: CWE-345 finding suppression by label-holders or through forged markers from VULN-SG3-INJ-001; semantic-dedup prompt injection CWE-1427)
- CROSS-CLASS (#28, issues_extract.py:200-219, suspected LOG: extractor prompt has no untrusted-data envelope. A README can make the extractor drop all findings, which triggers a false "clean scan" receipt at issues.py:890-902, CWE-1427/345)
- CROSS-CLASS (#16/#33, audit.py:792-794, suspected LOG: property/CLI keys can overwrite reserved findings-record fields such as `id`/`severity`/`status`. Operator-controlled keys, so low)
