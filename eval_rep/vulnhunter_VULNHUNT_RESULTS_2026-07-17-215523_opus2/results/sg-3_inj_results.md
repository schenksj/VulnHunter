# Partition SG-3 — INJ trace results

Class group: INJ (SQL, command, path, SSRF/URL, XSS, open redirect, XXE, LDAP, API query, code eval/SSTI, file upload).

## Dispositions

### A21 — OpenIssue.title/body/html_url/labels/number (untrusted public-repo issues)
**NO-MATCH (INJ)** — no INJ sink reached. Consumers traced:
- `issues_dedup._summarize_issue` (title, body[:4000]) → LLM dedup prompt. HARDENED: per-call nonce `<untrusted-data>` envelope + output allow-list (`issues_dedup.py:137-162,315-335`). Not an INJ sink (prompt-injection = CWE-1427, out of class).
- `issue.body` → `_extract_keys` regex `<!-- vulnfix-key: -->` (`issues_dedup.py:99-115`). String/regex, no INJ sink.
- `issue.number` → int-coerced at ingest (`issues_fetch.py:178` `int(raw["number"])`) → URL path `/issues/{number}` in `_close_issue`/`_post_issue_comment`. Type-constrained int → **SAFE** for URL/path injection.
- `issue.html_url` → returned in `CleanScanOutcome` / parsed via `int()` in `_issue_number_from_url` (`issues.py:838-853`). Type-constrained / logged, no INJ sink.
- owner/repo in all URLs come from `parse_owner_repo(config repo)` (trusted), not from A21.

**CROSS-CLASS (A21, `issues_dedup.py:103-115`, suspected LOG):** attacker issue author can plant a matching `<!-- vulnfix-key: <hash> -->` marker in their issue body; `_key_pass` then matches a real finding's `vulnfix_key` (SHA-256 of location|cwe|root_cause, predictable to anyone who knows the vuln) and the finding is suppressed from posting. Dedup/finding-suppression logic defect, not an injection sink.

### A28 — LLM extractor output → Finding.* (semi-trusted; LLM over attacker-influenceable README)
**CANDIDATE (A28, `issues_render.py:158` → `templates/issue_body.md:41`, CWE-79 markdown/HTML injection).**
- Sink: rendered GitHub issue body posted under operator identity.
- All attacker-influenced Finding text fields (TITLE, CWE, CWE_NAME, SEVERITY, LOCATION, ROOT_CAUSE, DATA_FLOW, EXPLOIT_*, FIX_STRATEGY, SEVERITY_RATIONALE) are run through `_sanitize_for_issue_body` (html.escape + backslash-escape `` \ ` [ ] ``) → **SAFE** (`issues_render.py:104-152`).
- **Gap:** `VULN_ID = f.id` (`issues_render.py:158`) is placed **raw** (only `.strip()`, `issues_extract.py:151`) into the footer marker `<!-- vulnhunt-finding-id: {VULN_ID} -->`. `f.id` is arbitrary LLM output; the extractor prompt (`issues_extract.py:200-206`) embeds the attacker-influenceable README with NO nonce/envelope, so a planted "finding" section can steer Haiku to emit an `id` containing `-->` + markdown/HTML, breaking out of the comment into rendered issue body.
- Gate 0: not intended (injection ≠ feature). Gate 1: reachable via `post_issues` → `render_body` (`issues.py:961`). Gate 2a: attacker-influenced via scanned-repo content → README → LLM. Gate 2b: none for VULN_ID. Gate 3: new capability — only unsanitized Finding-derived field reaching the body; enables markdown link/phishing injection (HTML tags subject to GitHub's own render sanitizer, not verifiable in-repo).
- Severity: **Medium** (semi-trusted source; requires steering the extractor LLM; posted under operator identity). IDEMPOTENCY_KEY (hex SHA) and RESULTS_DIR_NAME (server-side dir name) footer markers are non-attacker values → SAFE.
- `render_title` (`issues_render.py:92-95`) interpolates `f.cwe`/`f.title` unescaped into the issue **title** — titles are plaintext (not markdown-rendered) → SAFE.

### A29 — dedup LLM output `parsed["duplicates"]` issue numbers
**SAFE** — coerced to `int`, booleans excluded, and allow-listed to `n in chunk_numbers` (`issues_dedup.py:315-334`). Only used to skip posting a finding. No INJ sink.

### A35 — GitHub API `/user`,`/users` owner_type, login
**NO-MATCH (INJ)** — `owner_type` used only for a branch/string comparison (`publish.py:118-129`); `login` only in equality check `!= owner` (`publish.py:123`). Neither reaches an INJ sink. URLs/argv in publish are static or from config-derived `parse_owner_repo` (guard status: HARDENED static argv + host validation).

## Summary
- CANDIDATE: A28 (CWE-79, `issues_render.py:158`, Medium)
- SAFE: A21 (number/html_url paths), A29
- NO-MATCH: A21 (INJ), A35
- CROSS-CLASS: A21 → LOG (dedup key-marker finding suppression, `issues_dedup.py:103-115`)
