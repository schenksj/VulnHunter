# VULN-007: Unsanitized VULN_ID in Issue-Body HTML Comment (Content Injection)

**Severity:** Low
**CWE:** 79
**Location:** `vulnhunter-agent/agent/issues_render.py:159` + `templates/issue_body.md:41`

## Static PoC (Data Flow Trace)

Static trace. READ-ONLY mode — exploit test written but NOT executed.

1. ENTRY: The `f.id` (Finding.id) originates from `_coerce_finding`
   (`issues_extract.py:149-151`):
   ```
   fid = str(raw.get("id", "")).strip()
   ```
   `raw` is LLM-parsed JSON of a report README that the attacker
   influences via the scanned repo / published report (indirect prompt
   injection — inherently unreliable, but the defense gap is real and
   independent of injection reliability). The `re.search(r"VULN[-_](\d+)",
   fid)` at `issues_extract.py:155` is ONLY used to look up related
   files (canonical id); it does NOT validate or reject `f.id`.

2. PROPAGATION: `render_body` (`issues_render.py:121`) builds a `fields`
   dict. The 11 Finding text fields (TITLE, CWE, LOCATION, ROOT_CAUSE,
   etc.) ARE sanitized via `_sanitize_for_issue_body`
   (`issues_render.py:104-118`: `html.escape` + backslash-escape
   `` ` `` `[` `]`). But:
   -> `issues_render.py:159`: `"VULN_ID": f.id` — NOT passed through
      `_sanitize_for_issue_body`. Comment at `:153-154`:
      "NOT sanitized so the footer markers stay exact."
   -> `issues_render.py:163`: `body = body.replace("{VULN_ID}", f.id)`
      (raw substitution).

3. SINK (HTML-comment context, no `-->` escaping):
   `templates/issue_body.md:41`:
   ```
   <!-- vulnhunt-finding-id: {VULN_ID} -->
   ```
   The sanitizer applied to sibling fields deliberately omits `VULN_ID`.
   The template places `VULN_ID` inside an HTML comment context (`<!-- …
   -->`) but does not escape `-->`. If `f.id` contains `-->`, the
   comment closes early and subsequent content renders as
   markdown/HTML in the GitHub issue body.

4. PAYLOAD: An attacker-influenceable LLM response returns:
   ```
   "id": "VULN-001 --><img src=x onerror=alert(1)><!--"
   ```
   (or a phishing-link variant:
   `VULN-001 -->[Click here](https://attacker/phish)<!--`).
   Substituted into the template:
   ```
   <!-- vulnhunt-finding-id: VULN-001 --><img src=x onerror=alert(1)><!-- -->
   ```
   The `-->` closes the comment at `VULN-001`; the rest renders as
   active content in the issue body posted under the operator's
   identity.

5. IMPACT: GitHub's HTML pipeline strips `<script>`, `onerror`,
   `javascript:` URLs, event handlers — so the breakout is content
   injection (misleading guidance, phishing links rendered as the
   operator), NOT script execution. Authenticated-by-proxy (operator
   posts the issue); attacker influences via the scanned repo /
   published report. Low severity (correct).

## Co-parameter gap check

At the issue-POST endpoint, every user-controlled field has a
disposition: `VULN_ID` (exploited, unsanitized), 11 sanitized fields,
`IDEMPOTENCY_KEY` (16-hex SHA-256 prefix), `RESULTS_DIR_NAME`
(sanitized by `_derive_repo_name` to `[A-Za-z0-9._-]`), `SCAN_DATE`
(regex `\d{4}-\d{2}-\d{2}`), `REPORT_URL` anchor (sanitized by
`_github_anchor`, strips non-`[\w\s-]`). Only `VULN_ID` is unsanitized.

## Expected vs Actual

- **Expected (secure):** Apply `_sanitize_for_issue_body` to `VULN_ID`
  (the comment context still needs exact markers, but `html.escape` does
  not break `VULN-NNN`), OR regex-validate `f.id` to `VULN-\d{3}` in
  `_coerce_finding` (`issues_extract.py:151`) and reject anything else.
- **Actual (vulnerable):** `f.id` is raw-substituted into an HTML
  comment with no `-->` escaping; the 11 sibling fields are sanitized
  but `VULN_ID` is explicitly excluded.

---

*VulnHunter audit artifact.* See the [exploit test](../exploit_tests/test_vuln_007_unsanitized_vuln_id_comment_breakout.py) and the [audit report](../README.md). Static trace — not executed under read-only mode.
