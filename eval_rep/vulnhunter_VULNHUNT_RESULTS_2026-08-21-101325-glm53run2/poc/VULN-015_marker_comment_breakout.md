# [VULN-015] Static PoC: `VULN_ID` / `RESULTS_DIR_NAME` interpolated unsanitized into HTML-comment markers in the posted issue body (CWE-79)

Severity: Medium (Phase 2b row 15)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Controller of the scanned repo's README (same as VULN-014 — the finding
`id` is LLM-extracted from that attacker-influenced text with no format
validation).

## Trace

1. ENTRY: the attacker's README authors a finding section whose
   identifier carries an HTML-comment terminator:

   ```
   ## VULN-001 --><script>alert(document.domain)</script>: SQL injection
   ```

   The extractor LLM copies it into the JSON as
   `"id": "VULN-001 --><script>alert(document.domain)</script>"`.

2. PROPAGATION:
   -> vulnhunter-agent/agent/issues_extract.py:151-157
      `fid = str(raw.get("id", "")).strip()` — the ONLY processing is
      strip(); no `VULN-\d+` format validation is enforced on `id`
      (contrast: the verify-side marker regex DOES anchor the shape,
      verify_extract.py:80-82).
   -> vulnhunter-agent/agent/issues.py:960-965
      `body = issues_render.render_body(f, report=extracted, ...)`

3. SINK: the field is exempted from the project's own CWE-79 sanitizer:
   -> vulnhunter-agent/agent/issues_render.py:153-160
      ```python
      # Agent-derived / machine-parseable fields — NOT sanitized so the
      # footer markers stay exact.
      "IDEMPOTENCY_KEY": f.vulnfix_key,
      "VULN_ID": f.id,                       # <- attacker-steerable
      "RESULTS_DIR_NAME": report.results_dir_name,
      ```
      (12 prose fields ARE passed through `_sanitize_for_issue_body`,
      issues_render.py:136-151 — these two are exempted on an
      assumption nothing enforces.)
   -> vulnhunter-agent/agent/templates/issue_body.md:41
      `<!-- vulnhunt-finding-id: {VULN_ID} -->` — after interpolation:

      ```html
      <!-- vulnhunt-finding-id: VULN-001 --><script>alert(document.domain)</script> -->
      ```

      The attacker's `-->` terminates the machine comment early and the
      `<script>` payload lands in the issue body's markdown/HTML
      context.

4. IMPACT: content injection into security-reports posted under the
   operator's identity — clickable/spoofable markdown beyond the
   comment, desynchronized machine markers (the visible marker text no
   longer matches the regex consumers expect), and phishing-grade
   rendering inside a "trusted bot" report. Bounded by GitHub's
  platform-level HTML sanitization to markdown-level injection — hence
   Medium per Phase 2b.

## Verification performed

- issues_render.py:104-118, 121-170 read: sanitized vs exempted field
  lists confirmed; `_find_placeholders` does no validation.
- issues_extract.py:149-157 read: `id` accepted free-form.
- templates/issue_body.md:40-42 read: marker lines confirmed.
- The "machine-format" assumption is disproven by the missing
  enforcement (Phase 2b §5: NOT credited).

See ../exploit_tests/test_vuln_015_marker_breakout.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_015_marker_breakout.py) · [Back to report](../README.md)*
