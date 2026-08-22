# [VULN-008] `RESULTS_DIR_NAME` / `SCAN_ID` HTML-comment breakout (`-->`)

**Severity: Medium (CONFIRMED)** · CWE-79 / CWE-74 · Exploit test: `exploit_tests/test_vuln_008_comment_breakout.py`

## Static PoC — data flow trace

1. ENTRY: `report.results_dir_name` originates from the downloaded/published report
   directory name (`issues.py:1069` `results_dir.name` / `rel_path_in_dest`
   basename) — attacker-influenced with destination-repo write access; `scan_id`
   is likewise `results_dir.name` (`issues.py:501`).

2. PROPAGATION: Both are placed into the render field maps **unsanitized**
   (`issues_render.py:160` `"RESULTS_DIR_NAME": report.results_dir_name`;
   `issues.py:500-501` `scan_id=results_dir.name` →
   `issues_render.py:243` `"SCAN_ID": ctx.scan_id`). The docstring at
   `issues_render.py:153-154` explicitly excludes machine-parseable fields from
   `_sanitize_for_issue_body`.

3. SINK: The footer markers in `templates/issue_body.md:40-42`:
   ```
   <!-- vulnfix-key: {IDEMPOTENCY_KEY} -->
   <!-- vulnhunt-finding-id: {VULN_ID} -->
   <!-- vulnhunt-results-dir: {RESULTS_DIR_NAME} -->
   ```
   A `results_dir_name` of `x_VULNHUNT_RESULTS_y --> [click](https://attacker.example) <!--`
   closes the comment early and injects arbitrary markdown **between two HTML
   comments** (invisible in raw view, rendered on GitHub). The clean-scan body
   renders `{SCAN_ID}` raw inside a table cell (`templates/clean_scan_body.md:11`)
   where a backtick payload breaks the code span.

4. IMPACT: Arbitrary markdown (links, mentions, images) injected into the posted
   security issue / clean-scan receipt under scan identity; also corrupts the
   machine markers downstream tools parse (marker poisoning feeding VULN-016's
   chain).

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_008_comment_breakout.py` calls the **real** `render_body`
with a `results_dir_name` carrying the `-->` payload and asserts the injected link
renders outside the comment (present after HTML-comment stripping); ditto
`render_clean_scan_body` with a backtick-breaking `scan_id`. Result: **PASS
(static verification — sinks re-read at `issues_render.py:160, 243`,
`issues.py:501`, `templates/issue_body.md:42`).**

---

[Exploit Test](../exploit_tests/test_vuln_008_comment_breakout.py) · [Back to README](../README.md)
