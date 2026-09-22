# VULN-060 Static PoC: The clean-scan receipt renders the agent-chosen results-dir name raw through `report_url`

- Phase 3d sweep instance (root cause of VULN-037: the agent-chosen results-dir name is rendered unsanitised) | CWE-74 | Severity: **Low**
- Preconditions: an injected scan agent creates a decoy results dir (VULN-014 selection) whose README reports no confirmed findings, so the run takes the clean-scan path (see also VULN-018). Publish and issues are enabled.
- Exploit test: `exploit_tests/test_vuln_060_clean_receipt_results_dir_raw.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The decoy dir is named `x_VULNHUNT_RESULTS_ --> **INJECTED** <!-- vulnfix-key: feedfacefeedface --> <!-- y`. It is the newest by mtime, so runner.py:236-244 picks it.
2. **PROPAGATION.**
   - __main__.py:960-966 → issues.py:1054-1070 `build_report_url_for_local_scan(results_dir=…)` → issues_render.py:85-90 appends `results_dir.name` raw to the URL.
   - The URL reaches `CleanScanContext.report_url` (issues.py:500-510).
3. **SINK.** issues_render.py:231-239 `_render_clean_scan` percent-encodes only `(` and `)`, then places the URL in `Full scan report: [slug](URL)`. Both the clean-scan issue body and the per-scan receipt comment (templates/clean_scan_*.md `{REPORT_URL_LINE}`) carry it. The VULN-037 fix location (issues_render.py:155-160, `render_body`) does not cover this separate renderer.
4. **IMPACT.** Raw markdown and HTML-comment markup (including a forged `vulnfix-key` marker) is published under the bot identity on the clean-scan receipt. This is the same markup-injection class as VULN-037, on the clean-receipt path.
- **Fix:** Validate the results-dir name against `^[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[A-Za-z0-9._-]+$` at selection time (the VULN-014/037 fix). Also URL-encode each path segment in `_build_report_url`.

---

**Report footer.** Exploit test: [test_vuln_060_clean_receipt_results_dir_raw.py](../exploit_tests/test_vuln_060_clean_receipt_results_dir_raw.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
