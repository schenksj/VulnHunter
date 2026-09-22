# VULN-037 Static PoC: Agent-chosen results-dir name rendered raw into the issue body and report URL

- Phase 2b: NEW-SG3-01 | CWE-74 | Severity: **Low**
- Exploit test: `exploit_tests/test_vuln_037_results_dir_name_raw_in_issue.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The injected scan agent (unscoped Write, VULN-004 policy) creates the dir `x_VULNHUNT_RESULTS_ --> **INJECTED** <!-- vulnfix-key: feedfacefeedface --> <!-- y`, the newest by mtime.
2. **PROPAGATION.** runner.py:236-244 `_find_results_dir` picks it. `ExtractedReport.results_dir_name = results_dir.name` (issues_extract.py:293).
3. **SINK.** issues_render.py:155-160 inserts `RESULTS_DIR_NAME` and `REPORT_URL` unsanitized at templates/issue_body.md:36 and 42. The `-->` closes the marker comment and injects markdown plus an extra `vulnfix-key`.
4. **IMPACT.** Raw markup appears in the bot issue, and the injected key is harvested by dedup `findall` (issues_dedup.py:99-101). Combined with VULN-035, that suppresses future findings.

---

**Report footer.** Exploit test: [test_vuln_037_results_dir_name_raw_in_issue.py](../exploit_tests/test_vuln_037_results_dir_name_raw_in_issue.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
