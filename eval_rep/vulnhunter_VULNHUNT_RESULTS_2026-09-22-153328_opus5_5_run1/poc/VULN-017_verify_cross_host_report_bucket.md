# VULN-017 Static PoC: Verify selects the private report bucket from a foreign-host issue URL

- Phase 2b: CAND-024 | CWE-639 | Severity: **Medium**
- Preconditions: the operator verifies an issue URL on a foreign host. The attacker knows the exact `results_dir_name`, which appears in the victim's issue markers.
- Exploit test: `exploit_tests/test_vuln_017_verify_cross_host_report_bucket.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** `--mode=verify https://git.attacker.example/victim-org/app/issues/1`. That issue body carries `<!-- vulnhunt-results-dir: app_VULNHUNT_RESULTS_… -->`.
2. **PROPAGATION.**
   - verify.py:188-194 takes `host` from the issue URL and never compares it with `config.github.host`.
   - verify.py:643-647 `_target_repo_url` builds `https://git.attacker.example/victim-org/app.git`.
   - The URL reaches verify.py:323, then `stage_report` (verify_resolve.py:236).
3. **SINK.** issues_remote_report.py:209-249: `parse_owner_repo` drops the host, so the sparse path is `/victim-org/app/*`. The clone uses the operator's **reports token** (:198, 211), and the victim's private report is selected by name.
4. **IMPACT.** The victim's private report is staged into the verify session. From there, VULN-006/VULN-039 content can reach the verdict comment, which is posted to the attacker's host. This is cross-principal report disclosure.

---

**Report footer.** Exploit test: [test_vuln_017_verify_cross_host_report_bucket.py](../exploit_tests/test_vuln_017_verify_cross_host_report_bucket.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
