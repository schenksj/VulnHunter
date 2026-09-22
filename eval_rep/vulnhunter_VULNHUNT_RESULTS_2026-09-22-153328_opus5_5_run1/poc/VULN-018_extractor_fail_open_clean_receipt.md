# VULN-018 Static PoC: Extractor output steered or omitted fails open into a "No Findings" receipt

- Phase 2b: CAND-025 | CWE-636 / CWE-754 | Severity: **Medium**
- Exploit test: `exploit_tests/test_vuln_018_extractor_fail_open_clean_receipt.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The scanned repo's author plants text that the scan copies into the README. That text steers the extractor model (issues_extract.py:200-206 has no nonce envelope) into emitting findings with `"id": ""`, or the extractor omits ids on its own.
2. **PROPAGATION.** issues_extract.py:285-287 `if not raw.get("id"): continue` silently drops each finding. `ExtractedReport.findings == []`.
3. **SINK.** issues.py:889-904: `if not extracted.findings:` → `_post_clean_scan_notice(...)`. `count_findings_from_disk` (audit_extract.py:38) exists but is never compared here.
4. **IMPACT.** The bot posts, and auto-closes, a "No action is required" receipt on a repo whose published report lists confirmed findings. Real vulnerabilities go unfiled.

---

**Report footer.** Exploit test: [test_vuln_018_extractor_fail_open_clean_receipt.py](../exploit_tests/test_vuln_018_extractor_fail_open_clean_receipt.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
