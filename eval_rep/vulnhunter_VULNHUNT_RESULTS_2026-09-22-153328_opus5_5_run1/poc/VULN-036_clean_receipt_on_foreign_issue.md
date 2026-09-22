# VULN-036 Static PoC: Clean-scan receipt is commented onto, and audited against, any issue with the clean-scan label

- Phase 2b: CAND-033 | CWE-345 | Severity: **Low** (label gate, as in VULN-035; separate sink and fix)
- Exploit test: `exploit_tests/test_vuln_036_clean_receipt_on_foreign_issue.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The attacker gets the clean-scan label onto their own low-numbered issue #3.
2. **PROPAGATION.** On a zero-findings scan, issues.py:678-686 calls `fetch_open_issues_with_label(target, clean_scan_label)` with no author filter.
3. **SINK.** issues.py:704 `target = min(opens, key=number)` → `_post_issue_comment(number=3)` (:726) → `_emit_clean_scan_notified(issue_url=#3, to_status="CLOSED")` (:752-761).
4. **IMPACT.** The bot's receipt and the audit trail point at an attacker-controlled, editable issue. The attacker can rewrite its body to misrepresent the audit record.

---

**Report footer.** Exploit test: [test_vuln_036_clean_receipt_on_foreign_issue.py](../exploit_tests/test_vuln_036_clean_receipt_on_foreign_issue.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
