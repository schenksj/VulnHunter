# VULN-035 Static PoC: Dedup trusts keys from any `vulnhunter`-labelled issue regardless of author

- Phase 2b: CAND-032 | CWE-345 / CWE-290 | Severity: **Low** (needs the label: triage role, an auto-labelling issue form, or a later body edit of a labelled issue)
- Exploit test: `exploit_tests/test_vuln_035_dedup_trusts_any_labelled_issue.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** An open labelled issue whose body contains `<!-- vulnfix-key: 0123456789abcdef -->` (keys are public in earlier bot issues).
2. **PROPAGATION.** issues.py:914 fetches labelled issues. issues_fetch.py:170-183 `_coerce` discards `user.login` and `author_association`.
3. **SINK.** issues_dedup.py:99-115: `_KEY_RE.findall(body)` harvests every key, and `_key_pass` marks the matching finding as a duplicate of #42. The semantic pass (issues_dedup.py:315-332) likewise admits any issue.
4. **IMPACT.** New scans never file those findings, which suppresses security notifications.

---

**Report footer.** Exploit test: [test_vuln_035_dedup_trusts_any_labelled_issue.py](../exploit_tests/test_vuln_035_dedup_trusts_any_labelled_issue.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
