# VULN-039 Static PoC: Verdict and archival comments publish attacker text under bot attribution

- Phase 2b: CAND-039 | CWE-290 | Severity: **Low** (misattribution, plus the exfil channel for VULN-005/006/020)
- Exploit test: `exploit_tests/test_vuln_039_verdict_comment_attribution.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** An issue-body editor (via VULN-040) makes the reconstructed "original" body attacker text. Or the steered LLM writes `issue_comment_md` containing content read from the run dir.
2. **PROPAGATION.** verify.py → `post_disposition` (verify_post.py:107).
3. **SINK.** verify_post.py:150-157 posts `_render_verdict_comment(...)` with the narrative verbatim under the banner. verify_post.py:168-170 posts `_ARCHIVAL_HEADER + original_body`, and the header asserts "`/vulnhunt` originally posted this finding".
4. **IMPACT.** Attacker-chosen text is archived as the bot's original finding. Any data the steered agent transcribes is published on the (possibly public) issue under the operator's bot identity.

---

**Report footer.** Exploit test: [test_vuln_039_verdict_comment_attribution.py](../exploit_tests/test_vuln_039_verdict_comment_attribution.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
