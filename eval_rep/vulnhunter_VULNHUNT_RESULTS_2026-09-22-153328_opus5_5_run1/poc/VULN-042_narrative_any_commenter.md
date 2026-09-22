# VULN-042 Static PoC: Verify trusts post-close comments from any GitHub user as the fix narrative

- Phase 2b: CAND-044 | CWE-290 / CWE-863 | Severity: **Low** (standalone outcome is verdict steering; it is the root enabler for VULN-005/006/007/020/041)
- Exploit test: `exploit_tests/test_vuln_042_narrative_any_commenter.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** `random-outsider` (association NONE) comments on a closed finding issue after the close event.
2. **PROPAGATION.** _github_verify.py:296-307 builds `IssueComment(id, author, created_at, body)` and drops `author_association`.
3. **SINK.** verify_extract.py:194-237 `build_narrative` keeps every comment at or after the close timestamp, with no author filter. The comment is written into comments.md for the verify agent.
4. **IMPACT.** Anyone can supply narrative, hints and instructions to a tool-equipped agent running on the operator host.

---

**Report footer.** Exploit test: [test_vuln_042_narrative_any_commenter.py](../exploit_tests/test_vuln_042_narrative_any_commenter.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
