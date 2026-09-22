# VULN-040 Static PoC: Deleted edit-history revision promotes an editor-authored snapshot to "original"

- Phase 2b: CAND-040 | CWE-345 | Severity: **Low** (needs an issue-body editor: author or collaborator)
- Exploit test: `exploit_tests/test_vuln_040_edit_history_null_diff.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The editor changes the bot issue's markers (finding id and results dir), then deletes the bot's original revision from GitHub's edit history.
2. **PROPAGATION.** GraphQL `userContentEdits(first:100)` returns the deleted node with `diff: null`.
3. **SINK.** _github_verify.py:503-504 `if diff is None: continue` drops it. The budget `break` at :523-531 also drops nodes. `reconstruct_original` (_body_reconstruct.py) returns the oldest *remaining* snapshot, which the editor wrote.
4. **IMPACT.** `extract_markers` trusts editor-chosen markers. That defeats the "never trust markers from a tampered body" control (verify_extract.py:9-10) and redirects verification to a different finding or report.

---

**Report footer.** Exploit test: [test_vuln_040_edit_history_null_diff.py](../exploit_tests/test_vuln_040_edit_history_null_diff.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
