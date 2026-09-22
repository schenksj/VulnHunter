# VULN-034 Static PoC: Issue-body sanitizer misses @mentions, autolinks, #refs and table breakout; title unsanitized

- Phase 2b: CAND-027 | CWE-116 (CWE-79 family) | Severity: **Low** (GitHub's HTML sanitizer prevents script execution)
- Exploit test: `exploit_tests/test_vuln_034_issue_body_markup_injection.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** Extracted `location = "a.py:1 |\n\n## Fake section\ncc @victim-team see #1 https://evil.example/x"` and `title = "t @victim-team"`.
2. **PROPAGATION.** issues_render.py:101-118 `_sanitize_for_issue_body` applies html.escape and escapes `\ \` [ ]` only.
3. **SINK.** The value lands in the table row at templates/issue_body.md:9. The newline ends the table and `## Fake section` renders as a heading. `@victim-team` and `#1` notify and link under the bot identity. `render_title` (issues_render.py:92-95) is raw.
4. **IMPACT.** Bot-identity spam and mention notifications, cross-references to unrelated issues, and misleading content in security issues.

---

**Report footer.** Exploit test: [test_vuln_034_issue_body_markup_injection.py](../exploit_tests/test_vuln_034_issue_body_markup_injection.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
