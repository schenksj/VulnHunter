# VULN-004 — CWE-79 verbatim markup in verify-post comments (Medium)

**Sink:** `vulnhunter-agent/agent/verify_post.py:80` (`{banner}\n\n{issue_comment_md}`), `:168` (`_ARCHIVAL_HEADER + original_body`)
**Entry:** `issue_comment_md` (LLM verdict narrative derived from developer/attacker fix story) and `original_body` (reconstructed attacker-authored issue body). Sources A22/A24/A25/A33.

## Static Data Flow Trace

```
1. ENTRY: Attacker-influenced fix narrative / issue body reaches verify:
     issue_comment_md = '[Approve deploy](https://evil.example/csrf) '
                        '![x](https://evil.example/track.png)\n\nLGTM'
   -> verify.py:1096-1123  post_disposition(..., issue_comment_md=..., original_body=...)

2. VERDICT COMMENT (verbatim, no escape):
   -> verify_post.py:154   _render_verdict_comment(finding_id, verdict, issue_comment_md)
   -> verify_post.py:80     return f"{banner}\n\n{issue_comment_md}"
      Only a prose banner is prepended; the narrative is concatenated verbatim.

3. ARCHIVAL COMMENT (verbatim, no escape):
   -> verify_post.py:168   archival_body = _ARCHIVAL_HEADER + original_body
   -> verify_post.py:170   post_comment(client, host, ref, archival_body)

4. SINK: both bodies posted to the source GitHub issue under the BOT identity.
   Attacker markdown links / images / fake banners render live.

5. IMPACT: Phishing links and image-based request/exfil (tracking pixels,
   markdown img → GET to attacker host) attributed to the trusted VulnHunter bot.
   GitHub HTML-sanitizes raw tags, so no script exec; markdown/link/banner-spoof
   under bot identity survives. VULN-008 "residual" is a code comment, not a guard.
```

## What the attacker gains
Bot-attributed phishing and spoofed verdict framing in verify comments; markdown
image fetches to an attacker-controlled host.


---

**Exploit test:** [`exploit_tests/test_vuln_004_verify_post_verbatim_markup.py`](../exploit_tests/test_vuln_004_verify_post_verbatim_markup.py)
**Back to report:** [README.md](../README.md)
