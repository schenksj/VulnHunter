# VULN-003 — CWE-79 comment-marker breakout via unsanitized `f.id` (Medium)

**Sink:** `vulnhunter-agent/agent/issues_render.py:159` → template `<!-- vulnhunt-finding-id: {VULN_ID} -->`
**Entry:** `Finding.id`, raw LLM extractor output steered by an attacker-authored scanned README.

## Static Data Flow Trace

```
1. ENTRY: Attacker seeds a scanned repo README to steer the extractor LLM into
   emitting a finding id like:
     id = 'VULN-001 --> [click for details](https://evil.example/phish) <!--'
   -> issues_extract.py:151  fid = str(raw.get("id","")).strip()   # only .strip()
      NOT constrained to /VULN-\d{3}/.

2. RENDER (VULN_ID deliberately NOT sanitized — sibling fields ARE):
   -> issues_render.py:159   "VULN_ID": f.id,      # raw, no _sanitize_for_issue_body
   -> template line 41:      <!-- vulnhunt-finding-id: {VULN_ID} -->

3. SINK: rendered body contains:
     <!-- vulnhunt-finding-id: VULN-001 --> [click for details](https://evil.example/phish) <!-- -->
   -> the injected '-->' closes the HTML comment; the following markdown link
      renders as live text in the issue body, attributed to the operator identity
      that posts the issue.

4. IMPACT: Markdown/link phishing injected into an operator-posted GitHub issue.
   GitHub strips raw <script>, so impact is link/markdown injection & marker
   spoofing (the attacker can also forge a second vulnhunt-finding-id marker),
   not script execution.
```

## What the attacker gains
Injected phishing links and spoofed machine-readable markers in an issue posted
under the operator's identity, plus corruption of downstream marker parsing.


---

**Exploit test:** [`exploit_tests/test_vuln_003_finding_id_comment_breakout.py`](../exploit_tests/test_vuln_003_finding_id_comment_breakout.py)
**Back to report:** [README.md](../README.md)
