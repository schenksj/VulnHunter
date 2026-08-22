# VULN-005 — CWE-345 marker→finding authenticity / confused deputy (Medium)

**Sink:** `verify_resolve.py:201-253` (`stage_report`), `verify.py:1104` (`by_finding = {r.markers.finding_id: r}`)
**Entry:** `vulnhunt-finding-id` and `vulnhunt-results-dir` markers in an attacker-authored issue body.

## Static Data Flow Trace

```
1. ENTRY: Attacker authors (or edits) a GitHub issue whose footer carries:
     <!-- vulnfix-key: 0000000000000000 -->        (arbitrary; never verified)
     <!-- vulnhunt-finding-id: VULN-042 -->         (attacker-chosen)
     <!-- vulnhunt-results-dir: some-real-report -->(points at an UNRELATED published report)

2. EXTRACTION (values trusted verbatim):
   -> verify_extract.py:117-119  _RE_VULNFIX_KEY / _RE_FINDING_ID / _RE_RESULTS_DIR
   -> verify_extract.py:141      ExtractedMarkers(vulnfix_key=..., finding_id=..., results_dir=...)
      vulnfix_key is EXTRACTED but NEVER CONSUMED (grep: no read of .vulnfix_key
      in verify_resolve.py / verify_post.py / verify.py disposition flow).

3. NO AUTHENTICITY BINDING:
   -> verify.py:1104   by_finding = {r.markers.finding_id: r for r in records}
      finding_id (attacker-chosen) is the routing key — no check it matches the
      report's real finding.
   -> verify_resolve.py:236  download_named_report(source_repo_url, results_dir_name)
      results_dir taken verbatim (only '..','/','\\' blocked). The verifier reads
      an attacker-pointed report and produces/posts a verdict for it.

4. IMPACT: Confused deputy — the bot downloads/stages a report of the attacker's
   choosing, then posts a verdict / reopens / stages a report for a finding the
   attacker doesn't own. "Accepted-risk" prose at verify_resolve.py:218-232 is a
   comment, not a control.
```

## What the attacker gains
By controlling issue markers, the attacker steers which published report the bot
verifies and under which finding id the bot-attributed verdict is posted, with no
cryptographic/ownership binding (`vulnfix_key` present but unused).


---

**Exploit test:** [`exploit_tests/test_vuln_005_marker_authenticity_confused_deputy.py`](../exploit_tests/test_vuln_005_marker_authenticity_confused_deputy.py)
**Back to report:** [README.md](../README.md)
