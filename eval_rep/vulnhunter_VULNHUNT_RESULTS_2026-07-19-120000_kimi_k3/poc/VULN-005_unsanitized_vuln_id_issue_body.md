[VULN-005] Static PoC: Unsanitized Finding.id into issue body (CWE-79)

READ-ONLY AUDIT — static data flow trace, not executed.

Delivery mechanism: two cooperative LLM hops — the attacker plants steering
text in the scan README so the scan LLM writes a finding whose `id` field
carries a payload, and the extractor LLM passes it through.

1. ENTRY: Extractor emits finding JSON with:
     {"id": "VULN-001 -->\n<img src=x onerror=alert(1)>\n<!--", ...}
   -> agent/issues_extract.py:151   fid = str(raw.get("id", "")).strip()
   -> agent/issues_extract.py:163   Finding(id=fid, ...)  — verbatim, no
      shape validation (contrast audit.py:762 _VULN_ID_RE gate on a
      different path — the issues path has none).

2. PROPAGATION: render_body() builds the issue body. Every sibling Finding
   field is escaped:
   -> agent/issues_render.py:104-118  _sanitize_for_issue_body()
   -> agent/issues_render.py:136-152  TITLE/CWE/.../SEVERITY_RATIONALE all
                                       passed through it
   but:
   -> agent/issues_render.py:153-160  "Agent-derived / machine-parseable
      fields — NOT sanitized": "VULN_ID": f.id   (line 159)

3. SINK: template substitution into the HTML-comment footer:
   -> agent/templates/issue_body.md  `<!-- vulnhunt-finding-id: {VULN_ID} -->`
   The payload's `-->` closes the comment early; the <img> tag is now live
   markdown/HTML in the issue body.
   -> agent/issues.py:961-976  POSTed to GitHub under the operator's token
      identity (_create_issue with BrokerTokenAuth).

4. IMPACT: Content injection into a GitHub issue under the operator's
   identity (stored-content injection; GitHub-side HTML sanitization not
   counted per rules). Secondary channel: the forged footer text sits in the
   body scanned by _KEY_RE (issues_dedup.py:40), so the same payload can
   plant dedup markers — composition with VULN-002.


---

**Exploit test**: [exploit_tests/test_vuln_005_unsanitized_vuln_id_issue_body.py](../exploit_tests/test_vuln_005_unsanitized_vuln_id_issue_body.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
