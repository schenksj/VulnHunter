# [VULN-018] Static PoC: Unbounded findings collection → issue-posting / LLM-spend / audit fan-out (CWE-400)

Severity: Medium (Phase 2b row 18)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Controller of the scanned repo's README (same as VULN-014/VULN-015 —
the findings list is LLM-extracted from that attacker-influenced text).

## Trace

1. ENTRY: the attacker's repo README is built so the extractor returns
   thousands of findings (e.g. 5,000 sections
   `## VULN-NNN: <distinct title>` each marked Confirmed — the report is
   authored by the scan skill from attacker-controlled content).

2. PROPAGATION:
   -> vulnhunter-agent/agent/issues_extract.py:273-288
      ```python
      raw_findings = parsed.get("findings") ...
      findings = []
      for raw in raw_findings:
          ...
          findings.append(_coerce_finding(raw, files))   # no cap
      ```
      Nothing bounds the count; grep confirms no `max_findings`-style
      knob anywhere in config.py (the sibling axis IS capped:
      `max_open_issues`, issues_fetch.py:112-117).

3. SINK: per-finding fan-out:
   -> vulnhunter-agent/agent/issues.py:942-980
      `for f in extracted.findings:` — for EACH finding:
      - the dedup stage serializes every finding into every semantic
        chunk prompt (issues_dedup.py:150-155 — the FULL findings list
        is re-sent per chunk: N findings × M chunks of token spend);
      - `render_body` + `_create_issue` POSTs one GitHub issue
        (issues.py:960-976);
      - `_emit_finding_opened` writes an audit event per issue
        (issues.py:981-984).

4. IMPACT: with 5,000 findings: 5,000 issue creations (GitHub rate
   limits → hours of retry/failure), 5,000 audit records, and the
   findings list serialized into every dedup chunk (quadratic token
   cost, `_per_issue_cost` × chunks) — operator LLM spend amplification
   and a flood of "Security Finding" issues posted under the operator's
   identity. Attacker goal achieved: cost/resource exhaustion plus
   tracker flooding attributable to the operator.

## Verification performed

- issues_extract.py:273-294 read: append loop with no count bound.
- issues.py:942-984 read: per-finding POST + audit loop.
- issues_dedup.py:150-155, 182-223 read: full findings list re-sent per
  chunk (boilerplate_tokens subtracted once, but the findings payload
  itself is per-chunk).
- Contrast verified: issues_fetch.py:112-117 caps the open-issues pool
  axis; the findings axis has no equivalent.

See ../exploit_tests/test_vuln_018_findings_fanout.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_018_findings_fanout.py) · [Back to report](../README.md)*
