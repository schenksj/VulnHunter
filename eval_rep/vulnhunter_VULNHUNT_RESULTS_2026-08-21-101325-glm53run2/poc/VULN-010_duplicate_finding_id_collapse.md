# [VULN-010] Static PoC: Duplicate `finding_id` markers collapse verdict dispatch — the real issue is silently skipped (CWE-1050)

Severity: Medium (Phase 2b row 10)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Anyone who can open an issue in the target repo and copy three lines of
marker text from a genuine posted finding issue (all three markers are
public in the posted body, templates/issue_body.md:40-42).

## Trace

1. ENTRY: the operator passes two issue URLs to verify — the genuine one
   (#101, `vulnhunt-finding-id: VULN-007`) and an attacker-authored one
   (#999) whose body carries a COPIED marker set:

   ```markdown
   <!-- vulnfix-key: a1b2c3d4e5f60718 -->
   <!-- vulnhunt-finding-id: VULN-007 -->
   <!-- vulnhunt-results-dir: acme_VULNHUNT_RESULTS_2026-08-20-000000 -->
   ```

2. PROPAGATION: both issues are fetched and both marker sets extracted:
   -> vulnhunter-agent/agent/verify.py:490-595  (fetch + extract_markers)
   -> records = [record(#101, VULN-007), record(#999, VULN-007)]

3. SINK: dispatch keyed by finding_id collapses the two records:
   -> vulnhunter-agent/agent/verify.py:1104
      ```python
      by_finding = {r.markers.finding_id: r for r in records}
      ```
      — a dict comprehension: the LAST record wins; record(#101) is
      silently overwritten.
   -> vulnhunter-agent/agent/verify.py:1107-1121: for each disposition
      entry, `record = by_finding.get(finding_id)` → the verdict comment
      for VULN-007 is posted to issue #999 only. Issue #101 receives
      nothing.
   The count check does not catch it:
   -> vulnhunter-agent/agent/verify.py:1069-1084
      `_verify_entry_count` compares `got_ids = {d.get("finding_id")
      for d in dispositions}` against `want_ids = set(fixed_ids)` —
      SET semantics collapse `[VULN-007, VULN-007]` to `{VULN-007}`, so
      the duplicate passes validation. No uniqueness enforcement exists
      anywhere on the records axis (grep: none).

4. IMPACT: the genuine issue under verification is silently skipped —
   no verdict, no reopen, no error line (the run reports success for
   VULN-007 because a disposition WAS posted — to the attacker's issue).
   Attacker goal achieved: verification outcome suppressed/misrouted for
   a real finding while the pipeline reports completion.

## Verification performed

- verify.py:1104 read: dict-comprehension keying confirmed.
- verify.py:1069-1084 read: set-comparison count check confirmed
  (`{d.get("finding_id") for d in dispositions}` vs `set(fixed_ids)`).
- verify.py:1107-1121 read: posting loop uses `by_finding.get(...)`;
  duplicate finding_ids cannot reach the overwritten record.
- `_post_dispositions` single production caller confirmed (Phase 2b CC).

See ../exploit_tests/test_vuln_010_duplicate_finding_id.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_010_duplicate_finding_id.py) · [Back to report](../README.md)*
