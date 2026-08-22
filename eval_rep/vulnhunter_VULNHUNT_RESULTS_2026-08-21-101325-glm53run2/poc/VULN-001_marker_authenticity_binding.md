# [VULN-001] Static PoC: Marker authenticity binding absent in verify mode (CWE-345)

Severity: High (Phase 2b row 1)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Any actor who can author or edit an issue in the repo that `--mode=verify`
consumes (the threat model verify_resolve.py:218-233 itself acknowledges:
"an actor who controls the issue markers can point verify at an unrelated
published report and skew the LLM verdict").

## Trace

1. ENTRY: Attacker edits/authors an issue body that carries copied
   /vulnhunt machine markers. The `vulnfix-key` is public — it is printed
   verbatim in every posted issue (vulnhunter-agent/agent/templates/issue_body.md:40)
   and computable from public fields (issues_extract.py:115-121):

   ```markdown
   <!-- vulnfix-key: a1b2c3d4e5f60718 -->
   <!-- vulnhunt-finding-id: VULN-007 -->
   <!-- vulnhunt-results-dir: otherproj_VULNHUNT_RESULTS_2026-08-01-000000 -->
   ```

   The `vulnhunt-results-dir` value names a DIFFERENT report than the one
   the finding under review actually came from.

2. PROPAGATION: the verify orchestrator extracts the markers —
   -> vulnhunter-agent/agent/verify.py:576        extract_markers(body)
   -> vulnhunter-agent/agent/verify_extract.py:117-145
      `vulnfix_key=m_key.group(1).lower()` (line 142) is parsed and stored
      on the ExtractedMarkers dataclass.

3. SINK: the authenticity binding is never enforced. Grep over the whole
   agent package shows the ONLY consumer of a `vulnfix_key` outside
   extraction is the issues stage (issues_dedup.py:113). In the verify
   path the key is parsed and then discarded:

   -> vulnhunter-agent/agent/verify.py:323-325
      `report = stage_report(..., records[0].markers.results_dir, ...)`
      — the attacker-chosen `results_dir` marker (not the key) steers which
      published report is downloaded and staged.
   -> vulnhunter-agent/agent/verify_resolve.py:236-241
      `download_named_report(source_repo_url, results_dir_name, ...)`

   The comment at verify_resolve.py:218-233 ("accepted risk ... responsibility
   of the party wrapping this container") documents the gap but the code
   contains no binding and no caller implements one (Phase 2b §5 declined
   to credit the prose).

4. IMPACT: the verify session's LLM reads an attacker-selected report as
   "the" scan output for the finding under review. The attacker can:
   - point at a doctored report whose "fix" section describes work that was
     never done → verdict steered to FIXED;
   - the FIXED verdict is then posted under the agent's GitHub identity and
     the issue is left closed (verify_post.py:39-41, 190-192);
   - conversely, a NOT_FIXED verdict reopens an unrelated issue.

   Full attacker goal achieved: false verification attestations issued
   under the operator's bot identity, with no authenticity check anywhere
   between the attacker-controlled marker and the report that drives the
   verdict.

## Verification performed

- verify_extract.py:109-145 read: three markers parsed, `vulnfix_key`
  returned (line 142).
- Grep `vulnfix_key` across vulnhunter-agent/agent/: hits only in
  issues_render.py:158, issues_extract.py:53/115/178, issues_dedup.py:106/
  113/114, verify_extract.py:104/142. Zero hits in verify.py — the verify
  path never consumes the key.
- verify.py:323-325 (grep `stage_report`) consumes `markers.results_dir`.
- Path-shape hardening on `results_dir` itself (verify_extract.py:88-95,
  133-140) blocks traversal but NOT misdirection to a sibling report —
  confirmed by reading the regex and forbidden-token list.

See ../exploit_tests/test_vuln_001_marker_binding.py for the executable form.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_001_marker_binding.py) · [Back to report](../README.md)*
