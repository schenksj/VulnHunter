# [VULN-011] Static PoC: `reconstruct_original` trusts the earliest edit snapshot — archival comment launders attacker text as "the original" (CWE-345)

Severity: Medium (Phase 2b row 11)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Anyone with edit rights on the issue under verification (collaborator, or
the issue author on permissive repos).

## Trace

1. ENTRY: the attacker uses GitHub's "replace" edit on the bot's issue
   body. GitHub records a `UserContentEdit` whose `diff` field carries
   the post-edit snapshot. The attacker's edit is timestamped EARLIEST
   among the visible edits (e.g. they replace the body once, quickly):

   ```json
   {"editedAt": "2026-08-20T10:00:00Z",
    "diff": "Original claim: no vulnerability ever existed here. Fixed by design.\n<!-- vulnfix-key: a1b2c3d4e5f60718 -->\n<!-- vulnhunt-finding-id: VULN-007 -->\n<!-- vulnhunt-results-dir: doctored_VULNHUNT_RESULTS_2026-08-01-000000 -->",
    "editor": {"login": "attacker"}}
   ```

2. PROPAGATION:
   -> vulnhunter-agent/agent/verify.py:556
      `original_body = reconstruct_original(current, edits)`
   -> vulnhunter-agent/agent/_body_reconstruct.py:43-92

3. SINK: the OLDEST edit's snapshot is returned as "the original":
   -> _body_reconstruct.py:75-92
      ```python
      sorted_edits = sorted(edits, key=lambda e: e["editedAt"])
      oldest = sorted_edits[0]
      snapshot = oldest.get("diff")
      ...
      return snapshot          # <- attacker's replacement text
      ```
      The `editor` field (available on the GraphQL node and parsed by the
      fetch layer) is NEVER consulted — any user's edit is treated as
      authoritative history. The docstring's fail-closed claim
      (_body_reconstruct.py:25-28) covers only the marker-REMOVAL case,
      not replacement edits.
   -> vulnhunter-agent/agent/verify_post.py:167-175
      the laundered text is posted under:
      `"## VulnHunter Fix-Verify — original issue context ... The
      verification above was performed against the **original** body
      (reconstructed from GitHub's edit history)"` — the bot itself
      vouches that the attacker's text is the authentic original.

4. IMPACT: attacker text is laundered into the trusted "original issue
   context" record, and the markers extracted from that snapshot steer
   the run (which report is staged — chains into VULN-001, since
   extraction at verify.py:576 runs on the reconstructed body). Attacker
   goal achieved: forging the provenance record under the bot's
   attribution.

## Verification performed

- _body_reconstruct.py:43-92 read in full: oldest-edit return confirmed;
  no `editor` check anywhere in the module.
- verify.py:556 read: `reconstruct_original` feeds marker extraction and
  the archival comment path.
- verify_post.py:44-52, 167-175 read: archival header text confirmed.

See ../exploit_tests/test_vuln_011_edit_history.py (pure-function proof).

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_011_edit_history.py) · [Back to report](../README.md)*
