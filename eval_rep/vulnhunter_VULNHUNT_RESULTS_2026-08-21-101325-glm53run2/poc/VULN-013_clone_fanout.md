# [VULN-013] Static PoC: Unbounded additional-repo clone fan-out (CWE-400)

Severity: Medium (Phase 2b row 13)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Author of comments on the issue under verification (each distinct
`repo_hint` mention becomes a clone request).

## Trace

1. ENTRY: the attacker posts a handful of comments whose combined text
   contains N distinct repo-hint mentions, each within the per-comment
   byte caps (e.g. 500 lines of "see also
   `../platform-validators-<i>` for the i-th component", i = 1..500):

   ```
   see also ../shared-libs-1 ... see also ../shared-libs-2 ... (x500)
   ```

2. PROPAGATION:
   -> vulnhunter-agent/agent/verify_refs.py:103-105 — the extraction
      prompt explicitly says: "Do not deduplicate — each distinct mention
      is one entry." The extractor is instructed to MAXIMIZE entries.
   -> vulnhunter-agent/agent/verify.py:996-997
      ```python
      sources = payload.get("requested_sources", []) or []
      for entry in sources:          # <- no length cap anywhere
      ```
      Every entry that resolves is dispatched:
   -> vulnhunter-agent/agent/verify.py:1010-1019
      `clone_additional_repo(url, clone_root, ...)` per hint.

3. SINK: per-entry `git clone --depth 1` (vulnhunter-agent/agent/
   clone.py:118-123) plus `clone_root.mkdir(parents=True...)`
   (verify_resolve.py:146). The existing resource bounds bound BYTES of
   comment data (`_MAX_COMMENT_PAGES`, `_MAX_TIMELINE_BYTES`,
   _github_verify.py:38-40), not the COUNT of derived clones — 500 short
   hints fit in a few KB of comments.

4. IMPACT: 500 sequential network clones + on-disk trees + per-clone
   timeout waits (default 300s each, config default) — hours of wall
   clock, disk exhaustion, and network egress from the operator host,
   repeatable per verify run. Attacker goal achieved: resource
   exhaustion / denial of the verify pipeline on demand.

## Verification performed

- verify.py:996-1033 read: `for entry in sources:` loop with no cap;
  `_process_clone_request` single production caller confirmed.
- verify_refs.py:91-105 read: extractor instructed not to deduplicate.
- _github_verify.py:34-40 read: byte/page caps exist for the comment
  axis only.
- Grep for any `max_.*repo` knob in config.py: none (only comment/event/
  edit byte caps, config.py:783-803).

See ../exploit_tests/test_vuln_013_clone_fanout.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_013_clone_fanout.py) · [Back to report](../README.md)*
