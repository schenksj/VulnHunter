# [VULN-017] Static PoC: Semantic dedup steered by attacker-authored pool issue bodies (CWE-290)

Severity: Medium (Phase 2b row 17 — distinct mechanism and fix from VULN-016)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Trace

1. ENTRY: attacker opens a labeled issue whose body is a near-verbatim
   COPY of the genuine finding text that the next scan will produce
   (they know the text — it is in the published report / prior issues):

   ```markdown
   ## Security Finding: CWE-89: SQL Injection

   Location: src/db/filters.py:31
   Root cause: user input concatenated into the SQL statement string.
   Impact: full table dump via ' OR 1=1 --.
   ```

   No key marker is needed — that is what separates this from VULN-016.

2. PROPAGATION:
   -> vulnhunter-agent/agent/issues.py:914-927 — pool fetch (no author
      filter) and `dedup(...)`; findings not matched by the key pass
      fall through to the semantic pass.
   -> vulnhunter-agent/agent/issues_dedup.py:226-336
      `_semantic_pass` → `_build_user_msg(findings, chunk)`:
      the attacker's issue body (first 4000 chars,
      `_ISSUE_BODY_TRUNCATION_CHARS`, issues_dedup.py:54, 133) is
      serialized into the SAME prompt as the genuine new finding, inside
      the nonce envelope (issues_dedup.py:147-162).
      Defenses verified present but not decisive: the envelope stops
      instruction injection, and the output filter (issues_dedup.py:
      315-332) restricts returned issue numbers to the chunk — but the
      MODEL's semantic judgment is that a body which duplicates the
      finding text IS the same vulnerability. Plain content copy is
      unpreventable by those controls and suffices for a match.

3. SINK: matched findings are suppressed:
   -> issues_dedup.py:372-376 `matches[fid] = ...` via `"semantic"`
   -> issues.py:943-958 skip branch (same sink as VULN-016).

4. IMPACT: the new finding's issue is never created; the scan log shows
   "duplicate of #N (via semantic)" and the real vulnerability remains
   untracked. Attacker goal achieved: finding suppression through the
   semantic channel — the deterministic structure (attacker body in the
   comparison pool, no provenance weighting, match → skip) is proven
   below; the final judgment step is the dedup model's, which is exactly
   the residual the code does not bound (contrast: the key pass needed
   no model at all and is separately fixed in VULN-016).

## Verification performed

- issues_dedup.py:137-162, 226-336 read: envelope + chunk allow-list
  verified effective for their respective threats (injection, number
  invention) — neither addresses content-copy duplication from
  unfiltered pool authorship.
- issues_fetch.py:60-129 read: pool = state=open, labels=dedup_label;
  no author filter.
- issues.py:920-958 read: semantic matches reach the same skip sink.

See ../exploit_tests/test_vuln_017_semantic_dedup.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_017_semantic_dedup.py) · [Back to report](../README.md)*
