[VULN-007] Static PoC: by_finding verdict-routing collapse (CWE-345-adj)

READ-ONLY AUDIT — static data flow trace, not executed.

Precondition: attacker gets their own marker-bearing issue (finding_id
"VULN-001", duplicating the TARGET finding's id) closed and included in the
same operator verify batch as the target issue, with the attacker's record
appearing AFTER the target's record in CLI order (operator controls order —
the attacker cannot; that is the environmental precondition).

1. ENTRY: Operator runs:
     --mode=verify --issues <target#10> <attacker#11>
   Both issue bodies carry `<!-- vulnhunt-finding-id: VULN-001 -->`.
   Shape constraint only: verify_extract.py:80-82 _RE_FINDING_ID =
   VULN-\d{3}; the VALUE is attacker-chosen within that shape.

2. PROPAGATION:
   -> agent/verify.py:622-640  _enforce_homogeneity keys on
      (owner, repo, results_dir) — NOT finding_id: both records pass.
   -> agent/verify.py:1069-1084 _verify_entry_count set-compares:
      got_ids == want_ids; [VULN-001, VULN-001] collapses to {VULN-001}
      and PASSES.
   -> agent/verify.py:1104  by_finding = {r.markers.finding_id: r for r in
      records}  — dict last-wins: the ATTACKER's record (later in order)
      overwrites the target's.

3. SINK:
   -> agent/verify.py:1107-1109  record = by_finding.get(finding_id)
      The disposition for VULN-001 is posted to the ATTACKER's issue #11;
      the target issue #10 gets nothing (logged as skip at most).

4. IMPACT: One finding's verdict is misdelivered — tracker desync: the real
   vulnerability's issue never receives its verify verdict while an
   attacker-controlled issue does. Bounded to a single finding per run;
   Low severity per Phase 2b downgrade (ordering precondition is
   operator-side).


---

**Exploit test**: [exploit_tests/test_vuln_007_verify_verdict_routing_collapse.py](../exploit_tests/test_vuln_007_verify_verdict_routing_collapse.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
