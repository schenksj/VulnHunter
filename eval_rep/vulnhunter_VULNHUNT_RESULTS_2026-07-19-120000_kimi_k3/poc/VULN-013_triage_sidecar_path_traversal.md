[VULN-013] Static PoC: vuln_id -> triage-sidecar path traversal (CWE-22)

READ-ONLY AUDIT — static data flow trace, not executed.

Context: vulnhunter-fix pipeline Phase 3c CLI (scripts/sweep-root-causes.py);
vuln_id values come from *_result.json worker outputs (attacker-influenceable
in the fix pipeline).

1. ENTRY: A result file contains {"vuln_id": "../../sensitive/target",
   "status": "VERIFIED", ...}.

2. PROPAGATION:
   -> vulnhunter-fix/scripts/sweep-root-causes.py:125-134  _load_results
      globs *_result.json; status filter passes.
   -> :283  triage = _load_triage_sidecar(triage_dir, finding.get("vuln_id",""))
   -> :137-153  _load_triage_sidecar():
        path = triage_dir / f"{vuln_id}.json"     # :146 — NO validation
   Sibling inconsistency confirmed: build_graph.py:67-70 regex-constrains the
   same value class — sweep does not (not-by-design evidence).
   With vuln_id="../../sensitive/target":
   path = triage_dir/"../../sensitive/target.json" — escapes triage_dir.
   (-> absolute path injection: triage_dir / "/etc/x.json" drops the base.)

3. SINK:
   -> :147-153  path.is_file(); json.loads; returned if dict
   -> :284-288  sink = triage.get("sink_symbol") or ... — only sink_symbol is
      consumed; it flows re.escape'd into a grep argv (fallback.py:119
      grep_callers_of) — no shell interpretation, no content exfil.

4. IMPACT: Read-only existence/shape ORACLE (does ../../X.json exist and is
   it a JSON dict?) plus sweep-tier manipulation (a forged sidecar's
   sink_symbol steers pass-1 caller anchoring). No content-exfil channel —
   Low severity. Fix mirrors build_graph.py's regex.


---

**Exploit test**: [exploit_tests/test_vuln_013_triage_sidecar_path_traversal.py](../exploit_tests/test_vuln_013_triage_sidecar_path_traversal.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
