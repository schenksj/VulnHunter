# [VULN-004] Static PoC: path traversal via unvalidated vuln_id in triage sidecar loading

**Severity**: Low (reduced scope)
**CWE**: CWE-22
**Phase 2b ref**: VULN-002 (SG-3)
**Key locations**: `vulnhunter-fix/scripts/sweep-root-causes.py:146,150`; contrast `vulnhunter-fix/scripts/build_graph.py:67-70`

## Preconditions
- Sweep phase is reachable. `vuln_id` originates from tool-generated worker result JSON
  (`_load_results`: `sweep-root-causes.py:121-134`), not directly attacker-controlled.
  The result schema (`vulnhunter-fix/references/result-schema.json:103`) constrains
  `vuln_id` as `{"type":"string","minLength":1}` with NO pattern.
- Exploitation requires filesystem write access to the results dir (circular privilege)
  or indirect LLM-output manipulation — the reason severity is Low (reduced scope).

## Data Flow Trace

1. ENTRY: A worker result JSON file with a crafted `vuln_id` is present in the results dir:
   `{"id": "../sibling", "status": "VERIFIED", ...}`
   -> `vulnhunter-fix/scripts/sweep-root-causes.py:121-134`  `_load_results` globs
      `*_result.json` and `json.loads` each; `vuln_id = finding.get("id")`
   -> `sweep-root-causes.py:283`  calls `_load_triage_sidecar(triage_dir, vuln_id)`

2. PROPAGATION: `vuln_id` is concatenated into a path with NO `VULN-\d+` regex (contrast
   `build_graph.py:67-70` which validates `VULN_ID_RE`):
   -> `vulnhunter-fix/scripts/sweep-root-causes.py:146`
      `path = triage_dir / f"{vuln_id}.json"`
   Concrete payload `vuln_id = "../sibling"`:
   `path = triage_dir / "../sibling.json"` → resolves to `<parent>/sibling.json`
   The `.json` suffix limits reads to `.json` files but does NOT block traversal.

3. SINK: file is read and parsed:
   -> `vulnhunter-fix/scripts/sweep-root-causes.py:150`
      `data = json.loads(path.read_text(encoding="utf-8"))`
   Only `sink_symbol` is extracted from the parsed JSON — no direct content exfiltration.

4. IMPACT: An attacker who can write a crafted `vuln_id` into a worker result JSON (or
   influence LLM output to produce one) can cause the sweep to read an arbitrary `.json`
   file outside the triage dir. The `.json` suffix constrains targets and only
   `sink_symbol` is consumed, so impact is a sidecar-confusion / defense-in-depth gap
   inconsistent with the validated `build_graph.py` path. Low severity.

---

**Exploit test**: [`../exploit_tests/test_vuln_004_vuln_id_path_traversal.py`](../exploit_tests/test_vuln_004_vuln_id_path_traversal.py) — PASS (static, not executed; read-only audit)
**Back to**: [`../README.md`](../README.md)
