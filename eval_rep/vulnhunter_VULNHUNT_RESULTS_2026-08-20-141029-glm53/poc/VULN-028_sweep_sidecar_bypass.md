# [VULN-028] Sweep completeness gate bypassed by missing triage sidecar

**Severity: Medium (CONFIRMED)** · CWE-636 / CWE-1188 · Exploit test: `exploit_tests/test_vuln_028_sweep_sidecar_bypass.py`

## Static PoC — data flow trace

1. ENTRY: The sibling-defect sweep is the control that forces a FULL→MITIGATION
   downgrade when other callers of the fixed sink remain unfixed
   (`verify.md` Step 6 / `sweep.md`, REQ-SWP-001..009). It runs via
   `sweep-root-causes.py` on every gated delivery.

2. PROPAGATION: Anchoring requires the finding's real sink symbol, which lives
   on the triage sidecar: `_load_triage_sidecar`
   (`sweep-root-causes.py:137-153`) returns `{}` on **any** absence — no
   sidecar dir passed, missing file, parse error. The fallback chain
   (`:283-288`):
   ```python
   sink = (triage.get("sink_symbol")
           or finding.get("sink_symbol")
           or f"{finding.get('file_path','')}:{finding.get('cwe','')}")   # placeholder
   ```
   The placeholder (`"a.py:CWE-89"`) **never matches any graph node**.

3. SINK: `pass1_symbol` finds 0 siblings (`:296`), pass 2 has no anchor files
   → `found = 0` → `_sweep_ok(0, 0)` returns **`"yes (n/a)"`** (`:198-207`)
   and `sweep_incomplete` is driven **only** by `graph_ok` (`:341`) — the
   missing-sidecar degradation is invisible. Gate consumers read column 8
   ("sweep ok") and the delivery proceeds at FULL tier.

4. IMPACT: The completeness control that catches un-fixed sibling defects
   reports "complete" without having anchored anything — a prompted/skill
   author who omits the sidecar (or an attacker who steers the worker output
   — VULN-029 chain) silently disables the FULL→MITIGATION downgrade for
   every affected finding. The script's own docstring
   ("pass-1 anchoring is only correct when the sidecar exists") is evidence
   FOR the finding.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_028_sweep_sidecar_bypass.py` imports the **real**
`sweep-root-causes.py` module and runs it twice over an identical graph,
result, and repo: (A) without a triage sidecar → asserts `sweep_ok == "yes
(n/a)"`, `found == 0`, `sweep_incomplete == false`, exit code 0 (the gate
passes having anchored nothing); (B) with the sidecar naming the true sink →
`found == 1`, `sweep_ok == "no"`, `sweep_revised == true`. Result: **PASS
(static verification — fallback chain re-read at `:283-288`, `_load_triage_sidecar`
at `:137-153`, `_sweep_ok` at `:198-207`, `sweep_incomplete` at `:341`).**

---

[Exploit Test](../exploit_tests/test_vuln_028_sweep_sidecar_bypass.py) · [Back to README](../README.md)
