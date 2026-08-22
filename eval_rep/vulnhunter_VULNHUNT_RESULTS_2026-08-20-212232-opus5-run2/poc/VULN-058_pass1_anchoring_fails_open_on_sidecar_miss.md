# VULN-058 — Pass-1 sweep anchoring fails OPEN on a missing/mismatched triage sidecar

- **Severity:** Medium
- **CWE:** CWE-754 (Improper Check for Unusual or Exceptional Conditions) — silent degradation to a never-matching sink
- **Phase 2b origin:** SG-10 NAV VULN-SG10-N02 (phase2b_output.md:352)

## Step 1 — ENTRY (attacker-controlled input, literal value)

Second-order: attacker-authored finding text (title / id spelling in the report or
issue, see VULN-053) steers the worker LLM into writing the result artifact with a
non-canonical id. The literal payload is the `vuln_id` value in
`<results-dir>/VULN-007_result.json`:

```json
{
  "vuln_id": "vuln-007",
  "status": "VERIFIED_FULL",
  "cwe": "CWE-89",
  "file_path": "src/db.py",
  "files_modified": ["src/db.py"],
  "callers_routed_through_fix": []
}
```

Note `"vuln-007"` (lowercase) while the sidecar on disk is `VULN-007.json`.

## Step 2 — PROPAGATION: the sidecar lookup misses silently

`scripts/sweep-root-causes.py:283`
`triage = _load_triage_sidecar(triage_dir, finding.get("vuln_id", ""))`.
`_load_triage_sidecar` (`:137-153`) does
`path = triage_dir / f"{vuln_id}.json"` (`:146`) — no normalization — and every
miss path returns `{}`: `:144-145` (no dir / no id), `:147-148` (not a file),
`:150-152` (parse error).

Two confirmed drifts make the miss the *default*, not an edge case:
- **Case drift:** `scripts/build_graph.py:70` writes the sidecar under
  `vuln_id = m.group(0).upper()`; `sweep-root-causes.py:146` does not uppercase.
  `result-schema.json` puts no pattern constraint on `vuln_id`.
- **Directory drift:** the docstring at `sweep-root-causes.py:140` says sidecars
  live in `<work-dir>/triage/`, while `scripts/build_graph.py:161` writes them to
  `<work-dir>/graph_context/`.

## Step 3 — PROPAGATION: the sink degrades to a placeholder that never matches

`scripts/sweep-root-causes.py:284-288`:

```python
sink = (
    triage.get("sink_symbol")            # {} -> None
    or finding.get("sink_symbol")        # absent -> None
    or f"{finding.get('file_path', '')}:{finding.get('cwe', '')}"
)
```

The literal sink becomes `"src/db.py:CWE-89"` — a string the module's own
docstring (`:19-22`) describes as "a `file_path:cwe` placeholder that never
matches". `pass1_symbol` (`:156-195`) then compares it against
`node["qualified_name"]` / `node["name"]`, finds no `sinks` (`:181-183`), and
returns `[]` at `:184`.

## Step 4 — SINK: an empty sweep is reported as a passing sweep

`scripts/sweep-root-causes.py:301` `found = 0 + len(pass2_hits)`; with no
pattern-class hits, `:308-313` gives `mitigated = 0`, `remaining = 0`,
`sweep_revised = False`. `:333` `"sweep_ok": _sweep_ok(0, 0)`, and
`_sweep_ok` (`:198-206`) returns the literal string **`"yes (n/a)"`**.
`"revised_tier": None` (`:331`). The summary dict (`:338-344`) sets
`sweep_incomplete = not graph_ok` — which is `False`, because the *graph* loaded
fine; there is no `sidecar_missing` / `anchor_failed` flag anywhere, and the
script exits 0. Consumers (`prompts/sweep.md:23`, `prompts/verify.md:511`) see a
clean sweep.

## IMPACT

Column 8 of the verification table reads "yes (n/a) — no siblings" for a finding
whose sibling call sites were never actually searched, and the REQ-SWP-006
FULL→MITIGATION downgrade never fires. Every sibling instance of the same root
cause elsewhere in the codebase goes undiscovered and unreported, while the PR
tells the reviewer the sweep completed. A one-character casing difference in a
model-written field is enough.

---

**Exploit test:** [../exploit_tests/test_vuln_058_pass1_anchoring_fails_open_on_sidecar_miss.py](../exploit_tests/test_vuln_058_pass1_anchoring_fails_open_on_sidecar_miss.py)
**Report:** [../README.md](../README.md) — see the [VULN-058 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
