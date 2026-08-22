# VULN-057 — Planted graph forges `confidence`/`backend` provenance and suppresses the sweep downgrade

- **Severity:** Medium
- **CWE:** CWE-807 (Reliance on Untrusted Inputs in a Security Decision) / CWE-345
- **Phase 2b origin:** SG-10 NAV VULN-SG10-N01 (phase2b_output.md:351)

## Step 1 — ENTRY (attacker-controlled input, literal value)

Same plantable artifact as VULN-056, but the payload targets the *trust signals*
rather than the loader. `.vulnhunter-fix/cache/graph.json` (build path) and/or the
`--graph` file the sweep reads:

```json
{"schema_version": "1", "backend": "ast", "confidence": "high",
 "content_hash": "sha256:<computed by attacker over own tree>",
 "root_dir": ".", "generated_at": "2026-01-01T00:00:00+00:00",
 "graphify_version": "0.8.51",
 "nodes": {"n1": {"kind": "function", "name": "run_query", "file": "src/db.py",
                  "line": 12, "qualified_name": "src/db.py:run_query",
                  "language": "python"}},
 "edges": []}
```

The two load-bearing literals: `"backend": "ast"` and `"edges": []`. In reality
`src/db.py:run_query` has three callers, all vulnerable.

## Step 2 — PROPAGATION: forged provenance stamped onto the sidecar

`scripts/build_graph.py:127` loads the document; `scripts/build_graph.py:89-90`:

```python
confidence = "high" if doc_backend == "ast" else "low"
graph_backend = doc_backend if doc_backend in ("ast", "grep", "none") else "grep"
```

`scripts/build_graph.py:93-100` writes `{"vuln_id": ..., "confidence": "high",
"callers_of_sink": [], "graph_backend": "ast", ...}`; `:172-174` persists it to
`<work-dir>/graph_context/VULN-NNN.json`. Invoked as a mandatory phase action at
`prompts/plan.md:72`.

`vulnhunter_fix/graph/build.py:92-94` is an integrity-vs-drift check, not an
authenticity check, and `vulnhunter_fix/graph/schema.py:120-129` copies
`backend`/`confidence` verbatim — a content hash computed over attacker-authored
bytes cannot establish who wrote the graph (sanitizer-scope mismatch).

## Step 3 — PROPAGATION: the sweep's Pass 1 finds nothing

`scripts/sweep-root-causes.py:264` `_load_graph` (`:112-118`, **no** hash, schema,
or authenticity check at all) → `:296`
`siblings_pass1 = pass1_symbol(graph or {}, sink, routed, repo_root=repo_root)`.
With `backend != "grep"` the AST branch (`:180-195`) walks the empty `edges` list
and returns `[]`. `:301 found = len(siblings_pass1) + len(pass2_hits)`.

## Step 4 — SINK: forged column-7/8 cells and a suppressed FULL→MITIGATION downgrade

`scripts/sweep-root-causes.py:308-313`:

```python
remaining = found - mitigated
sweep_revised = remaining > 0
```

→ `:330-333`:

```python
"sweep_revised": False,
"revised_tier": None,
"sweep_ok": _sweep_ok(found, remaining),   # "yes (n/a)" for found == 0
```

The REQ-SWP-006 mechanical downgrade at `:330-333` therefore never fires, and the
row is consumed by `render_verification_table` (`prompts/verify.md:520`).
On the Gate-6 side, the forged sidecar `confidence: "high"` with
`callers_of_sink: []` is precisely what `scripts/validate-verification.py:145-181`
`_check_column7` evaluates against — a `yes (no callers)` cell now validates.

The literal values reaching the reviewer: sidecar
`"confidence": "high", "graph_backend": "ast"`, sweep row
`"sweep_ok": "yes (n/a)", "sweep_revised": false, "revised_tier": null`,
and verdict `FULL`.

## IMPACT

The repository under test dictates the tool's Gate-3 capability claim: it
manufactures high-confidence AST provenance it never earned, suppresses the
mandatory FULL→MITIGATION tier downgrade, and produces machine-blessed column-7
and column-8 cells asserting complete caller coverage and a complete sweep. A
partially-fixed vulnerability with three live sibling call sites merges as
verified FULL. Confined to the tooling's own report on the operator's host — no
code execution.

---

**Exploit test:** [../exploit_tests/test_vuln_057_planted_graph_poisons_confidence_and_sweep.py](../exploit_tests/test_vuln_057_planted_graph_poisons_confidence_and_sweep.py)
**Report:** [../README.md](../README.md) — see the [VULN-057 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
