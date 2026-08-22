# VULN-072 — `_column7_cell` emits `yes` for unrouted callers under `confidence == "low"`

- **Severity:** Low (recalibrated from Medium — downstream validator recovers the common case)
- **CWE:** CWE-1284 (Improper Validation of Specified Quantity in Input) / CWE-693
- **Phase 2b origin:** SG-11 NAV VULN-SG11-004 (phase2b_output.md:380)

## Static Data Flow Trace

### Step 1 — ENTRY (attacker-controlled input VALUE)
The graph sidecar produced for the finding carries:
```json
{"callers_of_sink": ["src/a.py:handler", "src/b.py:worker"], "confidence": "low"}
```
and the fix result reports only:
```json
{"callers_routed_through_fix": ["src/a.py:handler"]}
```
`src/b.py:worker` is a live, *unrouted* call site of the vulnerable sink.

### Step 2 — PROPAGATION: row renderer calls the cell producer
`vulnhunter-fix/vulnhunter_fix/delivery.py:243`
```python
    col7 = _column7_cell(graph_callers, routed_callers, sidecar_confidence)
```

### Step 3 — PROPAGATION: superset test is gated on high confidence
`vulnhunter-fix/vulnhunter_fix/delivery.py:185-186`
```python
    if not routed.issuperset(set(graph)) and sidecar_confidence == "high":
        return "no"
```
`routed = {"src/a.py:handler"}` is **not** a superset of
`{"src/a.py:handler", "src/b.py:worker"}`, but `sidecar_confidence == "low"`,
so the `"no"` return is skipped entirely.

### Step 4 — SINK: literal `yes` string emitted
`vulnhunter-fix/vulnhunter_fix/delivery.py:190-194` falls through to the
`total <= 20` branch and returns the literal:
```
yes (grep_fallback) (src/a.py:handler) (src/b.py:worker)
```
This `yes` cell then flows to `_derive_verdict` (`delivery.py:245`) as
`callers_covered`, satisfying `yes_or_na` at `:226` and producing `FULL`.

### Step 4b — Second defect on the same function
`vulnhunter-fix/vulnhunter_fix/delivery.py:183-184`
```python
    if not graph:
        return "n/a"
```
An empty `graph_callers` list is returned as `n/a` regardless of cause — a
genuine leaf sink and a graph-build outage are rendered identically, and `n/a`
short-circuits `_check_column7` (see VULN-071).

### Step 5 — Partial downstream recovery (why severity is Low)
`vulnhunter-fix/scripts/validate-verification.py:218-226` independently
recomputes `graph_tokens - routed_tokens` under low confidence and raises an
error on any miss. The producer's `yes` therefore survives only when the
`(basename, symbol.lower())` tokens collide — e.g. graph caller
`src/b.py:Worker` vs routed `vendor/b.py:worker`, both tokenizing to
`("b.py", "worker")` at `validate-verification.py:139-142` — or when the row
carries no `VULN-nnn` id so `_check_column7` is never reached (`:270`).

## IMPACT
The producer of the PR verification table affirmatively asserts complete call
site coverage for a sink that still has unrouted callers. Where the token
collision above holds (or the row lacks an id), the claim reaches the reviewer
unchallenged and a partially-fixed vulnerability is signed off as `FULL`.

## Fix strategy

**Strategy.** Make the superset test unconditional in `_column7_cell` — coverage is a
fact about routing, not about how the graph was built — and distinguish "graph
unavailable" from "leaf sink" so the two are never rendered as the same cell.

**Files to change.**
- `vulnhunter-fix/vulnhunter_fix/delivery.py:185-186` — drop the
  `and sidecar_confidence == "high"` conjunct so any non-superset returns `"no"`;
  keep `(grep_fallback)` purely as a provenance annotation on the `yes` path.
- `vulnhunter-fix/vulnhunter_fix/delivery.py:183-184` — take an explicit
  `graph_available: bool` (or accept `None` vs `[]` as distinct) and return
  `"no (graph unavailable)"` for an outage, reserving `"n/a (no callers)"` for a
  confirmed leaf.
- `vulnhunter-fix/scripts/validate-verification.py:139-142` — make
  `_tokenize_caller` collision-resistant: keep the repo-relative directory in the
  token instead of `Path(file).name`, so `src/b.py` and `vendor/b.py` stay distinct.

**Why this works.** The producer currently downgrades a *correctness* check on the
basis of a *confidence* signal about a different property (call-graph completeness).
Decoupling them means the affirmative `yes` is only ever emitted when routing is
actually a superset, so the forged claim never enters the pipeline — and hardening
the tokenizer closes the residual escape in the independent downstream recomputation.

---

**Exploit test:** [../exploit_tests/test_vuln_072_column7_cell_low_confidence_yes.py](../exploit_tests/test_vuln_072_column7_cell_low_confidence_yes.py)
**Report:** [../README.md](../README.md) — see the [VULN-072 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
