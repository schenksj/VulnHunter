# VULN-034 — Missing triage sidecar silently yields a never-matching sink; `sweep_incomplete` tracks only the graph

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-306 (Missing Authentication for Critical Function) — an attestation emitted without the check it attests to |
| **Sink** | `vulnhunter-fix/scripts/sweep-root-causes.py:341` (`"sweep_incomplete": not graph_ok`) |
| **Attacker** | AP-A via trust-M |
| **PoC file** | `poc/VULN-034.md` |
| **Test** | `exploit_tests/test_vuln_034.py` |

## The defect

The module docstring states the precondition explicitly (`sweep-root-causes.py:17-23`):

> `sink_symbol` … Sweep loads the triage sidecar for each finding and reads
> `sink_symbol` from there; falls back to any `sink_symbol` on the result …
> and finally to a `file_path:cwe` placeholder **that never matches** — so
> pass-1 anchoring is only correct when the sidecar exists.

The code implements exactly that, and then **fails to report it**:

```python
# sweep-root-causes.py:283-296
triage = _load_triage_sidecar(triage_dir, finding.get("vuln_id", ""))
sink = (
    triage.get("sink_symbol")
    or finding.get("sink_symbol")
    or f"{finding.get('file_path', '')}:{finding.get('cwe', '')}"   # never-matching placeholder
)
...
siblings_pass1 = pass1_symbol(graph or {}, sink, routed, repo_root=repo_root)

# sweep-root-causes.py:337-343
return {
    "generated_by": "sweep-root-causes.py",
    "fallback_only": fallback_only,
    "graph_ok": graph_ok,
    "sweep_incomplete": not graph_ok,        # <-- :341  graph only
    "rows": rows,
}
```

`--triage-dir` is **optional** (`:353-354  ap.add_argument("--triage-dir", default=None, ...)`),
and `_load_triage_sidecar` returns `{}` for a `None` dir (`:144-145`) or a missing
file (`:147-148`). The incompleteness signal at `:341` is `not graph_ok` and
nothing else — a missing sidecar, a missing `--triage-dir`, and a placeholder
sink are all invisible. `main()` at `:361-368` gates its non-zero exit on that
same single flag, so the run exits **0**.

The asymmetry is the finding: the 12-seg review that produced `graph_ok` reasoned
"a `None` graph means Pass-1 anchoring is impossible, so the sweep is INCOMPLETE
and must fail closed" (`:265-267`). A placeholder sink makes Pass-1 anchoring
*equally* impossible — and is not represented at all.

## Concrete attacker input

The operator's invocation (the common case — `--triage-dir` is optional and the
help text merely calls it "required for reliable Pass-1 anchoring"):

```
sweep-root-causes.py --repo-root /repo --results-dir /w/results \
                     --graph /w/cache/graph.json --patterns /w/sweep-patterns.md \
                     --out /w/sweep.json
```

…with a valid, parseable `graph.json` and a `*_result.json` carrying no
`sink_symbol`:

```json
{
  "vuln_id": "VULN-001", "status": "VERIFIED_FULL",
  "file_path": "src/app.py", "cwe": "CWE-89", "root_cause": "unparameterized query",
  "completeness_tier": "FULL", "residual_vectors": [], "tier_judgment": {},
  "callers_routed_through_fix": [], "callers_not_routed": []
}
```

AP-A steers this by ensuring the fix-writing LLM omits the sidecar — nothing in
`result-schema.json` requires `sink_symbol`, and nothing validates that a
sidecar exists for each result.

## Source → sink trace

1. **ENTRY**: sweep runs with `--triage-dir` absent (or with a triage dir that
   has no file for this `vuln_id`).
   → `:271  triage_dir = Path(args.triage_dir) if getattr(args, "triage_dir", None) else None` ⇒ `None`

2. **SIDECAR LOOKUP RETURNS EMPTY**:
   → `:283  triage = _load_triage_sidecar(None, "VULN-001")`
   → `:144-145  if not triage_dir or not vuln_id: return {}` ⇒ `{}`

3. **SINK DEGRADES TO PLACEHOLDER**:
   → `:284-288` — `triage.get("sink_symbol")` is `None`;
     `finding.get("sink_symbol")` is `None`; the `or` chain falls through
   → `sink == "src/app.py:CWE-89"` — the literal placeholder the docstring calls
     "never matches"

4. **PASS 1 FINDS NOTHING (for the wrong reason)**:
   → `:296  pass1_symbol(graph, "src/app.py:CWE-89", [], repo_root=repo_root)`
   → AST path: `:181-182` looks for nodes whose `qualified_name == "src/app.py:CWE-89"`
     or whose `name == "CWE-89"` — no such symbol exists in any real codebase
   → `:183-184  if not sinks: return []`
   → `siblings_pass1 == []`

5. **SINK (the attestation)**:
   → `:302  found = 0 + len(pass2_hits)`; with an unmapped/empty pattern set
     (see VULN-035) `found == 0`
   → `:312  remaining = 0`; `:313  sweep_revised = False`; `:331  revised_tier = None`
   → `:333  "sweep_ok": _sweep_ok(0, 0)` → `:205-206  return "yes (n/a)"`
   → `:319  "pattern": "graph+regex"` (because `fallback_only` is `False` — the
     graph was fine) and `:322  "captured_annotation": ""`
   → `:341  "sweep_incomplete": not graph_ok` ⇒ **`False`** — `graph_ok` is `True`
   → `:361  if result.get("sweep_incomplete")` ⇒ False ⇒ `:369-370` prints
     `{"status": "ok", ...}` and **returns 0**

6. **PROPAGATION TO THE VERDICT**:
   → `sweep_ok = "yes (n/a)"` → `delivery.py:267  r.get("sweep_ok", "n/a")`
   → `delivery.py:244  data_cells` → `:245 _derive_verdict`
   → `:213  is_na("yes (n/a)")` is False but `:207  is_yes(...)` is True ⇒
     `yes_or_na(sweep_ok)` True
   → with the other cells `yes`, `:223-225` returns **`FULL`**

7. **IMPACT**: the sweep artifact asserts a completed, graph-anchored, zero-sibling
   sweep (`sweep_incomplete: false`, `graph_ok: true`, `pattern: "graph+regex"`,
   `sweep_ok: "yes (n/a)"`, exit 0) for a run in which **Pass-1 anchoring never
   executed against a real symbol**. Every sibling occurrence of the root cause
   elsewhere in the codebase survives remediation, and REQ-SWP-006's mechanical
   `FULL → MITIGATION` downgrade never fires. The operator has no signal — no
   stderr line, no non-zero exit, no flag in the JSON — that anything degraded.

## Why this is not merely a code smell

This is the "configuration-provable" class: the vulnerability is the *absence* of
a control. The artifact is a security attestation consumed mechanically by
`delivery.py:_derive_verdict`; its `sweep_incomplete` field is the only channel
by which a degraded sweep can be detected, and it is wired to the wrong
precondition. The docstring at `:17-23` proves the authors knew the placeholder
never matches — the gap is that the knowledge never reached the output.

---

**Exploit test:** [`exploit_tests/test_vuln_034.py`](../exploit_tests/test_vuln_034.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
