# VULN-030 — `confidence == "low"` skips the caller-superset check, returning `yes (grep_fallback)`

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-863 (Incorrect Authorization) — a coverage attestation granted without the check that backs it |
| **Sink** | `vulnhunter-fix/vulnhunter_fix/delivery.py:185` |
| **Attacker** | AP-A |
| **PoC file** | `poc/VULN-030.md` |
| **Test** | `exploit_tests/test_vuln_030.py` |

## The defect

```python
# delivery.py:174-199
def _column7_cell(graph_callers, routed_callers, sidecar_confidence):
    routed = set(routed_callers or ())
    graph = list(graph_callers or ())
    if not graph:
        return "n/a"
    if not routed.issuperset(set(graph)) and sidecar_confidence == "high":   # <-- :185
        return "no"

    total = len(graph)
    ordered = sorted(graph)
    if total <= 20:
        listed = " ".join(f"({c})" for c in ordered)
        anno = " (grep_fallback)" if sidecar_confidence == "low" else ""
        return f"yes{anno} {listed}".strip()
    ...
```

The predicate is `not superset AND confidence == "high"`. The `and` makes the
**correctness test conditional on the confidence label**. When
`sidecar_confidence == "low"`, the left operand is never allowed to produce a
`"no"` — the function falls straight through to the `yes`-emitting branch and
merely annotates it `(grep_fallback)`.

The intent (REQ-GRA-020) is that low confidence *relaxes matching strictness*.
The implementation instead *suppresses the check outright*. Low confidence is
exactly the regime where unrouted callers are most likely — the grep fallback is
the degraded path — so the check is disabled precisely when it matters most.

`sidecar_confidence` is set to `"low"` automatically whenever graphify is
unavailable or its extraction fails: `graph/build.py:119-120` (`ImportError`),
`:128-130` (`detect` raised), `:133-139` (no code files found), `:158-160`
(`extract` raised) all `return None` → `build_graph` (`:323`) →
`fallback.build_fallback_graph` → `confidence="low"` (`fallback.py:79`).

## Concrete attacker input

```python
graph_callers  = ["src/a.py:caller_one", "src/b.py:caller_two", "src/c.py:caller_three"]
routed_callers = ["src/a.py:caller_one"]          # only 1 of 3 callers touched by the fix
sidecar_confidence = "low"
```

Two of the three call sites of the vulnerable sink are **not** routed through the
fix — they remain exploitable after the PR merges.

`sidecar_confidence == "low"` requires no attacker action beyond making graphify
extraction fail, which AP-A can force from repo content alone — e.g. commit only
files with suffixes outside `SUPPORTED_LANGUAGE_SUFFIXES` alongside the real
source so `graphify.detect` returns no code files (`build.py:133-139`), or ship a
source tree graphify's parser rejects.

## Source → sink trace

1. **ENTRY**: AP-A repo content causes graphify extraction to fail.
   → `graph/build.py:126-139  graphify_detect(root)` returns no `code` files
   → `:139  return None`
   → `graph/build.py:323  return build_fallback_graph(root, content_hash)`
   → `graph/fallback.py:79  confidence="low"`

2. **PROPAGATION**: confidence rides the sidecar to delivery.
   → sweep/verify writes `sidecar_confidence = "low"` into the row dict
   → `delivery.py:271  sidecar_confidence=r.get("sidecar_confidence", "high")`
   → `delivery.py:243  col7 = _column7_cell(graph_callers, routed_callers, "low")`

3. **SINK**: `delivery.py:185`
   → `routed.issuperset({"src/a.py:caller_one","src/b.py:caller_two","src/c.py:caller_three"})`
     is **False**, so `not routed.issuperset(...)` is **True**
   → `sidecar_confidence == "high"` is **False**
   → `True and False` ⇒ **False** — the `return "no"` at `:186` is skipped
   → falls to `:190-193`, `total == 3 <= 20`
   → **returns** `"yes (grep_fallback) (src/a.py:caller_one) (src/b.py:caller_two) (src/c.py:caller_three)"`

4. **PROPAGATION into the verdict**:
   → `delivery.py:243-245  data_cells = (..., col7, sweep_ok)` → `_derive_verdict(data_cells)`
   → `delivery.py:207  is_yes(v)` is `v.strip().lower().startswith("yes")` — the
     `(grep_fallback)` annotation does **not** prevent the `yes` prefix match
   → `delivery.py:222-225  yes_or_na(callers_covered)` is True
   → with the other cells at `yes`, `_derive_verdict` returns **`"FULL"`**

5. **IMPACT**: the verification table asserts `All call sites covered? = yes` and
   `Verdict = FULL` for a fix that routes **1 of 3** call sites. The two
   unmitigated call sites of the vulnerable sink survive the merge, and the
   `MITIGATION` downgrade that REQ-GRA-013/014 exists to force never happens.
   Had the identical input carried `confidence="high"`, the same function would
   have returned `"no"` and `_derive_verdict` would have produced `NEEDS_REWORK`.

## Why this is not merely a code smell

The same inputs produce opposite security verdicts based only on a
self-reported quality label that the attacker can force. Nothing downstream
re-derives call-site coverage: `validate-verification.py`'s column-7 handling
(`_check_column7`) validates the *citation shape* of the cell, not whether the
enumerated callers were actually routed.

---

**Exploit test:** [`exploit_tests/test_vuln_030.py`](../exploit_tests/test_vuln_030.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
