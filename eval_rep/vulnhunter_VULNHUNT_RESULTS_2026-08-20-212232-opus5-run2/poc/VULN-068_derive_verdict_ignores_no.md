# VULN-068 — `_derive_verdict` ignores `no` on caller-coverage and sweep columns

- **Severity:** Medium
- **CWE:** CWE-1023 (Incomplete Comparison with Missing Factors)
- **Phase 2b origin:** SG-11 LOG VULN-L11 (phase2b_output.md:373), CONFIRMED with reduced scope

**Scope note:** the `|`-escaping half of the original finding is the producer side of
VULN-061 (`delivery.py:246` ↔ `validate-verification.py:71`) and is not re-scored here. This
PoC covers the second, independent half.

## Step 1 — ENTRY (attacker-controlled value)

The verification row cells. Concrete payload — the fix honestly admits it does **not** cover
all call sites and did **not** complete the sweep:

```python
render_verification_row(
    1, "VULN-001",
    ("yes (a.py:1)",   # stated_closed
     "yes (a.py:1)",   # test_real
     "yes (a.py:1)",   # fail_closed
     "yes (a.py:1)",   # residual_doc
     "no",             # sweep_ok
     ""),
    graph_callers=["a.py:f", "b.py:g"],
    routed_callers=["a.py:f"],          # b.py:g NOT covered
    sidecar_confidence="high",
)
```

## Step 2 — PROPAGATION: column 7 correctly renders `no`

`vulnhunter-fix/vulnhunter_fix/delivery.py:180-181`

```python
if not routed.issuperset(set(graph)) and sidecar_confidence == "high":
    return "no"
```

`{"a.py:f"}` is not a superset of `{"a.py:f","b.py:g"}` → `col7 = "no"`. So both
`callers_covered = "no"` and `sweep_ok = "no"` enter `_derive_verdict` at
`delivery.py:244-245`.

## Step 3 — SINK: neither `no` is examined

`vulnhunter-fix/vulnhunter_fix/delivery.py:215-220` — the early `NEEDS_REWORK` block:

```python
if is_no(stated_closed):  return "NEEDS_REWORK — stated vector not closed"
if is_no(test_real):      return "NEEDS_REWORK — test does not exercise real attack"
if is_no(residual_doc):   return "NEEDS_REWORK — non-FULL tier missing residual documentation"
```

`is_no(callers_covered)` and `is_no(sweep_ok)` are **absent**. The `FULL` branch (`:223-224`)
does consult them via `yes_or_na`, so it correctly declines. But the `MITIGATION` branch
immediately below does not:

`vulnhunter-fix/vulnhunter_fix/delivery.py:226-228`

```python
if (is_yes(stated_closed) and is_yes(test_real) and is_yes(fail_closed)
        and is_yes(residual_doc)):
    return "MITIGATION"
```

Four `yes` values suffice. The literal verdict string reaching the rendered row (`:246`) is
`MITIGATION`.

## Step 4 — Rendered output

```
| 1 | VULN-001 | yes (a.py:1) | yes (a.py:1) | yes (a.py:1) | yes (a.py:1) | no | no | MITIGATION |
```

`_derive_verdict` has exactly one call site (`:245`) and `render_verification_row` one
(`:260`), so this is the only verdict the pipeline can produce for these inputs.

## IMPACT

A row that states in plain text "all call sites covered = **no**" and "sweep complete = **no**"
is machine-classified `MITIGATION`, which is a **shipping** verdict: `pr_draft_state_for_tier`
(`delivery.py:165-167`) opens MITIGATION as Ready-for-review, not Draft. A fix that patches
one of several call sites — leaving the vulnerability live at the others — is auto-verified
and opened for merge, and the two columns that say so are ignored by the very function that
reads them.

---

**Exploit test:** [../exploit_tests/test_vuln_068_derive_verdict_ignores_no.py](../exploit_tests/test_vuln_068_derive_verdict_ignores_no.py)
**Report:** [../README.md](../README.md) — see the [VULN-068 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
