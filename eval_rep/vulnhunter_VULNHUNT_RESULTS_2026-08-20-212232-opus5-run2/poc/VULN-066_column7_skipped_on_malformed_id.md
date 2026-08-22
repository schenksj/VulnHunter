# VULN-066 — Column-7 coverage check skipped when the VULN-id cell is malformed

- **Severity:** Medium (Phase 2b recalibrated down from High — same gate-honesty impact
  class as VULN-065)
- **CWE:** CWE-693 (Protection Mechanism Failure) / CWE-390 (Detection of Error Condition
  Without Action)
- **Phase 2b origin:** SG-11 LOG VULN-L04 (phase2b_output.md:366)

## Step 1 — ENTRY (attacker-controlled value)

The model writes the `Vuln` cell of the verification row. Concrete payload — an id that does
**not** match `VULN-(\d+)`:

```
VULN-ABC
```

Full row reaching the parser:

```
| 1 | VULN-ABC | yes (README.md:1) | yes (README.md:1) | yes (README.md:1) | n/a | yes | n/a | FULL |
```

Note column 7 (`All call sites covered?`, index 6) is the bare literal `yes` — no callers
enumerated, no citation, no sidecar backing.

## Step 2 — PROPAGATION: `vuln_id` becomes `None`

`vulnhunter-fix/scripts/validate-verification.py:249-253`

```python
vuln_re = re.compile(r"VULN-(\d+)", re.IGNORECASE)
for row in rows:
    m = vuln_re.search(row[1])
    row_label = f"row {row[0] or '?'} ({m.group(0) if m else 'no VULN id'})"
    vuln_id = m.group(0).upper() if m else None
```

`"VULN-ABC"` has no digits → `m is None` → `vuln_id = None`. **No error is appended** for the
unparseable id.

## Step 3 — SINK #1: the coverage check is gated on the id

`vulnhunter-fix/scripts/validate-verification.py:270-281`

```python
if vuln_id:
    ...
    _check_column7(row[6], sidecar, result, errors, row_label)
```

`_check_column7` has exactly one call site (`:281`). With `vuln_id = None` the whole branch is
skipped, so the fail-closed logic added specifically to stop fabricated coverage cells
(comment at `:271-278`) never runs.

## Step 4 — SINK #2: column 7 is exempt from the citation requirement

`vulnhunter-fix/scripts/validate-verification.py:255-261`

```python
for idx in range(2, 8):
    kind = _cell_kind(row[idx])
    if kind == "yes":
        if not _extract_citations(row[idx]) and idx != 6:
            errors.append(... "'yes' but missing file:line citation (REQ-GRA-012)")
```

`idx == 6` is column 7. The `and idx != 6` clause exempts it from needing any citation —
sound only because `_check_column7` was supposed to cover it. With both suppressed, the bare
literal `yes` in column 7 passes with **zero evidence and zero errors**, and `validate()`
returns 0 (`:287`).

## IMPACT

A one-character change to the id cell (`VULN-001` → `VULN-ABC`) turns off the only check that
a fix covers all call sites of the vulnerable function. The PR then claims complete caller
coverage — the claim a reviewer most relies on for "is this fix actually complete?" — with no
sidecar backing, no enumerated callers, and a green Gate 6.

---

**Exploit test:** [../exploit_tests/test_vuln_066_column7_skipped_on_malformed_id.py](../exploit_tests/test_vuln_066_column7_skipped_on_malformed_id.py)
**Report:** [../README.md](../README.md) — see the [VULN-066 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
