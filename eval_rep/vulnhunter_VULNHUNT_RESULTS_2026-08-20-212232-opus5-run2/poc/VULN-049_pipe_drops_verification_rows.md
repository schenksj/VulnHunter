# VULN-049 — a `|` inside a cell silently drops verification-table rows; Gate 6 passes vacuously

- **Severity:** Medium
- **CWE:** CWE-1284 (improper validation of quantity) / CWE-754 (unchecked exceptional condition) → security-control bypass
- **Phase 2b origin id:** SG-9 LOG VULN-SG9-L1

## Step 1 — ENTRY

A model-written verification cell containing an unescaped pipe. Producer:
`vulnhunter_fix/delivery.py:246`
```python
return "| " + " | ".join([str(index), vuln_id, *data_cells, verdict]) + " |"
```
No `\|` escaping is applied to `data_cells`. Concrete cell value that reaches it:

```
Yes — guard at auth.py:42 (a|b branch covered)
```

Rendered PR-body row (10 fields instead of 9):

```
| 1 | VULN-001 | Yes — guard at auth.py:42 (a|b branch covered) | Yes | Yes | Yes | Yes | Yes | FIXED |
```

## Step 2 — PROPAGATION

- `scripts/run-gates.py:185` — Gate 6 invokes `SCRIPTS / "validate-verification.py"` on the PR body
- `scripts/validate-verification.py:64` — `header_cells = [c.strip() for c in lines[header_idx].strip("|").split("|")]` → `len == 9`
- `scripts/validate-verification.py:69-72`:
```python
cells = [c.strip() for c in line.strip("|").split("|")]
if len(cells) == len(header_cells):
    rows.append(cells)
```
The crafted row splits into **10** cells → the `if` is false → the row is
**discarded with no error, no counter, no warning**.

## Step 3 — SINK

`scripts/validate-verification.py:244-286` — `header, rows = parsed` (`:244`), then
`for row in rows:` (`:250`) runs every citation / column-7 / fail-closed check. With
`rows == []` the loop body never executes; `_check_header` is the only check
that ran; `errors` is empty; `validate()` returns **`0`** (`:287`).

Literal outcome: `validate-verification.py` exits `0` — Gate 6 **green** — for a
PR whose verification table contains zero validated rows.

## IMPACT

The mandatory verification gate (`prompts/verify.md:552`,
`references/remediation-rigor.md:131`) can be made to pass on a fix that was
never verified. REQ-GRA-012 (file:line citations), REQ-GRA-013 (fail-closed
caller coverage) and REQ-GRA-020 are all silently unenforced, and no sibling
gate cross-checks the row count against the finding count. An unverified —
possibly non-fixing or regression-introducing — security patch ships with a
green attestation.

---

**Exploit test:** [../exploit_tests/test_vuln_049_pipe_drops_verification_rows.py](../exploit_tests/test_vuln_049_pipe_drops_verification_rows.py)
**Report:** [../README.md](../README.md) — see the [VULN-049 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
