# VULN-061 — Markdown `|` delimiter injection drops a row from its own validator

- **Severity:** Medium
- **CWE:** CWE-116 (Improper Encoding or Escaping of Output) / CWE-1289 (Improper Validation of Unsafe Equivalence)
- **Phase 2b origin:** SG-11 INJ VULN-INJ-003 (phase2b_output.md:361)

## Step 1 — ENTRY (attacker-controlled value)

The model authoring the fix supplies verification-row cells. Concrete payload in the
`sweep_ok` cell:

```
yes (a.py:1) | no | no
```

Reaches `render_verification_row(index=1, vuln_id="VULN-001", cells6=("yes (a.py:1)", "yes (a.py:1)", "yes (a.py:1)", "n/a", "yes (a.py:1) | no | no", ""))`.

## Step 2 — PROPAGATION: no escaping in the producer

`vulnhunter-fix/vulnhunter_fix/delivery.py:246`

```python
return "| " + " | ".join([str(index), vuln_id, *data_cells, verdict]) + " |"
```

`" | ".join(...)` performs **zero** escaping of an embedded `|`. The 9-cell row is
emitted as a **11-cell** Markdown line.

## Step 3 — PROPAGATION: the row is written into the PR body

`render_verification_table` (`delivery.py:249-278`) is the sole producer; the string
lands verbatim in the PR body Markdown handed to Gate 6.

## Step 4 — SINK: the validator silently discards the row

`vulnhunter-fix/scripts/validate-verification.py:70-72`

```python
cells = [c.strip() for c in line.strip("|").split("|")]
if len(cells) == len(header_cells):
    rows.append(cells)
```

`len(cells) == 11 != 9` → the row is **dropped with no error**. Literal line reaching the sink:

```
| 1 | VULN-001 | yes (a.py:1) | yes (a.py:1) | yes (a.py:1) | n/a | n/a | yes (a.py:1) | no | no | FULL |
```

Because the row never enters `rows`, it is never citation-checked (`:255-266`) and never
column-7-checked (`:270-281`). If every row carries a `|`, `rows == []`, the `for row in rows`
loop at `:250` never executes, `errors` stays empty, and `validate()` returns **0** at `:287`.

## IMPACT

A single `|` character in any model-authored cell removes that finding's row from every
Gate 6 honesty check — fabricated `file:line` citations, unverifiable caller coverage, and
uncoverable claims all ship with `rc=0`. With one `|` per row the entire verification table
is validated as an empty set and Gate 6 passes vacuously, so a PR whose security claims are
wholly unsubstantiated is merged as "verified".

---

**Exploit test:** [../exploit_tests/test_vuln_061_markdown_pipe_row_drop.py](../exploit_tests/test_vuln_061_markdown_pipe_row_drop.py)
**Report:** [../README.md](../README.md) — see the [VULN-061 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
