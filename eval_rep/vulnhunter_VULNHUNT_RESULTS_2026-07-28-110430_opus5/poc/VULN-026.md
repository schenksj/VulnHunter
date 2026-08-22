# VULN-026 — The Verdict column is never validated; the documented `NEEDS_REWORK` derivation is unimplemented

> **NOT EXECUTED.** Read-only scan. Static trace + literal payload only.

| Field | Value |
|---|---|
| Severity | Medium |
| CWE | CWE-1284 / missing enforcement of a documented mechanical rule |
| Sink | `vulnhunter-fix/scripts/validate-verification.py:255` (`for idx in range(2, 8)`) and `:283-287` |
| Attacker profile | AP-A via **M** (repo content → LLM → PR body) |
| Entry point | EP-11 — `run-gates.py` Gate 6 (`REQUIRED_GATES`, `run-gates.py:214`) |

## Payload

A well-formed 9-column table declaring `no` for the two load-bearing columns
while asserting a `FULL` verdict:

```markdown
| # | VULN-NNN | Stated vector closed? | Test exercises real attack? | Default fail-closed? | Residual risk documented? | All call sites covered? | Sweep complete? | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | VULN-001 | no | no | n/a | n/a | no | n/a | FULL |
```

Every cell is a *legal* value; the row is well-formed and 9 cells wide.

## Static data-flow trace

```
1. ENTRY: untrusted repo content -> fix-worker LLM -> pr-body-VULN_001.md
   -> run-gates.py:132 -> validate-verification.py:235/240 -> rows == [the row above]

2. HEADER CHECK PASSES:
   -> validate-verification.py:247, :76-82  9 cells, all expected substrings present.

3. THE PER-CELL LOOP STOPS BEFORE THE VERDICT COLUMN:
   -> vulnhunter-fix/scripts/validate-verification.py:255
        for idx in range(2, 8):
      range(2, 8) yields 2..7 — i.e. columns 3 through 8. Index 8 (the "Verdict"
      column) is NEVER visited. Grep confirms `row[8]` appears nowhere in the
      file: after `_check_header` verifies the Verdict *heading* exists
      (:80-82), the Verdict *cell* is read by nothing.

4. `no` / `n/a` CELLS ARE ACCEPTED WITH NO CONSEQUENCE:
   -> validate-verification.py:256   kind = _cell_kind(row[idx])
   -> validate-verification.py:85-92 CELL_NO / CELL_NA match -> "no" / "n/a"
   -> validate-verification.py:257   `if kind == "yes":`  -> not taken
   -> validate-verification.py:267   `elif kind == "unknown":` -> not taken
      Neither branch appends an error. The validator only rejects an
      UNCITED `yes`; it never cross-checks a `no` against the Verdict.

5. COLUMN 7 SHORT-CIRCUITS TOO:
   -> validate-verification.py:281 -> :153
        if _cell_kind(cell) != "yes": return
      A `no` in column 7 makes _check_column7 return immediately, skipping the
      entire REQ-GRA-013 / REQ-GRA-020 caller-coverage substantiation path.

6. PASS:
   -> validate-verification.py:283  errors == []  -> :287 return 0 -> Gate 6 PASS
```

## The rule that is not enforced

`vulnhunter-fix/references/verification-table-rules.md:55-67` states the Verdict
cell is *"mechanically computed, never free-text"* and gives the REQ-GRA-014
derivation table — including **`no` in column 3 or column 4 ⇒ `NEEDS_REWORK`**.
The derivation is documented in the references and implemented nowhere in the
validator.

## Observable effect

A verification table that openly admits *"Stated vector closed? **no**"* and
*"Test exercises real attack? **no**"* is delivered with Verdict `FULL` and Gate
6 reporting pass. The `NEEDS_REWORK` routing that the whole 9-column contract
exists to trigger never fires; the finding is delivered to GitHub as fixed, under
the operator's identity, on top of an explicit in-band admission that it is not.

Secondary effect from step 5: writing `no` in column 7 is a free way to skip the
caller-coverage check entirely — an attacker who cannot satisfy REQ-GRA-013
simply declines to claim coverage and pays no price, because nothing downstream
consumes a `no`.

## Correct behavior

Implement the REQ-GRA-014 derivation: compute the expected verdict from columns
3-8 and reject any row whose stated Verdict cell disagrees; reject a Verdict cell
that is not one of the legal computed values.

---

**Exploit test:** [`exploit_tests/test_vuln_026.py`](../exploit_tests/test_vuln_026.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
