# VULN-025 — Verification-table rows with a mismatched cell count are silently dropped

> **NOT EXECUTED.** Read-only scan. Static trace + literal payload only.

| Field | Value |
|---|---|
| Severity | Medium |
| CWE | CWE-1284 (improper validation of specified quantity in input) / validation fail-open |
| Sink | `vulnhunter-fix/scripts/validate-verification.py:71-72` (`_parse_table`) |
| Attacker profile | AP-A via **M** (repo content → LLM → PR body) |
| Entry point | EP-11 — `run-gates.py` Gate 6 (`REQUIRED_GATES`, `run-gates.py:214`) |

## Payload

A PR body whose verification table has a correct 9-cell header and **exactly one
data row carrying a 10th, empty trailing cell**:

```markdown
| # | VULN-NNN | Stated vector closed? | Test exercises real attack? | Default fail-closed? | Residual risk documented? | All call sites covered? | Sweep complete? | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | VULN-001 | yes | yes | yes | yes | yes | yes | FULL | |
```

Note the trailing `| |`. Every cell is an *uncited* `yes` — each one would
normally produce a REQ-GRA-012 error at `validate-verification.py:258-261`, and
the `yes` in column 7 would produce a REQ-GRA-013 error at `:156`.

## Static data-flow trace

```
1. ENTRY: untrusted repo content -> fix-worker LLM -> pr-body-VULN_001.md
   -> run-gates.py:132  -> validate-verification.py:235  text = pr_body.read_text(...)

2. HEADER LOCATED (the header itself is well-formed, so the table IS found):
   -> validate-verification.py:59-62   header_idx found via EXPECTED_HEADERS[2:6] substring test
   -> validate-verification.py:65      header_cells -> 9 entries

3. SINK — the silent drop:
   -> validate-verification.py:67-72
        for line in lines[header_idx + 2:]:
            if not line.strip().startswith("|"): break
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) == len(header_cells):
                rows.append(cells)
        # <-- NO `else`. A row with a different cell count is discarded with
        #     no error, no warning, and no record.

      "| 1 | VULN-001 | yes | ... | FULL | |".strip("|") splits into 10 cells,
      10 != 9, so the row is dropped. rows == [].

4. EVERY PER-ROW CHECK IS SKIPPED:
   -> validate-verification.py:250   `for row in rows:` iterates zero times
      - the citation check at :255-266 never runs
      - the column-7 caller-coverage check at :270-281 never runs

5. VACUOUS PASS:
   -> validate-verification.py:246-247  errors == []  (only _check_header ran,
      and the header IS valid)
   -> validate-verification.py:283      `if errors:` False
   -> validate-verification.py:287      return 0   -> Gate 6 reports PASS
```

## Observable effect

Gate 6 — the mechanical honesty gate for REQ-GRA-011..014 and REQ-GRA-020 —
returns 0 over a table it never examined. The PR ships under the operator's
GitHub identity carrying a verification table full of **uncited, unsubstantiated
`yes` claims**, with `pass: true`.

The evidence is not even hidden from the human reviewer in a suspicious way:
GitHub's markdown renderer truncates a row to the header width, so a row with one
extra empty trailing cell renders **identically to a valid row**. The reviewer
sees a normal, fully-populated 9-column verification table; the validator saw
nothing at all.

Scaling to a multi-finding cluster PR: adding the trailing `| |` to *every* data
row drops every row, and `errors` stays empty regardless of how many fabricated
verdicts the table contains.

This is the consumer half of a producer/consumer pair — `vulnhunter_fix/delivery.py:246`
(VULN-029, other batch) builds these rows with `" | ".join(...)` and no `|`
escaping, so a finding title containing a literal `|` produces exactly this
cell-count mismatch without the model intending it.

## Correct behavior

A data row whose cell count differs from the header must be an **error**
(rc 1), not a silent skip. Additionally, a table with zero usable data rows must
fail closed rather than return 0.

---

**Exploit test:** [`exploit_tests/test_vuln_025.py`](../exploit_tests/test_vuln_025.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
