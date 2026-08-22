# VULN-071 — Coverage gate silently skipped via `n/a`; Verdict cell never validated

- **Severity:** Medium
- **CWE:** CWE-390 (Detection of Error Condition Without Action) / CWE-693 (Protection Mechanism Failure)
- **Phase 2b origin:** SG-11 NAV VULN-SG11-003 (phase2b_output.md:379)

## Static Data Flow Trace

### Step 1 — ENTRY (attacker-controlled input VALUE)
An agent-authored PR body table row is fed to `validate-verification.py`. The
attacker-controlled cell values are literal strings in the markdown table:

```
| 1 | VULN-001 fix | Yes (`a.py:10`) | Yes (`a.py:11`) | Yes (`a.py:12`) | n/a | n/a | n/a | FULL |
```

Column 7 (`All call sites covered?`) is the literal string `n/a`; column 9
(`Verdict`) is the literal string `FULL`.

### Step 2 — PROPAGATION: row parsed and iterated
`vulnhunter-fix/scripts/validate-verification.py:255`
```python
for idx in range(2, 8):
```
The loop upper bound is `8`, so indices 2..7 are checked. Index **8** — the
`Verdict` cell — is never passed to `_cell_kind` and never cross-checked
against the six data cells. The literal `FULL` is accepted verbatim even when
the data cells do not derive it.

### Step 3 — PROPAGATION: column-7 cell handed to the coverage gate
`vulnhunter-fix/scripts/validate-verification.py:282`
```python
_check_column7(row[6], sidecar, result, errors, row_label)
```

### Step 4 — SINK: coverage gate returns without any check
`vulnhunter-fix/scripts/validate-verification.py:152-154`
```python
    if _cell_kind(cell) != "yes":
        return
```
`_cell_kind("n/a")` returns `"n/a"` (`:90-91`), so the function returns
immediately. Every downstream control is bypassed:
- the fail-closed "no sidecar available" error at `:155-157`
- the unsubstantiated-leaf check at `:173-179`
- the strict/token caller match at `:208-232`

`errors` stays empty, `validate()` returns `0` (`:288`), and the PR body is
accepted.

### Step 5 — SINK (second hole): verdict derivation has no `no` branch
`vulnhunter-fix/vulnhunter_fix/delivery.py:202-231` `_derive_verdict` early-exits
on `is_no(stated_closed)`, `is_no(test_real)`, `is_no(residual_doc)` — but there
is **no** `is_no(callers_covered)` and **no** `is_no(sweep_ok)` branch. With
`callers_covered == "no"` the `yes_or_na` test at `:226` fails, the MITIGATION
test at `:228-229` matches on the first four cells, and the function returns
the literal `"MITIGATION"` for a fix whose call sites are explicitly *not*
covered.

## IMPACT
An automated fix agent (or anyone editing a PR body) ships a PR whose
verification table claims `FULL`/`MITIGATION` while the caller-coverage
evidence is `n/a` or `no`. The validator exits 0. Reviewers and any CI gate
keyed on `validate-verification.py` are told a security fix covers every call
site of the vulnerable sink when no such check was performed — unpatched call
paths are merged under a green gate.

## Fix strategy

**Strategy.** Make the coverage gate fail-closed on every non-`yes` cell rather than
returning early on `n/a`/`no`, and validate column 9 by recomputing the verdict from
the six data cells instead of trusting the authored string.

**Files to change.**
- `vulnhunter-fix/scripts/validate-verification.py:152-154` — replace the
  `if _cell_kind(cell) != "yes": return` early-return with explicit handling:
  `n/a` is admissible only when the sidecar genuinely lists zero callers,
  `no` records an error, `unknown` records an error.
- `vulnhunter-fix/scripts/validate-verification.py:255` — widen the loop to
  `range(2, 8)` for data cells and add a separate check for `row[8]`.
- `vulnhunter-fix/scripts/validate-verification.py:280-282` — import
  `_derive_verdict` from `vulnhunter_fix.delivery` and assert
  `_derive_verdict(tuple(row[2:8])) == row[8].strip()`, erroring on mismatch.
- `vulnhunter-fix/vulnhunter_fix/delivery.py:202-231` — add
  `if is_no(callers_covered): return "NEEDS_REWORK — call sites not covered"` and
  the same for `sweep_ok`, alongside the existing `is_no` early-exits.

**Why this works.** The root cause is that both the gate and the verdict treat
"not yes" as "nothing to check". Turning the absence of an affirmative claim into
an explicit decision (and making the Verdict a *derived* value the validator
recomputes rather than an *asserted* one it copies) removes every bypass string at
once — `n/a`, `no`, and a hand-written `FULL` all become enforceable, for all rows
and all future cell values.

---

**Exploit test:** [../exploit_tests/test_vuln_071_column7_check_skipped_na_verdict_unvalidated.py](../exploit_tests/test_vuln_071_column7_check_skipped_na_verdict_unvalidated.py)
**Report:** [../README.md](../README.md) — see the [VULN-071 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
