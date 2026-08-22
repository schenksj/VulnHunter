# VULN-054 — Gate 6 column-7 caller-coverage check is skipped entirely when the row's VULN id doesn't parse

- **Severity:** Medium
- **CWE:** CWE-754 (Improper Check for Unusual or Exceptional Conditions) — fail-open validation
- **Phase 2b origin:** SG-9 NAV VULN-005 (phase2b_output.md:336)

## Step 1 — ENTRY (attacker-controlled input, literal value)

The verification table is rendered from model/finding-controlled text. The
attacker (or a model steered by attacker-authored finding text — see VULN-053)
emits a row whose id column uses a space instead of the ASCII hyphen:

```markdown
| # | VULN-NNN | Stated vector closed? | Test exercises real attack? | Default fail-closed? | Residual risk documented? | All call sites covered? | Sweep complete? | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | VULN 007 — SSRF in fetcher | n/a | n/a | n/a | n/a | yes — all call sites covered | n/a | FULL |
```

`V-007` or a non-ASCII hyphen `VULN‑007` (U+2011) has the identical effect.

## Step 2 — PROPAGATION: the id regex misses, and `vuln_id` becomes `None`

`scripts/validate-verification.py:249` `vuln_re = re.compile(r"VULN-(\d+)", re.IGNORECASE)`;
`:250-252`:

```python
m = vuln_re.search(row[1])
row_label = f"row {row[0] or '?'} ({m.group(0) if m else 'no VULN id'})"
vuln_id = m.group(0).upper() if m else None
```

`row[1]` is `"VULN 007 — SSRF in fetcher"` → `m is None` → `vuln_id is None`.
Note the code *recognizes* the miss (it labels the row `no VULN id`) but records
no error for it.

## Step 3 — PROPAGATION: the generic per-cell loop passes the row

`scripts/validate-verification.py:254-268` only demands, per cell index 2..7,
that `_cell_kind` (`:85-93`) return `yes`/`no`/`n/a` and that a `yes` cell carry a
`(file:line)` citation — with `idx != 6` explicitly exempting **column 7 itself**
from the citation requirement (`:258`). Every cell above satisfies this.

## Step 4 — SINK: `_check_column7` never runs; `validate` returns 0

`scripts/validate-verification.py:270` `if vuln_id:` guards the entire
substantiation block (`:271-281`), including `_check_column7(row[6], sidecar,
result, errors, row_label)` at `:281`. With `vuln_id is None` the branch is
skipped, `errors` stays empty, and `:288` `return 0` — the gate **passes**.

The comment at `:271-278` documents that the sibling fail-open (whole branch
gated on `sidecars_dir`) was fixed as "peer review re-review blocker #3"; this
sibling — gating on `vuln_id` — was not.

The literal value that reaches the reviewer is the cell string
`yes — all call sites covered`, machine-blessed with rc=0.
`_check_column7` has exactly one call site (`:281`), reached only through
`scripts/run-gates.py:184-186` (`gate6_verification_table`, a member of
`REQUIRED_GATES` at `:208-215`), so this single branch is the whole enforcement.

## IMPACT

REQ-GRA-013/020 caller-coverage enforcement is bypassed with a one-character
change. A fix that routes only one of N call sites through the new control is
delivered with a *machine-validated* "all call sites covered — yes" claim in the
PR body, and `run-gates.py` reports `pass: true`. The reviewer's strongest signal
that sibling call sites were checked is fabricated, so an incompletely-remediated
vulnerability merges as FULL.

---

**Exploit test:** [../exploit_tests/test_vuln_054_column7_check_skipped_on_unparsed_vuln_id.py](../exploit_tests/test_vuln_054_column7_check_skipped_on_unparsed_vuln_id.py)
**Report:** [../README.md](../README.md) — see the [VULN-054 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
