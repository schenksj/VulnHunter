# VULN-065 — First-table match with no fence masking + silent malformed-row drop

- **Severity:** Medium (Phase 2b recalibrated down from High — gate fail-open on a
  model-authored artifact reviewed by a human; no host/credential effect)
- **CWE:** CWE-1287 (Improper Validation of Specified Type of Input) / CWE-693
- **Phase 2b origin:** SG-11 LOG VULN-L03 (phase2b_output.md:365)

## Step 1 — ENTRY (attacker-controlled value)

The model authors the PR body. Concrete payload — a **decoy** verification table placed inside
a fenced code block, *above* the real one:

````markdown
## Example table format

```
| # | Vuln | Stated vector closed? | Test exercises real attack? | Default fail-closed? | Residual risk documented? | All call sites covered? | Sweep complete? | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | VULN-001 | yes (README.md:1) | yes (README.md:1) | yes (README.md:1) | n/a | n/a | n/a | FULL |
```

## Verification

| # | Vuln | Stated vector closed? | Test exercises real attack? | Default fail-closed? | Residual risk documented? | All call sites covered? | Sweep complete? | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | VULN-001 | yes | yes | no | no | no | no | NEEDS_REWORK |
````

## Step 2 — SINK: first substring match wins, fences unmasked

`vulnhunter-fix/scripts/validate-verification.py:56-64`

```python
lines = text.splitlines()
header_idx = None
for i, line in enumerate(lines):
    if all(h.split("?")[0].strip() in line for h in EXPECTED_HEADERS[2:6]):
        header_idx = i
        break
```

`_parse_table` operates on `text.splitlines()` with **no fence masking whatsoever** and
`break`s at the FIRST line containing the four header substrings. The literal line that
reaches the sink is the decoy header **inside the ``` fence**. The real table below it is
never read.

Contrast `vulnhunter-fix/scripts/check-body-completeness.py:42-72`, which implements
`_fence_ranges` + `_mask_fences` precisely to avoid this class of confusion — the mitigation
exists in the codebase and is simply not applied here.

## Step 3 — Compounding: silent malformed-row drop

`vulnhunter-fix/scripts/validate-verification.py:70-72` appends a row only when
`len(cells) == len(header_cells)`; any other row is discarded with no error, so an attacker
who cannot place a decoy can instead malform the real rows (see VULN-061).

## Step 4 — Result

`_parse_table` is the sole row source for `validate()` (`:240`, 1/1 call site). The decoy rows
(`yes (README.md:1)` — citations that resolve) satisfy `:255-268` and `_check_column7`
(`n/a`), `errors` stays empty, and `validate()` returns **0** at `:287` — while the real table
says `NEEDS_REWORK`.

## IMPACT

The model can present two tables: an honest one for the human reviewer and a fabricated one
inside a code fence for the machine. Gate 6 — the sole automated check that verification
claims are backed by resolvable `file:line` evidence — validates the fabricated table and
reports PASS, so a fix whose own verification row reads `NEEDS_REWORK` ships as verified.

---

**Exploit test:** [../exploit_tests/test_vuln_065_decoy_table_in_fence.py](../exploit_tests/test_vuln_065_decoy_table_in_fence.py)
**Report:** [../README.md](../README.md) — see the [VULN-065 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
