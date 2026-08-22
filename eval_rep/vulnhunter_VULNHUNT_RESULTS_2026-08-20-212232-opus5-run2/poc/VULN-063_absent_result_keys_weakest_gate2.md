# VULN-063 — Absent `completeness_tier`/`status`/`sweep_ran` coalesce to the weakest Gate 2 set

- **Severity:** Medium
- **CWE:** CWE-1188 / CWE-636 (Insecure Default; Not Failing Securely)
- **Phase 2b origin:** SG-11 LOG VULN-L01 (phase2b_output.md:363)

## Step 1 — ENTRY (attacker-controlled value)

The model writes `result.json`. Concrete payload — a file that is valid JSON but omits the
three honesty keys:

```json
{"vuln_id": "VULN-001", "files_modified": ["a.py"]}
```

## Step 2 — PROPAGATION: loaded without schema validation

`vulnhunter-fix/scripts/run-gates.py:267`

```python
result = _load_json(Path(args.result), strict=True)
```

`_load_json` (`:218-228`) `strict=True` checks only **file existence** and **JSON parseability**.
It never validates against `references/result-schema.json`. The dict `{"vuln_id": ..., "files_modified": ...}`
passes.

## Step 3 — PROPAGATION: falsy-coalescing to the weakest values

`vulnhunter-fix/scripts/run-gates.py:60-62`

```python
tier   = ctx.result.get("completeness_tier") or "FULL"
status = ctx.result.get("status") or "VERIFIED"
sweep_ran = "true" if ctx.result.get("sweep_ran") else "false"
```

Absent keys → `tier="FULL"`, `status="VERIFIED"`, `sweep_ran="false"` — the weakest possible
triple. `argparse choices` at `check-body-completeness.py:149` and `:151` only reject a *wrong*
value; `"FULL"` and `"false"` are legal choices, so the guard never fires.

## Step 4 — SINK: required-section set collapses

`vulnhunter-fix/scripts/check-body-completeness.py:111-116`

```python
if args.tier != "FULL":        required.append(CONDITIONAL_RESIDUAL)   # skipped
if args.status == "BREAKING_CHANGE": required.append(CONDITIONAL_BREAKING) # skipped
if args.sweep_ran == "true":  required.append(CONDITIONAL_SWEEP)       # skipped
```

Literal argv reaching the sink:

```
--body PR_BODY.md --kind pr --tier FULL --status VERIFIED --sweep-ran false
```

`## Residual Risk`, `## Breaking Change`, and `## Sweep Summary` are all dropped from
`required`, so the loop at `:118-123` never demands them and `check()` returns 0 (`:142`).

## IMPACT

By omitting three keys from `result.json` (rather than lying about them, which the schema
would catch), the model ships a WORKAROUND-tier fix as if it were FULL: the PR body carries
no `## Residual Risk`, no `## Breaking Change`, no `## Sweep Summary`, and Gate 2 — the only
gate that enforces disclosure — reports PASS. `validate-result.py` does run, but only *after*
delivery (`vulnhunter-fix/prompts/verify.md:552`), so the under-disclosed PR is already open.

---

**Exploit test:** [../exploit_tests/test_vuln_063_absent_result_keys_weakest_gate2.py](../exploit_tests/test_vuln_063_absent_result_keys_weakest_gate2.py)
**Report:** [../README.md](../README.md) — see the [VULN-063 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
