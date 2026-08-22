# VULN-069 — `result.json == {}` degrades the gate suite to its weakest set

- **Severity:** Medium (Phase 2b recalibrated down from High — impact is an under-disclosed
  PR body, not host/credential compromise; matches the Medium assigned to VULN-063)
- **CWE:** CWE-1188 / CWE-636 (Insecure Default; Not Failing Securely)
- **Phase 2b origin:** SG-11 NAV VULN-SG11-001 (phase2b_output.md:377)

**Relationship:** identical code path to VULN-063, reached from the extreme input `{}` rather
than a partially-populated object. Kept as its own row per Phase 2b instruction.

## Step 1 — ENTRY (attacker-controlled value)

A `result.json` whose entire literal content is:

```json
{}
```

## Step 2 — PROPAGATION: strict load accepts it

`vulnhunter-fix/scripts/run-gates.py:266-271`

```python
try:
    result = _load_json(Path(args.result), strict=True)
except GateInputError as exc:
    ...
    return 2
```

The in-code comment at `:262-265` states the requirement explicitly:

> `--result` is the fail-closed anchor ... A missing/corrupt result MUST halt, not silently
> default to tier=FULL/status=VERIFIED — the weakest set

`_load_json` (`:218-228`) implements only two of the three needed checks: `path.is_file()` and
`json.loads`. `{}` is a file and parses cleanly, so `strict=True` raises nothing and
`result = {}` propagates to `GateContext` at `:276`. **`references/result-schema.json` is never
consulted.** The code fails to implement the requirement its own comment states.

## Step 3 — SINK: every honesty key coalesces to its weakest value

`vulnhunter-fix/scripts/run-gates.py:60-62`

```python
tier   = ctx.result.get("completeness_tier") or "FULL"
status = ctx.result.get("status") or "VERIFIED"
sweep_ran = "true" if ctx.result.get("sweep_ran") else "false"
```

Literal argv reaching `check-body-completeness.py`:

```
--body PR_BODY.md --kind pr --tier FULL --status VERIFIED --sweep-ran false
```

At `check-body-completeness.py:111-116` all three conditional sections
(`## Residual Risk`, `## Breaking Change`, `## Sweep Summary`) are excluded from `required`,
so the check at `:118-123` passes over a body containing none of them.

Additionally, `_build_gate3_invocations` (`:85-91`) yields `--files-modified` with an empty
list and no `--test-file`, so Gate 3's scope check runs over nothing.

`_build_gate2_invocations` is the only producer of that argv (1/1 call site).

## IMPACT

The single weakest possible artifact — an empty JSON object — passes the run's designated
"fail-closed anchor" and silently converts every honesty gate to its most permissive
configuration. `validate-result.py`, which *would* catch the empty object against the schema,
runs only afterwards at `vulnhunter-fix/prompts/verify.md:552-559`, so the PR is already open
with a body that discloses no residual risk, no breaking change, and no sweep — and a gate
report reading `"pass": true`.

---

**Exploit test:** [../exploit_tests/test_vuln_069_empty_result_json_weakest_gate_suite.py](../exploit_tests/test_vuln_069_empty_result_json_weakest_gate_suite.py)
**Report:** [../README.md](../README.md) — see the [VULN-069 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
