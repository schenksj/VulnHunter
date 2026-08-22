# VULN-064 — Omitting one sidecar key disables Gate 5 (anti-merge) entirely

- **Severity:** Medium
- **CWE:** CWE-636 (Not Failing Securely) / CWE-693 (Protection Mechanism Failure)
- **Phase 2b origin:** SG-11 LOG VULN-L02 (phase2b_output.md:364)

## Step 1 — ENTRY (attacker-controlled value)

The sidecar JSON written by Phase 2 (Plan). Concrete payload — an anti-merge block with the
one key that matters removed:

```json
{"vuln_id": "VULN-001", "anti_merge": {"files_split": 1}}
```

(Equally effective: omit `anti_merge` entirely, or write `{`, an unparseable file.)

## Step 2 — PROPAGATION: non-strict load

`vulnhunter-fix/scripts/run-gates.py:277`

```python
sidecar=_load_json(Path(args.sidecar)) if args.sidecar else {},
```

`strict` defaults to `False` (`:218`), so a **missing or corrupt** sidecar yields `{}` with no
error — the same end state as the payload above.

## Step 3 — SINK #1: the gate emits zero invocations

`vulnhunter-fix/scripts/run-gates.py:108-110`

```python
anti_merge = (ctx.sidecar or {}).get("anti_merge") or {}
if not anti_merge or "files_grouped" not in anti_merge:
    return []  # no-op — no grouping decision recorded
```

Literal value reaching the sink: `anti_merge = {"files_split": 1}` → `"files_grouped" not in anti_merge`
is True → `return []`. The loop at `:289` iterates an empty list; `anti-merge-check.py` is
**never executed**, so all its own hardening (int typing, negative rejection) is unreachable.

## Step 4 — SINK #2: the backstop is carved out

`vulnhunter-fix/scripts/run-gates.py:208-215`

```python
REQUIRED_GATES: tuple[str, ...] = (
    "gate1_severity_mask", "gate2_body_completeness", "gate3_scope",
    "gate4_idempotency", "gate6_verification_table", "gate7_committed_test_naming",
)
```

`gate5_anti_merge` is absent, so the zero-invocation drift check at `:300-311` computes
`missing == []` and does not fire. `all_pass` at `:313` is computed over outcomes that contain
no gate-5 key at all → vacuously true.

## IMPACT

Deleting one JSON key (or shipping a corrupt sidecar) removes the blast-radius control from
the run with no error, no warning, and no drop in the reported `"pass": true`. An arbitrarily
large multi-finding fix can be merged as a single unreviewable PR — the exact outcome Gate 5
exists to prevent — while the gate report claims every gate passed.

---

**Exploit test:** [../exploit_tests/test_vuln_064_gate5_disabled_by_missing_sidecar_key.py](../exploit_tests/test_vuln_064_gate5_disabled_by_missing_sidecar_key.py)
**Report:** [../README.md](../README.md) — see the [VULN-064 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
