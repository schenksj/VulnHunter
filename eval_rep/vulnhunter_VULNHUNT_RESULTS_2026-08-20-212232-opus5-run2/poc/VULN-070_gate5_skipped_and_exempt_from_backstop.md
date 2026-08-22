# VULN-070 — Gate 5 skipped on omitted sidecar block and exempt from the required-gate backstop

- **Severity:** Medium
- **CWE:** CWE-693 (Protection Mechanism Failure) / CWE-636 (Not Failing Securely)
- **Phase 2b origin:** SG-11 NAV VULN-SG11-002 (phase2b_output.md:378)

**Relationship:** the NAV-cluster row for the same two compounding fail-opens verified as
VULN-064 (LOG cluster). Kept as its own row per Phase 2b instruction; this PoC emphasises the
**corrupt-file** entry vector and the backstop carve-out.

## Step 1 — ENTRY (attacker-controlled value)

The sidecar file. Concrete payload — literal file content that is not valid JSON:

```
{"anti_merge": {"files_grouped": 47,
```

(truncated write; equivalently, deleting the file, or emitting `{}`.)

## Step 2 — PROPAGATION: non-strict load swallows the corruption

`vulnhunter-fix/scripts/run-gates.py:277`

```python
sidecar=_load_json(Path(args.sidecar)) if args.sidecar else {},
```

`_load_json` with default `strict=False` (`:218-228`) catches `json.JSONDecodeError` at `:225`
and returns `{}` at `:228`. No warning, no non-zero rc, no field in the JSON gate report to
indicate the sidecar was unreadable.

## Step 3 — SINK #1: zero invocations

`vulnhunter-fix/scripts/run-gates.py:101-120`

```python
anti_merge = (ctx.sidecar or {}).get("anti_merge") or {}
if not anti_merge or "files_grouped" not in anti_merge:
    return []
```

`ctx.sidecar == {}` → `anti_merge == {}` → `return []`. The literal value reaching the sink is
the empty list; the loop at `:289` (`for idx, argv_tail in enumerate(invocations)`) does not
execute, so `anti-merge-check.py` — the single caller of which is `_build_gate5_invocations`
(1/1) — never runs. Its own hardening (integer typing, negative-count rejection) is
unreachable from upstream.

## Step 4 — SINK #2: the drift backstop cannot fire

`vulnhunter-fix/scripts/run-gates.py:208-215` omits `gate5_anti_merge` from `REQUIRED_GATES`.
Therefore at `:300-303`:

```python
missing = [g for g in REQUIRED_GATES
           if not any(k == g or k.startswith(g + "_") for k in outcomes)]
```

`missing == []` and the fail-closed branch at `:304-311` is skipped. `all_pass` at `:313` is
`all(...)` over an `outcomes` dict with **no gate-5 entry**, so the run prints
`{"pass": true, ...}` and returns 0 at `:315`.

## IMPACT

A truncated or deleted sidecar — a plausible accident as well as a deliberate act — silently
removes the anti-merge blast-radius control from the gate run while the report still reads
`"pass": true`. Because Gate 5 is also excluded from `REQUIRED_GATES`, the backstop added
specifically to catch "a builder regressing to `[]`" (`:298-299`) is structurally incapable of
catching it for this gate. The two fail-opens compound: the gate cannot run, and its absence
cannot be detected.

---

**Exploit test:** [../exploit_tests/test_vuln_070_gate5_skipped_and_exempt_from_backstop.py](../exploit_tests/test_vuln_070_gate5_skipped_and_exempt_from_backstop.py)
**Report:** [../README.md](../README.md) — see the [VULN-070 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
