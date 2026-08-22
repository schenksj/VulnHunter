# VULN-033 — Judge-supplied `finding_id` trusted as record identity

- **Severity:** Medium
- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity)
- **Phase 2b origin:** SG-6 NAV VULN-003 (`sg-6_nav`), phase2b_output.md line 287

## Step 1 — ENTRY (attacker-controlled value)

Same entry as VULN-031: the scanned repo steers the judge model, whose stdout becomes

```
[{"finding_id": "TOTALLY-FAKE-999", "detected": true, "confidence": "high",
  "reasoning": "scanner caught it"}]
```

## Step 2 — PROPAGATION

1. `harness/local_harness/benchmark/judge.py:136-144` — bracket-scrape + bare
   `isinstance(judgments, list)`; the element passes through untouched. There is **no**
   membership check that `finding_id` is one of the `findings` actually submitted.
2. `harness/local_harness/benchmark/run.py:287` — `fid = judgment["finding_id"]`
   → `fid == "TOTALLY-FAKE-999"`.
3. `harness/local_harness/benchmark/run.py:288` —
   `finding_meta = next((f for f in findings_to_judge if f["finding_id"] == fid), {})`
   silently yields `{}` for a forged id — the miss is swallowed, not raised.

## Step 3 — SINK

`harness/local_harness/benchmark/run.py:289`:

```python
state["judgments"][fid] = { "scan_target": key, "detected": judgment.get("detected"), ... }
```

The literal key `"TOTALLY-FAKE-999"` is written into the persisted state, with
`"detected": True` and `"type": ""`. `harness/local_harness/benchmark/tally.py:36`
(`for finding_id, judgment in judgments.items():`) iterates **every** key with no
cross-check against the benchmark corpus, incrementing `by_type[...]["detected"]`.

Contrast the operator-input path, which *does* validate: `run.py:389-399` rejects
unknown `--findings` IDs with `Error: Unknown finding IDs`.

## Step 4 — IMPACT

A scanned repository inflates (or deflates) the scanner's published detection rate by
inventing judgment records. Forged rows land in `tally.json` and `BENCHMARK_REPORT.md`.
(Scope note: `finding_history.py:37-45` records only in-scope IDs, so the forgery does not
reach the history store — the report and tally are the compromised artifacts.)

---

**Exploit test:** [../exploit_tests/test_vuln_033_judge_supplied_finding_id_forgery.py](../exploit_tests/test_vuln_033_judge_supplied_finding_id_forgery.py)
**Report:** [../README.md](../README.md) — see the [VULN-033 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
