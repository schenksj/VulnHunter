# VULN-004 — Attacker-committed `*_VULNHUNT_RESULTS_*` directory permanently aborts the scan

- **Severity:** High
- **CWE:** CWE-693 (Protection Mechanism Failure) / CWE-754
- **Phase 2b origin id:** SG-1 LOG VULN-SG1-LOG-002

## Static Data Flow Trace

**Step 1 — ENTRY.** The attacker commits a directory to their repo (or to any PR branch that
gets scanned) whose name contains the marker substring, plus a tracked file so git keeps it:

```
target-repo_VULNHUNT_RESULTS_opus_2026-01-01-000000/.keep
```

**Step 2.** `agent/__main__.py:902-910` clones the repo; the planted directory materializes
inside `clone_dir`.

**Step 3 — `agent/runner.py:611`.** Inside the sole scan path, before any model work:
`_check_no_prior_results(clone_dir)`.

**SINK — `agent/runner.py:419-431`.** A bare substring test over attacker-committed names:

```python
priors = [
    entry.name
    for entry in clone_dir.iterdir()
    if entry.is_dir() and "_VULNHUNT_RESULTS_" in entry.name    # runner.py:424
]
if priors:
    raise PriorResultsError(
        f"Existing VulnHunter results directory/directories in "
        f"{clone_dir}: {sorted(priors)}. ..."
    )
```

Nothing distinguishes an agent-created directory (`_compute_results_dir`, `runner.py:398-408`,
which the runner creates itself at `runner.py:618`) from one that simply arrived in the clone.
The `PriorResultsError` propagates out of the `except Exception` block at `runner.py:619-631`
(re-raised at line 631) after emitting `scan_completed`, so the scan **never starts**.

## IMPACT
Any attacker who controls repository content permanently suppresses security scanning of that
repository — every run aborts before the model is invoked, on every re-run, with an error that
reads like an operator hygiene problem rather than an attack. Combined with a re-scan loop this
is durable, self-healing evasion of the entire vulnerability pipeline.

---

**Exploit test:** [../exploit_tests/test_vuln_004_planted_results_dir_scan_dos.py](../exploit_tests/test_vuln_004_planted_results_dir_scan_dos.py)
**Report:** [../README.md](../README.md) — see the [VULN-004 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
