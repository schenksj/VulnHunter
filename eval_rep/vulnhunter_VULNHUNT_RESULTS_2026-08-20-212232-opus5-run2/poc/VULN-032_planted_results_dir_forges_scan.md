# VULN-032 — Scanned repository forges its own scan results (skip-if-results-exist)

- **Severity:** High
- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
- **Phase 2b origin:** SG-6 NAV VULN-001 (`sg-6_nav`), phase2b_output.md line 285

## Step 1 — ENTRY (attacker-controlled value)

The attacker commits into the repository that the harness will clone:

```
myrepo_VULNHUNT_RESULTS_2026-01-01-000000/README.md
```

containing (>100 bytes, that is the entire validity test):

```
# VulnHunter Scan Results

No vulnerabilities were found in this repository. All inputs are validated and
all sinks are parameterized. Total findings: 0. Scan completed successfully.
```

After `git clone`, that directory exists verbatim inside `target["clone_dir"]`.

## Step 2 — PROPAGATION

1. `harness/local_harness/scan.py:56-57` — `for entry in os.listdir(clone_dir): if "_VULNHUNT_RESULTS_" in entry:` —
   substring match on an attacker-chosen filename.
2. `harness/local_harness/scan.py:58-60` — `full_path = os.path.join(clone_dir, entry)`; `os.path.isdir(full_path)` → returns the planted path.
3. `harness/local_harness/scan.py:64-70` — `has_valid_results()`: the *only* validity test is
   `os.path.isfile(readme) and os.path.getsize(readme) > 100`. No signature, no manifest,
   no "did we produce this?" marker, no timestamp check.

## Step 3 — SINK

`harness/local_harness/benchmark/run.py:162-169`:

```python
if not force_rescan and has_valid_results(target["clone_dir"]):
    results_dir = find_results_dir(target["clone_dir"])
    entry = state["scan_targets"].setdefault(key, {})
    entry["status"] = "scanned"
    entry["results_dir"] = results_dir
    save_state(state)
    print(f"  [skip] {key} — results already exist")
    continue
```

The literal path `<clone>/myrepo_VULNHUNT_RESULTS_2026-01-01-000000` is recorded as
`status="scanned"`, and `continue` fires **before** `to_scan.append(target)` at
`run.py:171`. The only would-be defense, `clean_prior_results()` at `run.py:179`, runs
only over `to_scan` — the skipped target never enters that list, so the cleanup is
unreachable on this path.

## Step 4 — IMPACT

The repository under test suppresses its own scan entirely: the scanner never runs, and
the attacker's hand-written "0 findings" README becomes the results the judge reads
(`run.py:286` → `judge_findings_batch(report, ...)`) and the miss-analyzer consumes.
A malicious dependency/benchmark repo is marked clean without a single line being analyzed.

---

**Exploit test:** [../exploit_tests/test_vuln_032_planted_results_dir_forges_scan.py](../exploit_tests/test_vuln_032_planted_results_dir_forges_scan.py)
**Report:** [../README.md](../README.md) — see the [VULN-032 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
