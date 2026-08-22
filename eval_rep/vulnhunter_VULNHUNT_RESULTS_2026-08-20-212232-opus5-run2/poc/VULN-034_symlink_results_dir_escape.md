# VULN-034 — Repo-planted `results_dir` symlink escapes the clone and reaches file reads and `--add-dir`

- **Severity:** High
- **CWE:** CWE-59 (Link Following) / CWE-22 (Path Traversal)
- **Phase 2b origin:** SG-7 INJ VULN-A, phase2b_output.md line 293

## Step 1 — ENTRY (attacker-controlled value)

The attacker commits a **symlink** (git stores symlinks natively) into the repo:

```
myrepo_VULNHUNT_RESULTS_2026-01-01-000000 -> ../../..
```

After clone at `<harness>/benchmark_repos/<key>/`, the link resolves to
`<repo>/harness` — the harness's own tree — because
`harness/local_harness/config.py:7-8` sets `HARNESS_DIR = <repo>/harness/local_harness`
and `REPO_ROOT = <repo>/harness`.

## Step 2 — PROPAGATION

1. `harness/local_harness/scan.py:56-60` — `find_results_dir()` matches the substring
   `_VULNHUNT_RESULTS_` and accepts it because `os.path.isdir()` **follows symlinks**.
   No `os.path.islink`, `os.path.realpath`, or `os.path.commonpath` check exists anywhere
   in `harness/local_harness/` (the only path-normalizing call in the package is
   `os.path.abspath` at `config.py:7`).
2. `harness/local_harness/scan.py:69-70` — `has_valid_results()` requires a `README.md`
   larger than 100 bytes at the target; `<repo>/harness/README.md` is ~10.8 KB, so it passes.
3. `harness/local_harness/benchmark/run.py:162-166` — the escaped path is adopted:
   `entry["results_dir"] = results_dir` and the scan is skipped.
4. `harness/local_harness/benchmark/analyze_misses.py:384-386` — the miss record carries
   `"results_dir": state["scan_targets"][...]["results_dir"]`.
5. `harness/local_harness/benchmark/analyze_misses.py:405` — `os.path.isdir(miss["results_dir"])`
   (again symlink-following) is the only gate.
6. `harness/local_harness/benchmark/analyze_misses.py:416` — `repo_dir = os.path.dirname(miss["results_dir"])`
   — the *unresolved* parent (the clone dir); the escape rides on `results_dir` itself,
   which every consumer opens through the link.

## Step 3 — SINK

Two sinks receive the escaped literal path `<repo>/harness`:

- **Read sink:** `analyze_misses.py:152-155`, `:165-169`, `:179-181` open
  `<repo>/harness/phase2b_output.md`, list `<repo>/harness/results/`, read
  `<repo>/harness/phase1_output.md`, and the matched contents flow into `evidence`.
- **Scope sink:** `analyze_misses.py:270-271` inside the `cmd` list at `:262-274`:

```python
"--add-dir", repo_dir,       # <clone>
"--add-dir", results_dir,    # the symlink -> resolves to <repo>/harness
```

executed unconditionally at `analyze_misses.py:278` (`subprocess.run(cmd, ...)`), reached
from `main()` (`:457`) → `_analyze_one` (`:430`) → `invoke_diagnostic` (`:418`), on any run
with at least one missed finding.

## Step 4 — IMPACT

A hostile benchmark repository redirects the harness's file reads and the sub-agent's
granted filesystem scope to directories **outside the clone** — up to and including the
harness's own source tree and the operator's parent directories. Combined with
`--permission-mode acceptEdits` (`:269`), the escape converts into read *and* write reach
over paths the operator never authorized. `argv` is a list and `shell=True` is not used
(`:278`), so this is path/scope control, not direct command injection.

---

**Exploit test:** [../exploit_tests/test_vuln_034_symlink_results_dir_escape.py](../exploit_tests/test_vuln_034_symlink_results_dir_escape.py)
**Report:** [../README.md](../README.md) — see the [VULN-034 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
