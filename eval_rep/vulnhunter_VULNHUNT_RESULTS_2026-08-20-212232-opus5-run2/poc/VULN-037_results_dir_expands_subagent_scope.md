# VULN-037 — Planted `results_dir` expands the sub-agent's authorized filesystem scope

- **Severity:** High
- **CWE:** CWE-59 (Link Following) → CWE-732 (Incorrect Permission Assignment)
- **Phase 2b origin:** SG-7 NAV VULN-NAV-01, phase2b_output.md line 298

Same underlying defect as VULN-034, framed as **authorization scope** rather than read reach.

## Step 1 — ENTRY (attacker-controlled value)

Committed into the repo the harness clones:

```
myrepo_VULNHUNT_RESULTS_2026-01-01-000000 -> ../../..
```

The layout is public (`config.py:7-11`), so no guessing is required: from
`<repo>/harness/benchmark_repos/<key>/`, `../../..` lands on `<repo>/harness`, whose
`README.md` is 10,843 bytes — comfortably over the 100-byte bar at `scan.py:70`.

## Step 2 — PROPAGATION

1. `harness/local_harness/scan.py:52-61` — `find_results_dir()` accepts the link
   (`os.path.isdir` follows symlinks).
2. `harness/local_harness/scan.py:64-70` — `has_valid_results()` returns `True` on the
   borrowed `README.md`.
3. `harness/local_harness/benchmark/run.py:162-166` — the escaped path is **adopted** into
   state as `results_dir`, and `continue` at `:169` fires. The `shutil.rmtree` cleanups
   (`run.py:179` → `scan.py:96-113`) never run on this path because the target was skipped
   before `to_scan.append` (`run.py:171`).
4. `analyze_misses.py:369` (`state = json.load(f)`) → `:384-386` — the escaped path is read
   back out of state.
5. `analyze_misses.py:405` — `os.path.isdir(...)` gate, again symlink-following.
6. `analyze_misses.py:416` — `repo_dir = os.path.dirname(miss["results_dir"])` = `<repo>`.

No `realpath`, `commonpath`, or `islink` call exists anywhere in `harness/local_harness/`.

## Step 3 — SINK

`harness/local_harness/benchmark/analyze_misses.py:270-271`, executed at `:278`:

```python
"--add-dir", repo_dir,      # literally "<repo>"
"--add-dir", results_dir,   # literally "<repo>/harness"
```

Together with `--permission-mode acceptEdits` (`:269`) and `Bash(find:*)` (`:268`), the
sub-agent's authorized root becomes the operator's project checkout — a superset of what
the operator intended (the single cloned benchmark repo).

## Step 4 — IMPACT

The scanned repository chooses which directories on the operator's machine the autonomous
diagnostic agent may read and edit. One committed symlink converts a sandboxed
"look at this clone" grant into read/write authority over the harness source, the
ground-truth corpus, and everything above the clone directory.

---

**Exploit test:** [../exploit_tests/test_vuln_037_results_dir_expands_subagent_scope.py](../exploit_tests/test_vuln_037_results_dir_expands_subagent_scope.py)
**Report:** [../README.md](../README.md) — see the [VULN-037 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
