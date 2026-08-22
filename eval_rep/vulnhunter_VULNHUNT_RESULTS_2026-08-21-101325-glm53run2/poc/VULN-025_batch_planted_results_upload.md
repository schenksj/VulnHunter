# [VULN-025] Static PoC: Batch `collect_results` copies planted `*_VULNHUNT_RESULTS_*` directories into the upload channel with no validity check (CWE-345)

Severity: Medium (Phase 3d sweep finding — same root-cause family as
VULN-019, but a DIFFERENT sink that VULN-019's proposed fix does not cover)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Same as VULN-019: anyone who can place a directory inside a batch/benchmark
clone dir — a malicious corpus entry whose repo content ships a
`*_VULNHUNT_RESULTS_*` directory (cloned into the tree verbatim), or any
process with write access to the clone base.

## Trace

1. ENTRY: planted directory inside a clone:

   ```
   <clone_base>/victim/planted_VULNHUNT_RESULTS_2026-08-01-000000/README.md
   ```

   with a crafted "clean scan" report. Any content works — unlike
   `has_valid_results`, this site does not even require a README.

2. PROPAGATION: the batch collector selects by NAME SUBSTRING only:

   -> harness/local_harness/batch/utils.py:59-62
      ```python
      results_dirs = [
          d for d in os.listdir(entry_path)
          if os.path.isdir(os.path.join(entry_path, d)) and "_VULNHUNT_RESULTS_" in d
      ]
      ```
      No README check, no size check, no producer receipt, no state
      cross-check. `has_valid_results` (scan.py:64-70) is NOT referenced
      anywhere in batch/utils.py (grep: zero hits), so this gate is WEAKER
      than the predicate VULN-019 confirmed — and the Phase-3c fix for
      VULN-019 (producer receipt inside `has_valid_results`) would leave
      this site untouched.

3. SINK: planted content copied verbatim into the upload/archive channel:

   -> harness/local_harness/batch/utils.py:68-74
      `shutil.copytree(src, dst)` into `BATCH_UPLOAD_DIR`
   -> harness/local_harness/batch/run.py:131
      `collect_results(upload_dir=args.upload_dir)` — production entry
      (`python -m local_harness.batch.run`; batch/run.py:17 imports it).

4. IMPACT: the attacker's forged report is laundered into the operator's
   upload destination — the directory that is distributed and archived as
   genuine VulnHunter output. Every consumer of the upload (reporting,
   aggregation, remediation intake) reads attacker-authored "scan results"
   as authentic. Attacker goal achieved: integrity of the batch output
   channel subverted without ever running a scan — the same class as
   VULN-019 via a different pipeline (batch upload vs benchmark judge),
   a different consumer, and a weaker gate.

## Gates (full pipeline applied during sweep)

- **Gate 0**: collecting results is the batch tool's purpose; trusting
  planted directories is not — the agent side proves the intended posture
  (`PriorResultsError`, runner.py:411-431, refuses to even start when any
  `*_VULNHUNT_RESULTS_*` dir pre-exists).
- **Gate 1**: reachable — batch/run.py:131 invokes it from main; two
  production callers total (main + import at :17).
- **Gate 2a**: attacker-controlled — VULN-019's entry (cloned corpus
  content / clone-base write) applies identically to the batch clone base.
- **Gate 2b**: no sanitization of any kind at this site (no README, no
  size, no receipt, no state check — verified by reading the module).
- **Gate 3**: new capability — attacker-authored content enters the
  operator's distribution channel. VULN-019's benchmark skip/judge path
  does not give this outcome: different pipeline entry, different sink
  (upload dir vs judge), and fixing `has_valid_results` alone leaves
  `collect_results` fully vulnerable.

## Verification performed

- batch/utils.py:52-74 read: name-substring selection + copytree; the
  words `has_valid_results`, `getsize`, `README` do not appear in the
  selection/copy path (grep over the module: zero hits).
- batch/run.py:17, 131 read: import + production invocation confirmed.
- Contrast read: scan.py:52-70 (VULN-019's predicate — at least checks
  README presence + >100 bytes); runner.py:411-431 (agent side is
  fail-closed on pre-existing results dirs).
- Distinctness from VULN-019 verified: the Phase-3c VULN-019 fix lives in
  the `has_valid_results` predicate and its three call sites
  (benchmark/run.py:162, batch/run.py:78, scan.py:262) — `collect_results`
  calls none of them.

## Fix strategy

Route `collect_results` through the same producer-receipt predicate as
VULN-019's fix: a directory is eligible for upload only if it carries the
harness-written receipt (e.g. `.vulnhunt-produced` with run id + digest);
skip with a loud warning otherwise, and cross-check the batch state file.

**Files to change**: `harness/local_harness/batch/utils.py:59-74`; shares
the receipt writer introduced by VULN-019's fix
(`harness/local_harness/scan.py:52-93`).

**Why this works**: puts the authenticity decision in one predicate that
every consumer (benchmark skip, batch skip, batch upload) inherits, so a
planted directory fails identically no matter which channel it targets.

See ../exploit_tests/test_vuln_025_batch_planted_results.py — fully
runnable against the real `local_harness.batch.utils` (the harness package
imports cleanly; no dependency on the broken agent config.py).

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_025_batch_planted_results.py) · [Back to report](../README.md)*
