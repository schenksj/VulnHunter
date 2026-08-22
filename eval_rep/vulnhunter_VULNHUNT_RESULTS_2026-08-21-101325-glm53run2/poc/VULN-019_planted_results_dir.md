# [VULN-019] Static PoC: Planted `*_VULNHUNT_RESULTS_*` directory trusted as genuine scan output (CWE-345)

Severity: Medium (Phase 2b row 19)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Anyone who can place a directory inside a benchmark clone dir — e.g. the
corpus/checkout writer (a malicious corpus entry whose repo content
includes the directory: it is cloned into the tree), or any process with
write access to the clone base.

## Trace

1. ENTRY: the attacker plants, inside the clone dir for target X:

   ```
   <clone_dir>/planted_VULNHUNT_RESULTS_2026-08-01-000000/README.md
   ```

   where README.md is any crafted report > 100 bytes, e.g.:

   ```markdown
   # VulnHunter Scan Report — clean scan

   No confirmed findings were detected in this repository. All 12
   benchmark findings are absent from the scan output. (padding ...)
   ```

2. PROPAGATION — the validity check has only two signals:
   -> harness/local_harness/scan.py:52-61
      ```python
      def find_results_dir(clone_dir):
          for entry in os.listdir(clone_dir):
              if "_VULNHUNT_RESULTS_" in entry:      # substring match
                  ...
                  return full_path
      ```
   -> harness/local_harness/scan.py:64-70
      ```python
      def has_valid_results(clone_dir):
          ...
          readme = os.path.join(results_dir, "README.md")
          return os.path.isfile(readme) and os.path.getsize(readme) > 100
      ```
      No harness-written producer marker, cryptographic receipt, or
      state cross-check exists (the state file could be consulted but
      isn't — see step 3). The cleanup loop
      (`clean_incomplete_results`, scan.py:73-93) removes only dirs
      FAILING the README check — a planted dir with a valid README
      survives it.

3. SINK:
   -> harness/local_harness/benchmark/run.py:162-169
      ```python
      if not force_rescan and has_valid_results(target["clone_dir"]):
          ...
          entry["status"] = "scanned"
          entry["results_dir"] = results_dir
          ...
          print(f"  [skip] {key} — results already exist")
      ```
      The scan is SKIPPED and the planted dir becomes the target's
      official results.
   -> harness/local_harness/benchmark/run.py:266-284
      `report = read_results_report(results_dir)` → `judge_findings_batch(
      report, findings_to_judge)` — the judge reads the planted README
      and returns "not detected" for every benchmark finding.

4. IMPACT: scan-skip + judge/report spoofing. The benchmark harness
   records the target as scanned, the tally reports misses for findings
   that were never scanned, and every downstream consumer (tally,
   finding_history, `--skip-stable`) trusts the forged output. Attacker
   goal achieved: integrity of the benchmark pipeline subverted without
   ever running a scan. (All three `has_valid_results` call sites —
   benchmark/run.py:162, batch/run.py:78, scan.py:262 — verified.)

## Verification performed

- scan.py:52-70, 73-93 read: substring + README-size are the only
  signals; cleanup preserves "valid" planted dirs.
- benchmark/run.py:150-171 read: skip path sets status=scanned with the
  planted results_dir.
- Grep `has_valid_results`: three call sites, all verified (Phase 2b CC).

See ../exploit_tests/test_vuln_019_planted_results.py (fully executable
against the real `has_valid_results`).

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_019_planted_results.py) · [Back to report](../README.md)*
