# VULN-046: Repo-committed symlinked results dir makes `shutil.rmtree` raise in the harness cleanup, aborting the whole benchmark/batch run

- **Phase 2b ID**: U4
- **CWE**: CWE-755 (Improper Handling of Exceptional Conditions), CWE-400
- **Severity**: Low
- **Preconditions**: Operator runs the benchmark (any target that will be scanned) or `batch scan --resume` against an attacker repo. For the benchmark path the link target must not contain a README.md > 100 bytes (e.g. `-> /tmp`), otherwise `has_valid_results` short-circuits into VULN-025.
- **Gate / caveat**: Persistent DoS of an operator tool until the link is removed; no data loss (rmtree refuses symlinks, so the link target is not deleted). The retry path (scan.py:300) is caught at scan.py:350; the benchmark and batch call sites are not.

## Static Data Flow Trace

1. **ENTRY**: Attacker commits a symlink `evil_VULNHUNT_RESULTS_x -> /tmp` at repo root; materialized in the clone.

2. **PROPAGATION**:
   - Benchmark: run.py:162 `has_valid_results` is False (no `/tmp/README.md` > 100 B) -> target appended to `to_scan` (171) -> run.py:178-179 `clean_prior_results(target["clone_dir"])`.
   - Batch: batch/run.py:132-134 `--resume` -> `clean_incomplete_results(f, log_filename=BATCH_LOG_FILENAME)`.
   - scan.py:104-107 / 81-84: entry name contains `_VULNHUNT_RESULTS_`, `os.path.isdir(full_path)` follows the link -> True.

3. **SINK**: scan.py:108 (and 88) `shutil.rmtree(full_path)` on a symlink raises
   `OSError: Cannot call rmtree on a symbolic link`. No try at benchmark/run.py:178-181, run.py:436-437 (`main`), or batch/run.py:133-136.

4. **IMPACT**: The benchmark aborts before any target is scanned (phase_scan never reaches `scan_targets`), and `batch scan --resume` aborts before scanning; every rerun fails identically until the operator finds and deletes the link.

---

**Report footer.** Exploit test: [test_vuln_046_symlinked_results_rmtree_dos.py](../exploit_tests/test_vuln_046_symlinked_results_rmtree_dos.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
