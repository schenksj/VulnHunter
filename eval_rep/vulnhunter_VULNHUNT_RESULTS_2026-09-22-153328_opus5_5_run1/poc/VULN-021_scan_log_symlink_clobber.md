# VULN-021: Repo-committed scan-log symlink makes the harness truncate and overwrite an arbitrary host file

- **Phase 2b ID**: CAND-056
- **CWE**: CWE-59 (Improper Link Resolution Before File Access)
- **Severity**: Medium
- **Preconditions**: Operator runs the batch harness (`local_harness.batch.run scan`) or benchmark against an attacker-authored repo. `core.symlinks=true` (default on macOS/Linux). The attacker needs a guessable target path; relative paths into the harness checkout are deterministic because clones live at `harness/repos_being_scanned/<owner>__<repo>` (config.py:38).
- **Gate / caveat**: Content written is claude stream-json, so this is clobbering/truncation (integrity/DoS), not code injection. It adds a new capability only in `--readonly` mode (default mode already runs repo code by design), and even there VULN-008 hooks dominate. The fix is independent. Benchmark path: `clean_prior_results` (scan.py:110-112) removes a link whose target exists (`isfile` follows the link), but a dangling link survives and `open("w")` creates its target.

## Static Data Flow Trace

1. **ENTRY**: Attacker commits a symlink at the repo root:
   `batch_scan.log -> ../../local_harness/config.py`
   -> batch/run.py:112-113 `shallow_clone()` materializes it at
   `harness/repos_being_scanned/evil__repo/batch_scan.log`.

2. **PROPAGATION**: batch/run.py:155 `scan_targets(targets, log_filename=BATCH_LOG_FILENAME)` (config.py:41 `"batch_scan.log"`)
   -> scan.py:341 `scan_folder_with_retry(clone_dir, log_filename="batch_scan.log")`
   -> scan.py:291 `log_file = os.path.join(folder_path, log_filename)` = `<clone>/batch_scan.log` (the symlink)
   -> scan.py:304 `scan_folder(folder_path, log_file=log_file)`. No `lstat`/`islink`/`O_NOFOLLOW` anywhere in the harness.

3. **SINK**: scan.py:238 `with open(log_file, "w") as log:` follows the link and truncates
   `harness/local_harness/config.py`; scan.py:243 writes every stream-json event line into it, e.g.
   `{"type":"system","subtype":"init",...}`.

4. **IMPACT**: The harness's own `config.py` (or any operator-writable file reachable by a relative or guessed absolute path, e.g. `~/.bashrc`, `~/.claude/settings.json`) is destroyed and replaced with JSON lines. The next harness run fails to import config (DoS); other targets lose data. Benchmark variant: a dangling `benchmark_scan.log -> ../../../new_file` creates an attacker-named file with scan output.

---

**Report footer.** Exploit test: [test_vuln_021_scan_log_symlink_clobber.py](../exploit_tests/test_vuln_021_scan_log_symlink_clobber.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
