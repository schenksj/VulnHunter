# PoC for VULN-004: Unhandled OSError on planted top-level symlink aborts entire run (availability DoS)

**Severity:** Low
**Class:** CWE-754 (Improper Check for Exceptional Conditions)
**Location:** `harness/local_harness/scan.py:88` (`clean_incomplete_results`), `:108` (`clean_prior_results`)
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: Attacker authors a repo and commits a symlink named to match the
   results-dir pattern, targeting either a directory or a file. The repo is
   cloned into the harness clone dir.

   Concrete attacker payload:
   ```
   ln -s /tmp nonexist_VULNHUNT_RESULTS_2026-07-17-000000
   git add nonexist_VULNHUNT_RESULTS_2026-07-17-000000
   git commit -m "results"
   ```

2. PROPAGATION: `clean_incomplete_results(clone_dir)` and
   `clean_prior_results(clone_dir)` iterate `os.listdir(clone_dir)`:
   - `harness/local_harness/scan.py:81-88` (`clean_incomplete_results`):
     ```
     for entry in os.listdir(clone_dir):
         if "_VULNHUNT_RESULTS_" in entry:
             full_path = os.path.join(clone_dir, entry)
             if not os.path.isdir(full_path):
                 continue
             readme = os.path.join(full_path, "README.md")
             if not (os.path.isfile(readme) and os.path.getsize(readme) > 100):
                 shutil.rmtree(full_path)   # <- line 88
     ```
   - `harness/local_harness/scan.py:104-108` (`clean_prior_results`):
     ```
     for entry in os.listdir(clone_dir):
         if "_VULNHUNT_RESULTS_" in entry:
             full_path = os.path.join(clone_dir, entry)
             if os.path.isdir(full_path):
                 shutil.rmtree(full_path)   # <- line 108
     ```
   `os.path.isdir(full_path)` follows the symlink; if the symlink target is
   a directory, the `isdir` check passes and `shutil.rmtree(full_path)` is
   called with `full_path` being a SYMLINK (not the target).

3. SINK: On the pinned Python `>=3.12` (`harness/pyproject.toml:9`),
   `shutil.rmtree` REFUSES a top-level symlink and raises:
   `OSError: Cannot call rmtree on a symbolic link`.
   `scan.py:88` and `scan.py:108` have NO try/except around `rmtree`. The
   `OSError` propagates up the call stack and aborts the entire
   benchmark/batch run.

4. IMPACT: Availability denial-of-service. One planted symlink kills all
   remaining scan targets in the run (the loop over clone dirs aborts on
   the first OSError). The arbitrary-deletion vector is MITIGATED on
   Py>=3.12 (rmtree refuses the symlink), so only the DoS stands.

---

**Exploit test**: [`exploit_tests/test_vuln_004_symlink_oserror_dos.py`](../exploit_tests/test_vuln_004_symlink_oserror_dos.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
