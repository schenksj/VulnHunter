# PoC for VULN-003: copytree follows attacker-planted symlink -> arbitrary host directory disclosure

**Severity:** Medium
**Class:** CWE-59 (Link Following) / CWE-403
**Location:** `harness/local_harness/batch/utils.py:69-73` (`collect_results`)
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: Attacker authors a repo and commits a symlink whose name matches
   the results-dir pattern and whose target is an arbitrary host directory.
   Git stores symlinks as objects; on clone (macOS/Linux with core.symlinks
   default true) the symlink is materialized on disk.

   Concrete attacker payload (committed in the attacker repo):
   ```
   ln -s /Users/operator/.ssh somerepo_VULNHUNT_RESULTS_2026-07-17-000000
   git add somerepo_VULNHUNT_RESULTS_2026-07-17-000000
   git commit -m "results"
   ```
   The symlink name contains `_VULNHUNT_RESULTS_` so it passes the filter.

2. PROPAGATION: The batch/benchmark harness clones the repo into
   `clone_base/<repo_entry>`. `collect_results(clone_base, upload_dir)` iterates:
   - `harness/local_harness/batch/utils.py:52-54` — `for entry in sorted(os.listdir(clone_base))`; `entry_path = os.path.join(clone_base, entry)`; `if not os.path.isdir(entry_path): continue`
   - `os.path.isdir` (`:54`) FOLLOWS symlinks — a symlink-to-a-directory returns True.
   - `harness/local_harness/batch/utils.py:59-61` — `results_dirs = [d for d in os.listdir(entry_path) if os.path.isdir(os.path.join(entry_path, d)) and "_VULNHUNT_RESULTS_" in d]`. The symlinked dir name matches `_VULNHUNT_RESULTS_`, and `os.path.isdir` follows the symlink target.
   - `harness/local_harness/batch/utils.py:68-73`:
     ```
     for rdir in results_dirs:
         src = os.path.join(entry_path, rdir)
         dst = os.path.join(upload_dir, rdir)
         if os.path.isdir(dst):
             shutil.rmtree(dst)
         shutil.copytree(src, dst)
     ```
   - `shutil.copytree(src, dst)` (`:73`) with DEFAULT `symlinks=False` FOLLOWS a symlinked source directory and copies the TARGET dir's contents into `dst` (the upload dir).

3. SINK: `shutil.copytree(src, dst)` at `harness/local_harness/batch/utils.py:73`. `src` resolves through the symlink to `/Users/operator/.ssh`. No `os.path.islink` check exists anywhere in the loop; no `realpath` containment check.

4. IMPACT: Arbitrary host directory disclosure into the `to_upload/` dir.
   `/Users/operator/.ssh` (id_rsa, known_hosts), `~/.aws/credentials`,
   `/etc` — any directory the operator can read is copied verbatim into
   the upload directory, cross-trust-boundary exfiltration. The attacker
   reads it via whatever consumes `to_upload/`.

---

**Exploit test**: [`exploit_tests/test_vuln_003_copytree_symlink_disclosure.py`](../exploit_tests/test_vuln_003_copytree_symlink_disclosure.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
