[VULN-011] Static PoC: copytree symlink arbitrary local file read (CWE-59/22) — HIGH

READ-ONLY AUDIT — static data flow trace, not executed.

Precondition: attacker has write access to the publish destination repo
(granted by the partition threat model) and gets a verify run staged against
a results-dir they control.

1. ENTRY: Attacker commits to the publish dest repo:
     acme/target/vulnhunter_VULNHUNT_RESULTS_2026-01-01-000000/
       README.md          (normal file, passes validity check)
       phase1_output.md -> /Users/operator/.ssh/id_rsa   (SYMLINK)
       poc/VULN-001_x.md  -> /etc/passwd                   (SYMLINK)
   and authors/closes an issue whose `vulnhunt-results-dir` marker names
   that directory.

2. PROPAGATION:
   -> agent/verify.py:323-328   stage_report(target_repo_url, results_dir, ...)
   -> agent/issues_remote_report.py:217-236  git clone --no-checkout ... ;
      sparse-checkout; git checkout — materializes the symlinks on disk
      (git preserves symlinks in checkout by default).
   -> agent/issues_remote_report.py:245-249  rglob(results_dir_name) match
   -> agent/issues_remote_report.py:266      (match / "README.md").is_file()
      — follows symlinks itself, so even a symlinked README passes.
   NO symlink screening anywhere between match and copy.

3. SINK:
   -> agent/verify_resolve.py:252  shutil.copytree(downloaded.path, target)
   Default symlinks=False: copytree FOLLOWS each symlink and copies the
   TARGET'S CONTENT. The operator-host files (/Users/operator/.ssh/id_rsa,
   /etc/passwd, broker token files) are now real files inside the verify
   scratch report dir.

4. IMPACT: Arbitrary local file read on the operator host. Exfil channel:
   the verify LLM session reads the staged report files and the verdict
   comment posted by verify_post.py:150 (public, attacker-visible) carries
   content derived from them. HIGH.


---

**Exploit test**: [exploit_tests/test_vuln_011_copytree_symlink_arbitrary_file_read.py](../exploit_tests/test_vuln_011_copytree_symlink_arbitrary_file_read.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
