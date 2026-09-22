# VULN-058 Static PoC: `worktree-reset.py` appends the retry log through a committed symlink

- Phase 3d sweep instance (same root cause as VULN-054) | CWE-59 | Severity: **Low**. It only fires on a repair-loop retry.
- Preconditions: in-place mode, an attacker commit, and at least one repair retry (verify.md:548).
- Exploit test: `exploit_tests/test_vuln_058_retry_log_symlink_append.py` (NOT EXECUTED; static verdict PASS, using a real temporary git repo, a linked worktree, and a canary file)

1. **ENTRY.** The attacker commits `.vulnhunter-fix/worktrees/retry_log.jsonl` as a symlink to a host file. Worktrees are later created beside it at `.vulnhunter-fix/worktrees/<key>` (setup_worktree.sh).
2. **PROPAGATION.**
   - worktree-reset.py:91-92 records `dirty_files` from `git status --porcelain` in the worktree. Untracked names are not quoted for `$`, `(`, `)` or spaces, so a file created by the attacker's own test suite can be named `$(cmd)`.
   - The default `log_root` is `worktree.parent` (worktree-reset.py:131).
3. **SINK.** worktree-reset.py:133-136 `log_path.open("a")` follows the link and appends a JSON line holding `reason` and `aborted_files`.
4. **IMPACT.** An attacker-influenced line is appended to a host file. With an rc target, the `$(...)` inside a double-quoted JSON word runs at the next shell start.
- **Fix:** Open the log with `os.open(..., O_APPEND|O_CREAT|O_NOFOLLOW)` under a work root that is verified not to be tracked or symlinked.

---

**Report footer.** Exploit test: [test_vuln_058_retry_log_symlink_append.py](../exploit_tests/test_vuln_058_retry_log_symlink_append.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
