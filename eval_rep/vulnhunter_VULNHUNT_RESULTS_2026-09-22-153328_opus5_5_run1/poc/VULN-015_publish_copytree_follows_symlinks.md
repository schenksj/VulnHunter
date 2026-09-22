# VULN-015 Static PoC: Publish copytree dereferences symlinks in the results dir

- Phase 2b: CAND-021 | CWE-59 → CWE-200 | Severity: **Medium** (non-default `--enable-bash --no-read-only` plus prompt injection)
- Exploit test: `exploit_tests/test_vuln_015_publish_copytree_follows_symlinks.py` (NOT EXECUTED; static verdict PASS, using a canary file under tmp_path)

1. **ENTRY.** With Bash enabled, the sandbox's allowWrite `["."]` (build_settings.py:30) permits the steered agent to create a symlink inside the results dir that points at a path outside it.
2. **PROPAGATION.** After the session, __main__.py:940 calls `publish_results(results_dir, …)` in the unsandboxed host process.
3. **SINK.** publish.py:343 `shutil.copytree(results_dir, target)` uses the default `symlinks=False`, so the link target's *content* is copied as a regular file. publish.py:347 then runs `git add`, followed by commit and push.
4. **IMPACT.** Host files that the sandbox's denyRead (`/home`, `/etc`, `/proc`, build_settings.py:27) was meant to protect are committed to the reports repo, bypassing the sandbox boundary.

---

**Report footer.** Exploit test: [test_vuln_015_publish_copytree_follows_symlinks.py](../exploit_tests/test_vuln_015_publish_copytree_follows_symlinks.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
