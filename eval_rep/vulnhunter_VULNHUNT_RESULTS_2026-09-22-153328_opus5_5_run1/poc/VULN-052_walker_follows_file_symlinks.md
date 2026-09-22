# VULN-052 Static PoC: The shared repo walker follows file symlinks out of the repo

- Phase 2b: CAND-088 | CWE-59 | Severity: **Low** (low-bandwidth disclosure)
- Exploit test: `exploit_tests/test_vuln_052_walker_follows_file_symlinks.py` (NOT EXECUTED; static verdict PASS, using a canary file)

1. **ENTRY.** The target repo commits `config.py` as a symlink to a file outside the repo.
2. **PROPAGATION.** vulnhunter_fix/graph/config.py:96-133 `safe_walk_files` yields any path where `path.is_file()` is true (it follows links), with no containment check.
3. **SINK.** sweep-root-causes.py:217-259 `pass2_pattern` reads the link target and records `(rel, line_no, pattern)` for each regex hit. Also affected: fallback.py:45-72 (def names → graph nodes) and build.py:63-82 (hash only).
4. **IMPACT.** Whether an outside file matches a sweep pattern, and on which lines, surfaces in sweep_summary and Path-B follow-up issues.

---

**Report footer.** Exploit test: [test_vuln_052_walker_follows_file_symlinks.py](../exploit_tests/test_vuln_052_walker_follows_file_symlinks.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
