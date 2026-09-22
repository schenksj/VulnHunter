# VULN-033 Static PoC: Verify `stage_report` copytree follows symlinks from the reports repo

- Phase 2b: U1 | CWE-59 (+ CWE-400) | Severity: **Low** (reports-repo write access; verify-mode entry point, distinct from VULN-032)
- Exploit test: `exploit_tests/test_vuln_033_verify_stage_report_follows_symlinks.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The named report dir in the reports repo contains `evidence.txt` as a symlink to a host path, or to `/`, or a dangling link.
2. **PROPAGATION.** verify.py:323 → `stage_report` (verify_resolve.py:201) → `download_named_report` returns `downloaded.path`.
3. **SINK.** verify_resolve.py:249-252: `rmtree(target)` followed by `shutil.copytree(downloaded.path, target)` with the default `symlinks=False`.
4. **IMPACT.**
   - Host file contents are copied as regular files into the persistent verify run dir, which the verify agent reads (overlaps VULN-006).
   - A link to `/` exhausts disk.
   - A dangling link raises `shutil.Error`, which is not a `ResolveError`, so it escapes verify.py:329 and aborts the run.

---

**Report footer.** Exploit test: [test_vuln_033_verify_stage_report_follows_symlinks.py](../exploit_tests/test_vuln_033_verify_stage_report_follows_symlinks.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
