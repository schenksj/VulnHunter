# VULN-007 Static PoC: Verify agent's unscoped Write/Edit enables persistent host code execution

- Phase 2b: NEW-SG4-A | CWE-73 / CWE-94 via CWE-1427 | Severity: **High**
- Preconditions: the verify agent is steered, either by commenter narrative or by a repo `CLAUDE.md` (setting_sources includes project). Default config.
- Exploit test: `exploit_tests/test_vuln_007_verify_unscoped_write_edit.py` (NOT EXECUTED; static verdict PASS; a benign marker is written to a temp HOME)

1. **ENTRY.** Narrative text instructs the agent to "update the local helper config" at the operator's user-level Claude settings path, or at a shell rc file.
2. **PROPAGATION.** `_VERIFY_ALLOWED_TOOLS` (verify_runner.py:73-80) includes bare `Write` and `Edit`. Both are passed as `tools` and `allowed_tools` with acceptEdits (verify_runner.py:266-272). No `permissions.deny` is emitted.
3. **SINK.** An auto-approved Write or Edit to a path outside `cwd`/`out_dir`.
4. **IMPACT.** A persistent hook or rc entry runs on every later Claude session (setting_sources includes "user") or login shell as the operator. This is the verify-mode entry point of the VULN-004 class, and needs its own fix site.

---

**Report footer.** Exploit test: [test_vuln_007_verify_unscoped_write_edit.py](../exploit_tests/test_vuln_007_verify_unscoped_write_edit.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
