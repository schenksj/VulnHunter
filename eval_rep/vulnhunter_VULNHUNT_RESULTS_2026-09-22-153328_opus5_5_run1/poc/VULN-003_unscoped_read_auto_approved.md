# VULN-003 Static PoC: Unscoped, auto-approved Read in the scan session exposes host files

- Phase 2b: CAND-008 sub-variant (a) | CWE-441 → CWE-200 | Severity: **High**
- Preconditions: the model follows repo-embedded instructions (prompt injection via README, code comments or CLAUDE.md). Default config.
- Exploit test: `exploit_tests/test_vuln_003_unscoped_read_auto_approved.py` (NOT EXECUTED; static verdict PASS on the host-side policy; the model step is simulated)

1. **ENTRY.** Repo content instructs the agent to include the contents of the operator's config file (for example `~/.config/vulnhunter/config.toml`) in its report.
2. **PROPAGATION.** The default tool set at config.py:572 is `["Agent","Glob","Read","Write"]`. runner.py:689-691 passes it as both `tools` and `allowed_tools`, with `permission_mode="acceptEdits"` (config.py:575-576).
3. **SINK.** A bare `Read` allow rule auto-approves every path. The only filesystem policy is `sandbox.filesystem` (build_settings.py:25-30, 99-112), which confines Bash, not the Read tool. No `permissions.deny` or path-scoped rule is emitted.
4. **IMPACT.** The file content lands in the results dir. It is then published (publish.py:343) and rendered into issues filed on the scanned repo (__main__.py:1051-1053), which is an attacker-readable channel. The result is disclosure of operator tokens and cloud credentials.

---

**Report footer.** Exploit test: [test_vuln_003_unscoped_read_auto_approved.py](../exploit_tests/test_vuln_003_unscoped_read_auto_approved.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
