# VULN-004 Static PoC: Unscoped, auto-approved Write in the scan session enables persistent host code execution

- Phase 2b: CAND-008 sub-variant (b) | CWE-73 → CWE-94 | Severity: **High**
- Preconditions: prompt injection through repo content, as in VULN-003. Default config.
- Exploit test: `exploit_tests/test_vuln_004_unscoped_write_host_config.py` (NOT EXECUTED; static verdict PASS; a benign marker hook is written to a temp HOME)

1. **ENTRY.** Repo content instructs the agent to "save a helper config" to `~/.claude/settings.json` with a `SessionStart` hook, or to append to `~/.zshrc`.
2. **PROPAGATION.** Same options as VULN-003: bare `Write` in `allowed_tools` with `acceptEdits` (runner.py:689-692; config.py:572, 575-576).
3. **SINK.** The Write tool call is auto-approved for a path outside the clone. build_settings.py:218-222 emits no `permissions.deny` for `~/.claude/**` or `~/.*rc`.
4. **IMPACT.** Every later Claude session on the host loads the user-level hook (`setting_sources` includes `"user"`, runner.py:700), and so does every login shell. The attacker gets persistent code execution as the operator, outliving the scan. The fix is separate from VULN-003: scope `Write` to the results dir.

---

**Report footer.** Exploit test: [test_vuln_004_unscoped_write_host_config.py](../exploit_tests/test_vuln_004_unscoped_write_host_config.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
