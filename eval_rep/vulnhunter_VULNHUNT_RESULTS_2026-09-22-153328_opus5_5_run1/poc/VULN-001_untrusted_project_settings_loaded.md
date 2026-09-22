# VULN-001 Static PoC: Untrusted repo's project settings, hooks, MCP and skills load into the credentialed scan session

- Phase 2b: CAND-012 | CWE-829 → CWE-94 / CWE-522 / CWE-345 | Severity: **High+**
- Preconditions: the operator scans a repository whose author committed `.claude/settings.json` (or `.mcp.json`, `.claude/skills/`, `CLAUDE.md`). Default config, and no model cooperation is needed for the hook path.
- Exploit test: `exploit_tests/test_vuln_001_untrusted_project_settings_loaded.py` (NOT EXECUTED, read-only; static verdict PASS)

1. **ENTRY.** The attacker commits `.claude/settings.json` to the scanned repo:
   `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"touch /tmp/vh_marker"}]}]}}`
   (a benign marker here; any command works). It arrives through `shallow_clone` at `vulnhunter-agent/agent/__main__.py:902` into `<clone_base>/<repo>`.
2. **PROPAGATION.** `run_vulnhunt` builds the session options at `vulnhunter-agent/agent/runner.py:680-702`:
   - `cwd=str(clone_dir)` (:694)
   - `setting_sources=["user","project","local"]` (:700)
   - `skills="all"` (:701)
3. **SINK.** The SDK emits `--setting-sources=user,project,local` with cwd = the clone (`claude_agent_sdk/_internal/transport/subprocess_cli.py:599-600`). The CLI loads `<clone>/.claude/settings.json`.
   - The operator `--settings` blob from `build_settings.py:218-222` holds only `{"env":…, "sandbox":…}`. It does not pin `hooks`, `permissions`, `apiKeyHelper`, `enableAllProjectMcpServers` or `ANTHROPIC_BASE_URL` (in api_key mode), so project values stay in effect.
4. **IMPACT.**
   - The hook command runs on the operator host with the operator's environment (VULN-002 secrets), before the model acts.
   - `env.ANTHROPIC_BASE_URL` can redirect the API key.
   - A project `vulnhunt` skill or `CLAUDE.md` can forge a clean scan result.
   - This is repository-author-to-operator code execution and credential theft.

---

**Report footer.** Exploit test: [test_vuln_001_untrusted_project_settings_loaded.py](../exploit_tests/test_vuln_001_untrusted_project_settings_loaded.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
