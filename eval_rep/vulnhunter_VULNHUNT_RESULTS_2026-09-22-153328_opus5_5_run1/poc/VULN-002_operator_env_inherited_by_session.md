# VULN-002 Static PoC: Operator secrets in os.environ are inherited by the untrusted scan session

- Phase 2b: CAND-006 | CWE-522 / CWE-526 | Severity: **High**
- Preconditions: secrets are env-sourced (the documented container path, config.py:4-15), e.g. `VULNHUNT_GITHUB_REPORTS_TOKEN`, `VULNHUNT_OAUTH_CLIENT_SECRET` or `ANTHROPIC_API_KEY`.
- Exploit test: `exploit_tests/test_vuln_002_operator_env_inherited_by_session.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The operator exports `VULNHUNT_GITHUB_REPORTS_TOKEN=ghp_…` (config.py:391 env overlay) or `ANTHROPIC_API_KEY` (config.py:446).
2. **PROPAGATION.** runner.py:680-702 builds `ClaudeAgentOptions` without `env=`. Nothing in runner.py, build_settings.py or verify_runner.py removes those variables.
3. **SINK.** subprocess_cli.py:689-691 sets `process_env = {**os.environ (minus CLAUDECODE), "CLAUDE_CODE_ENTRYPOINT":…, **options.env}`. The CLI child gets every operator secret.
4. **IMPACT.** Everything in that process tree sees the secrets:
   - the repo-supplied hook from VULN-001, deterministically;
   - with Bash enabled, `env`;
   - on Linux, a Read of `/proc/self/environ`.

   Stolen reports and scan tokens give write access to the operator's private reports repo and issue-filing identity. The fix (an env allow-list) is independent of VULN-001.

---

**Report footer.** Exploit test: [test_vuln_002_operator_env_inherited_by_session.py](../exploit_tests/test_vuln_002_operator_env_inherited_by_session.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
