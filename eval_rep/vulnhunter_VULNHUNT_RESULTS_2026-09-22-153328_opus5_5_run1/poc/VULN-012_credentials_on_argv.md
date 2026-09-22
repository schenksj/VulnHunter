# VULN-012 Static PoC: API key and GitHub token passed on process argv

- Phase 2b: CAND-007 | CWE-214 | Severity: **Medium**
- Preconditions: a shared host, CI runner or container with other local users. Alternatively the agent reads `/proc/self/cmdline` (Linux).
- Exploit test: `exploit_tests/test_vuln_012_credentials_on_argv.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The operator configures `api_key` (api_key mode) and a GitHub scan or reports token.
2. **PROPAGATION.**
   - (a) build_settings.py:181 puts `env["ANTHROPIC_API_KEY"] = auth_token or cfg.anthropic.api_key`, and :218 serialises it into the settings JSON.
   - (b) `inject_token` (_url.py:123) rewrites the URL to `https://x-access-token:<tok>@github.com/...`.
3. **SINK.**
   - (a) subprocess_cli.py:547 `cmd.extend(["--settings", settings_value])` puts the key on the CLI argv.
   - (b) clone.py:118-119 `git clone … -- https://x-access-token:<tok>@…` and clone.py:250-258 `git fetch` put the token on git argv. Also publish.py:289 and issues_remote_report.py.
4. **IMPACT.** Any co-tenant running `ps -ef` for the duration of the session, or the git operation, reads the API key or token. The agent's own process can read it too, which feeds the VULN-003 exfiltration path.

---

**Report footer.** Exploit test: [test_vuln_012_credentials_on_argv.py](../exploit_tests/test_vuln_012_credentials_on_argv.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
