# VULN-007: Confused deputy / token leak in verify-mode GitHub client

## Static PoC

1. **ENTRY**: Operator runs `--mode=verify` with an attacker-supplied issue URL:
   ```text
   https://attacker-controlled.example.com/org/repo/issues/1
   ```

2. **PROPAGATION**: `agent/_github_verify.py:123` `parse_issue_url(url)` extracts
   `owner`, `repo`, and `number` but accepts the host from the URL. The
   orchestrator uses `issue_host(url)` to build the clone URL, then calls
   `_github_verify.make_client(token=config.github.scan_token, ...)` at
   `_github_verify.py:595`.

3. **SINK**: `make_client` unconditionally attaches the operator's GitHub
   scan token as a `Authorization: Bearer <token>` header for the client
   without checking that the host matches `config.github.host`:
   ```python
   return httpx.AsyncClient(
       verify=verify_ssl,
       timeout=timeout,
       headers=_headers(token),
   )
   ```
   `clone.py:118` separately uses `inject_token` to rewrite the clone URL on
   the same host.

## Impact

An attacker who can supply the issue URL receives the operator's GitHub token
at a host they control, achieving credential theft and proxying the agent's
    privileged requests.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_007_verify_client_token_leak.py)

privileged requests.
