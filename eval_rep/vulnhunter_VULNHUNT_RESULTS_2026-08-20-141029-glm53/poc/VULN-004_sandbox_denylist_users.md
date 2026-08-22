# [VULN-004] Sandbox `denyRead` list omits `/Users` (non-Linux home roots)

**Severity: Medium (CONFIRMED)** · CWE-1188 / CWE-668 · Exploit test: `exploit_tests/test_vuln_004_sandbox_deny_users.py`

## Static PoC — data flow trace

1. ENTRY: Every scan builds the Claude Code sandbox settings
   (`_build_sandbox`, `agent/build_settings.py:99-112`) from module constants:
   ```python
   _SANDBOX_DENY_READ_PATHS = ["/app", "/etc", "/proc", "/root", "/home", "/var", "/sys", "/run"]   # :27
   _SANDBOX_DENY_WRITE_PATHS = ["/"]
   _SANDBOX_ALLOW_READ_PATHS = ["."]
   _SANDBOX_ALLOW_WRITE_PATHS = ["."]
   ```
   In the sandbox model, `denyRead` overrides `allowRead`; reads are otherwise
   permitted. The deny list enumerates **Linux** home roots only.

2. PROPAGATION: On macOS the operator's home is `/Users/<user>` — not in the
   list. `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`,
   `~/Library` keychains paths are all readable by the sandboxed CLI running
   inside the untrusted clone (cwd=`clone_dir`, allowRead `.`).

3. SINK: The scanned repo's prompt-injected content directs tool calls (Read/Grep
   are always allowed) at those paths. Network egress is confined to the
   Anthropic/Bedrock host (`_sandbox_allowed_domains`, `build_settings.py:78-96`),
   so the exfiltration channel is the one thing the sandbox *does* allow writing:
   the results dir (`allowWrite ["."]`) — which the publish stage then pushes to
   the destination repo under the operator identity (VULN-005 path), and issue
   bodies posted to GitHub.

4. IMPACT: On non-container (macOS / Windows MSYS-root) hosts, a
   prompt-injected scan reads operator secrets (SSH keys, cloud credentials,
   gh token file) and exfiltrates them through the sanctioned publish/issues
   channels. Containerized Linux deployments are covered by `/root`/`/home`.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_004_sandbox_deny_users.py` calls the **real**
`build_settings._build_sandbox` with a default-mode config and asserts: the
current user's real home directory (`Path.home()`) is not covered by any
`denyRead` prefix (on macOS it is `/Users/...`), `/home` is present (proving
the list is Linux-centric), `allowWrite == ["."]` (results-dir exfil channel),
and `allowedDomains` contains only the inference host. Result: **PASS (static
verification — constants re-read at `build_settings.py:27-30, 99-112`).**

---

[Exploit Test](../exploit_tests/test_vuln_004_sandbox_deny_users.py) · [Back to README](../README.md)
