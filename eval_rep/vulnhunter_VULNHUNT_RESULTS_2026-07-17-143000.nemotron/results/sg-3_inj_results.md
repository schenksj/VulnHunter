# SG-3 INJ Trace Results

## Input #6: GitHub tokens via env (`ANTHROPIC_API_KEY`, `VULNHUNT_GITHUB_SCAN_TOKEN`, `VULNHUNT_GITHUB_REPORTS_TOKEN`)

### Disposition: **SAFE**

**Reasoning:**
- **Command Injection (CWE-78)**: Tokens flow into `inject_token()` → embedded as basic-auth in URL → passed to `git clone/fetch` via static `subprocess.run(argv)` with `--` end-of-options separator. Git executable resolved at module load via `shutil.which()`. `_reject_option_like()` guards against argv option injection (CWE-88). No shell invocation.
- **SSRF / URL Injection (CWE-918)**: `inject_token()` validates `parsed.hostname.lower() == expected_host.lower()` before injection. Token only injected for matching host. Non-matching URLs returned unchanged. Host allowlist enforced in verify mode via `resolve_repo_hint()`.
- **Path Traversal (CWE-22)**: Tokens not used in filesystem paths. Repo name derived via `_derive_repo_name()` which sanitizes with regex `[^A-Za-z0-9._-]` → `_` and resolves base with `Path.resolve()`.
- **SQL Injection**: No SQL operations in clone stage.
- **XSS (CWE-79)**: No HTML rendering in clone stage.
- **Code Injection / SSTI (CWE-94)**: No code evaluation or template rendering with user input.
- **API Query Injection**: No JQL/Elasticsearch/GraphQL/LDAP/XPath construction.
- **XXE (CWE-611)**: No XML parsing.
- **File Upload (CWE-434)**: No file upload handling.
- **LDAP Injection (CWE-90)**: No LDAP operations.
- **Open Redirect (CWE-601)**: No redirect sinks.
- **Header Injection (CWE-113)**: Tokens used in `Authorization: Bearer {token}` header via httpx. Tokens sourced from operator-controlled env vars/broker files (not attacker-controlled in production). httpx does not sanitize header values, but Gate 2a eliminates: input not attacker-controlled in deployment.

**Gate 2a**: Tokens come from `VULNHUNT_*` env vars or broker token dir — operator/deployment controlled. Threat model notes "if attacker controls env" as conditional; in production deployment, env vars are set by operator, not attacker.

---

## Input #8: GitHub API response / `effective_url` with injected token (clone.py:98-103, _url.py:80-126)

### Disposition: **SAFE**

**Reasoning:**
- **Command Injection**: `effective_url` constructed by `inject_token()` with validated host, passed to `git clone/fetch` via static argv with `--` separator. `_reject_option_like()` rejects leading-dash URLs. Git executable resolved at module load.
- **SSRF / URL Injection**: `inject_token()` only rewrites URLs where `parsed.hostname.lower() == expected_host.lower()`. Scheme restricted to `http`/`https`. Existing credentials cause early return (no overwrite). Path authorization via `allowed_path_prefixes` for additional repos.
- **Path Traversal**: `effective_url` not used in filesystem paths. Clone target derived from original `repo_url` via `_derive_repo_name()` (sanitized).
- **Other INJ classes**: No SQL, HTML, template, code eval, query language, XML, LDAP, file upload, or redirect sinks reached by this value.

**Gate 2a**: `effective_url` is constructed by agent code from operator-configured `github_host` and `github_token`. Attacker does not control the token or host configuration. The repo URL comes from operator (scan mode) or operator-authored aliases (verify mode) — not attacker-controlled in production.

---

## Summary

| Input | Disposition | Rationale |
|-------|-------------|-----------|
| #6 GitHub tokens (env) | **SAFE** | Not attacker-controlled in production; all sinks guarded (argv static, host validation, path sanitization) |
| #8 effective_url (token-injected) | **SAFE** | Constructed from trusted config; host-validated; passed to git via safe argv |

**No CANDIDATE, CROSS-CLASS, or DESIGN-INTENT findings for INJ class group in SG-3 partition.**