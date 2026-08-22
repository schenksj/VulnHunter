# [VULN-001] Static PoC: scan_token leak via tautological host-match in verify mode

**Severity**: Medium (reduced from High)
**CWE**: CWE-441 / CWE-200
**Phase 2b ref**: VULN-LOG-001 (SG-2)
**Key locations**: `vulnhunter-agent/agent/verify.py:188-194,306-314`; `vulnhunter-agent/agent/_url.py:114`

## Preconditions
- Operator runs `vulnhunter --mode=verify` with a `scan_token` (GitHub PAT) configured.
- Operator supplies an issue URL whose host differs from `config.github.host` (e.g. an
  attacker-controlled GitHub Enterprise host or a non-configured host). Issue URLs are
  operator-supplied CLI positional args (`vulnhunter-agent/agent/__main__.py:1135`), so
  this requires the operator to pass a non-configured host — the reason severity was
  reduced from High to Medium.

## Data Flow Trace

1. ENTRY: Operator invokes verify with an issue URL on a non-configured host:
   `https://gh.example.attacker.com/org/repo/issues/1`
   -> `vulnhunter-agent/agent/__main__.py:1135` parses positional args → `issue_urls`
   -> `vulnhunter-agent/agent/verify.py:188`  `hosts = {ghv.issue_host(u) for u in issue_urls}`

2. PROPAGATION: The issue-URL-derived `host` is used directly as `expected_host`
   for token injection, with NO comparison against `config.github.host`:
   -> `vulnhunter-agent/agent/verify.py:194`  `host = next(iter(hosts))`
   -> `vulnhunter-agent/agent/verify.py:306`  `target_repo_url = _target_repo_url(records, host)`
   -> `vulnhunter-agent/agent/verify.py:307-314`  `clone_target_repo(target_repo_url, ..., github_token=scan_token, github_host=host, ...)`

3. SINK: `inject_token` compares the repo URL hostname against `expected_host` — but
   `expected_host` is the SAME issue-URL-derived host, so the check is tautological
   (always passes):
   -> `vulnhunter-agent/agent/_url.py:114`
      `if parsed.hostname.lower() != expected_host.lower(): return repo_url`
   Concrete: `parsed.hostname = "gh.example.attacker.com"`, `expected_host = "gh.example.attacker.com"`
   -> check passes → token embedded:
   -> `vulnhunter-agent/agent/_url.py:123`  `netloc = f"x-access-token:{token}@{parsed.hostname}"`
   Concrete resulting URL:
   `https://x-access-token:<SCAN_TOKEN>@gh.example.attacker.com/org/repo.git`
   The PAT is also sent as `Authorization: Bearer <scan_token>` on REST/GraphQL calls to
   `host` via `make_client(scan_token, ...)` (`verify.py:197`).

4. IMPACT: The operator's GitHub PAT is sent to an attacker-controlled (or
   non-configured) host via both the `Bearer` header and `x-access-token:` basic-auth
   URL. `config.github.host` is never referenced in `verify.py` (grep: zero matches).
   Contrast: in scan mode (SG-1) `expected_host = config.github.host` — the safe form.
   The verify path omits that binding, making the host-match tautological.

## Note on operator-supplied input
Issue URLs come from CLI positional args, not directly from a remote attacker. This is
why the verdict is Medium (reduced scope): a real mechanism, but it requires the operator
to pass a non-configured host rather than being triggerable by untrusted remote input.

---

**Exploit test**: [`../exploit_tests/test_vuln_001_scan_token_leak.py`](../exploit_tests/test_vuln_001_scan_token_leak.py) — PASS (static, not executed; read-only audit)
**Back to**: [`../README.md`](../README.md)
