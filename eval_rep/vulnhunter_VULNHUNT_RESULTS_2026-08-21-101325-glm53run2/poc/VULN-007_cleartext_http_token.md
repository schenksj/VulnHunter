# [VULN-007] Static PoC: Operator token attached to cleartext `http://` URLs (CWE-319)

Severity: Medium (Phase 2b row 7)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Additional-repo hint author (as VULN-004) combined with a network MITM
position (same prerequisite Phase 2b recorded: "needs MITM + configured
alias/prefix").

## Trace

1. ENTRY: attacker-controlled `repo_hint` string:

   ```
   http://github.com/acme/shared-libs
   ```

   (cleartext scheme, allow-listed host, path under the operator's
   authorized prefix — or `/acme/../attacker/payload` per VULN-004).

2. PROPAGATION:
   -> vulnhunter-agent/agent/verify.py:1001   resolve_repo_hint —
      `_hint_host` returns `github.com`; allow-list passes.
   -> vulnhunter-agent/agent/verify.py:1012   clone_additional_repo(...)
   -> vulnhunter-agent/agent/clone.py:98-103  inject_token(...)

3. SINK: the scheme check accepts cleartext HTTP:
   -> vulnhunter-agent/agent/_url.py:107-109
      ```python
      parsed = urlparse(repo_url)
      if parsed.scheme not in ("http", "https"):   # http ADMITTED
          return repo_url
      ```
   -> vulnhunter-agent/agent/_url.py:123
      `netloc = f"x-access-token:{token}@{parsed.hostname}"` —
      literal sink value: `http://x-access-token:<OPERATOR_GH_TOKEN>@github.com/acme/shared-libs`
   -> vulnhunter-agent/agent/clone.py:118-119 — that URL is handed to
      `git clone` as-is; the token travels as HTTP Basic auth over
      cleartext.

   The behavior is pinned by the project's own tests —
   vulnhunter-agent/tests/test_url.py:79-81
   (`test_http_scheme_supported` asserts the token IS injected for
   `http://`), i.e. the weakness is intended/tested behavior, not an
   oversight a later patch fixed.

4. IMPACT: a network-position attacker reads the operator's GitHub token
   off the wire (Basic auth = base64 of `x-access-token:<token>`), then
   replays it against GitHub until expiry. Attacker goal achieved:
   full credential disclosure of the operator token.

## Verification performed

- _url.py:107-126 read: scheme gate is `not in ("http", "https")`;
  netloc injection at :123.
- test_url.py:79-81 read: http-scheme token injection asserted by the
  project's own suite.
- clone.py:118-119 read: effective URL reaches git argv.

See ../exploit_tests/test_vuln_007_http_token.py (pure-function proof).

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_007_http_token.py) · [Back to report](../README.md)*
