# VULN-030 Static PoC: GitHub token attached to plain `http://` URLs

- Phase 2b: CAND-004 | CWE-319 | Severity: **Low**
- Preconditions: an `http://github.com/...` URL (op-cli, or a verify hint that passes `_URL_LIKE_RE` at verify_resolve.py:46), plus an active on-path attacker who answers with 401.
- Exploit test: `exploit_tests/test_vuln_030_token_over_http.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** Repo URL `http://github.com/acme/repo`.
2. **PROPAGATION.** _url.py:108 `if parsed.scheme not in ("http", "https")` admits http. This contradicts the docstring at :89 ("Only rewrites HTTPS URLs").
3. **SINK.** _url.py:123-126 returns `http://x-access-token:<tok>@github.com/acme/repo`. That URL is used by git clone (clone.py:98, 119) and fetch (clone.py:239, 250).
4. **IMPACT.** The token crosses the network in cleartext Basic auth when challenged. An on-path attacker gets GitHub scan or reports credentials.

---

**Report footer.** Exploit test: [test_vuln_030_token_over_http.py](../exploit_tests/test_vuln_030_token_over_http.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
