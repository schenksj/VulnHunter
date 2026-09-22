# VULN-020 Static PoC: A dot-segment hint bypasses the token path-prefix guard for additional-repo clones

- Phase 2b: CAND-042 | CWE-441 / CWE-22 | Severity: **Medium**
- Preconditions: the operator configured `verify.repo_aliases` or `token_path_prefixes` (the default is empty, which denies). Disclosure depends on the model echoing content.
- Exploit test: `exploit_tests/test_vuln_020_hint_dotdot_token_prefix_bypass.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** A commenter's narrative hint: `https://github.com/acme/../victim/private.git`, where `acme` is an alias owner.
2. **PROPAGATION.**
   - verify_resolve.py:89-93 accepts it (host `github.com` is allowed) and returns it verbatim.
   - `authorized_token_path_prefixes` (verify_resolve.py:103-121) → `("acme",)`.
3. **SINK.** _url.py:51-77 `_path_is_authorized` normalises only slashes and `.git`: `acme/../victim/private`.startswith(`acme/`) is True. inject_token (_url.py:108-126) yields `https://x-access-token:<operator token>@github.com/acme/../victim/private.git`, and clone.py:119 runs git. libcurl's dot-segment removal requests `/victim/private.git/info/refs`.
4. **IMPACT.** The operator's token authenticates a clone of a private repo outside the authorized owner. Its content is placed in the verify agent's read scope and can be echoed via VULN-039.

---

**Report footer.** Exploit test: [test_vuln_020_hint_dotdot_token_prefix_bypass.py](../exploit_tests/test_vuln_020_hint_dotdot_token_prefix_bypass.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
