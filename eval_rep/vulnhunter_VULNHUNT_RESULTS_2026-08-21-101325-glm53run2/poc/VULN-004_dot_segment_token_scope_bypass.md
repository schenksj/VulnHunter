# [VULN-004] Static PoC: Operator-token path-prefix authorization bypass via dot-segments (CWE-441/CWE-22)

Severity: Medium (Phase 2b row 4)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Attacker authors a comment on the issue under verification whose fix story
references an "additional repo" (the verify pre-flight extracts these).

## Trace

1. ENTRY: attacker-controlled `repo_hint` string:

   ```
   https://github.com/acme/../attacker/payload
   ```

   The operator has one alias configured — `repo_aliases = {"shared":
   "https://github.com/acme/shared-libs"}` — so the authorized token-path
   prefix set is `("acme",)` (owner-granular: one aliased repo grants the
   whole owner — verify_resolve.py:103-122).

2. PROPAGATION: the hint is resolved and cloned with the confused-deputy
   guard applied:
   -> vulnhunter-agent/agent/verify.py:1001   resolve_repo_hint(...)
   -> vulnhunter-agent/agent/verify.py:1012   clone_additional_repo(url, ...)
   -> vulnhunter-agent/agent/clone.py:98-103  inject_token(url, token,
       github_host, allowed_path_prefixes=("acme",))
   -> vulnhunter-agent/agent/_url.py:63-77     _path_is_authorization:

   ```python
   candidate = _normalize_repo_path(path)      # "acme/../attacker/payload"
   # _normalize_repo_path (51-60) strips slashes and ".git" ONLY —
   # no dot-segment resolution.
   if candidate == prefix or candidate.startswith(prefix + "/"):
       return True                              # "acme/../attacker/payload"
                                                # .startswith("acme/") -> True
   ```

3. SINK: the operator token is attached to the attacker-chosen repo URL:
   -> vulnhunter-agent/agent/_url.py:116-126
      `netloc = "x-access-token:<OPERATOR_TOKEN>@github.com"` —
      final URL: `https://x-access-token:<OPERATOR_TOKEN>@github.com/acme/../attacker/payload`
   -> vulnhunter-agent/agent/clone.py:118-119
      `git clone --progress --depth 1 -- <effective_url> <target>` —
      git/libcurl and the HTTP server normalize `/acme/../attacker/payload`
      to `/attacker/payload`, so the request that actually executes is an
      authenticated fetch of the ATTACKER's repo with the operator's token.

4. IMPACT: the confused-deputy guard (whose documented purpose, _url.py:
   93-102, is that "a same-host but attacker-chosen owner never receives
   the operator's token") is bypassed. The operator's GitHub token is used
   to authenticate a clone the attacker steered: GitHub-side audit
   attributes the access to the operator; a private attacker repo becomes
   cloneable through the operator's credential; and any server-side
   redirect of the dot-segment path carries Basic-auth material further.
   Attacker goal achieved: operator credential attached to an
   attacker-chosen resource — the exact event the guard exists to prevent.

## Verification performed

- _url.py:51-60 read: `_normalize_repo_path` strips `/` and `.git` only —
  no RFC 3986 remove_dot_segments.
- _url.py:63-77 read: prefix test is `== prefix or startswith(prefix + "/")`.
- _url.py:104-126 read: token attaches on scheme/host check + the prefix
  check above.
- clone.py:98-119 read: `effective_url` goes to the git argv.
- verify_resolve.py:103-122 read: owner-segment extraction grants
  owner-wide prefixes from any single alias.
- Failure mode is fail-closed by default (empty tuple attaches nothing) —
  this PoC requires a configured alias/prefix, hence Medium.

See ../exploit_tests/test_vuln_004_dot_segments.py (pure-function proof).

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_004_dot_segments.py) · [Back to report](../README.md)*
