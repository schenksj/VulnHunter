[VULN-008] Static PoC: Token path-prefix dot-segment bypass (CWE-441/22) — HIGH

READ-ONLY AUDIT — static data flow trace, not executed.

Precondition: operator uses the documented verify.repo_aliases feature (e.g.
alias "shared" -> https://github.com/acme/shared-libs.git), which populates
allowed_token_path_prefixes with owner "acme"
(verify_resolve.py:103-122 authorized_token_path_prefixes).

1. ENTRY: Attacker (issue commenter on a verified finding) posts a comment
   containing a cross-repo reference. The pre-flight extractor
   (verify.py:883-887) emits:
     repo_hint = "https://github.com/acme/../evil-org/repo.git"
   -> agent/verify.py:895-913   _process_clone_request(...)
   -> agent/verify_resolve.py:63-100  resolve_repo_hint():
      _URL_LIKE_RE matches; _hint_host -> "github.com" IS in allowed_hosts
      (host check is host-only, path not examined) -> returned as-is.

2. PROPAGATION:
   -> agent/verify_resolve.py:125-159  clone_additional_repo(url, ...,
        allowed_token_path_prefixes=("acme",))
   -> agent/clone.py:98-103  inject_token(url, token, host,
        allowed_path_prefixes=("acme",))
   -> agent/_url.py:116-119   _path_is_authorized("/acme/../evil-org/repo.git",
        ("acme",))
   -> agent/_url.py:51-60     _normalize_repo_path strips slashes + ".git"
        ONLY — no dot-segment resolution, no %-decoding.
   -> agent/_url.py:75        candidate.startswith("acme" + "/") ->
        "acme/../evil-org/repo".startswith("acme/") == TRUE  [BYPASS]
   Token attached: https://x-access-token:<OPERATOR_TOKEN>@github.com/acme/../evil-org/repo.git

3. SINK:
   -> agent/clone.py:118-123  git clone --depth 1 -- <effective_url> <target>
   git/libcurl canonicalize the path (RFC 3986 §5.2 remove_dot_segments)
   before the HTTP request: GET /evil-org/repo.git/info/refs?service=git-upload-pack
   with header Authorization: Basic x-access-token:<OPERATOR_TOKEN>.
   (%2e%2e form: GitHub frontends decode before routing — same result.)

4. IMPACT: Cross-boundary private-content disclosure: the operator's token
   authenticates a fetch of attacker-chosen private org repo content the
   path-prefix guard existed to deny; the cloned content lands in the verify
   scratch tree and is read back to the attacker via the public verdict
   comment channel (verify_post.py:150). Single comment is the whole
   delivery. HIGH.


---

**Exploit test**: [exploit_tests/test_vuln_008_token_path_prefix_dot_segment_bypass.py](../exploit_tests/test_vuln_008_token_path_prefix_dot_segment_bypass.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
