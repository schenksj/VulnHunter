[VULN-009] Static PoC: Ambient git credentials on steered clone (CWE-441) — HIGH

READ-ONLY AUDIT — static data flow trace, not executed.

Distinct root cause from VULN-008 (env inheritance, not path-prefix logic).

1. ENTRY: Same hint channel as VULN-008, but the attacker supplies an
   scp-form SSH hint on the allow-listed host:
     repo_hint = "git@github.com:evil-org/private-repo.git"
   -> agent/verify_resolve.py:46   _URL_LIKE_RE matches "git@[^:]+:"
   -> agent/verify_resolve.py:56-58  _hint_host -> "github.com" in
      allowed_hosts -> URL returned as-is.

2. PROPAGATION — the token guard deliberately does nothing for SSH URLs:
   -> agent/clone.py:98-103  inject_token(...)
   -> agent/_url.py:108      if parsed.scheme not in ("http", "https"):
                                 return repo_url     # scp-form skipped
   So NO path-prefix scoping is ever evaluated for SSH hints.

   Meanwhile the environment carries the operator's ambient identity:
   -> agent/clone.py:95-96   env = os.environ.copy()
                             env["GIT_TERMINAL_PROMPT"] = "0"
   The in-code comment (clone.py:92-94) states this is deliberate:
   "We deliberately leave GIT_ASKPASS and the user's credential.helper
   alone so the macOS keychain / gh helper can still authenticate."
   SSH_AUTH_SOCK (operator's ssh-agent) is inherited untouched.

3. SINK:
   -> agent/clone.py:118-123  git clone --depth 1 -- git@github.com:evil-org/private-repo.git
   ssh authenticates with the operator's agent key; the clone succeeds for
   ANY repo the operator's SSH identity can read — with zero path scoping.

4. IMPACT: Attacker-steered read of arbitrary private repos accessible to
   the operator's ambient git identity, exfiltrated via the verify verdict
   comment channel (verify_post.py:150). The documented macOS-keychain /
   ssh-agent assumption is the precondition. HIGH.


---

**Exploit test**: [exploit_tests/test_vuln_009_ambient_credentials_steered_clone.py](../exploit_tests/test_vuln_009_ambient_credentials_steered_clone.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
