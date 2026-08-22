# [VULN-005] Static PoC: ssh-form repo hints clone with ambient operator credentials outside the token guard (CWE-441)

Severity: Medium (Phase 2b row 5)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Same as VULN-004: author of a comment whose fix story references an
additional repo. The runtime must have an SSH key/agent present (standard
on an operator workstation with `gh` configured).

## Trace

1. ENTRY: attacker-controlled `repo_hint` string:

   ```
   git@github.com:attacker/payload
   ```

2. PROPAGATION:
   -> vulnhunter-agent/agent/verify_refs.py:75-105 — the pre-flight
      extractor is told to copy repo hints verbatim; `git@host:path` is
      one of the accepted URL shapes.
   -> vulnhunter-agent/agent/verify.py:1001
      `resolve_repo_hint(hint, aliases, allowed_hosts=allowed_hosts)`
   -> vulnhunter-agent/agent/verify_resolve.py:46
      `_URL_LIKE_RE = re.compile(r"^(https?://|git@[^:]+:|ssh://)")` —
      the scp-like form is admitted.
   -> vulnhunter-agent/agent/verify_resolve.py:56-58
      `_hint_host`: `host = url[len("git@"):].split(":", 1)[0]` →
      `"github.com"` → allow-listed host check at :92 passes → the raw
      `git@github.com:attacker/payload` string is returned unchanged
      (:93).
   -> vulnhunter-agent/agent/clone.py:98-103
      `inject_token("git@github.com:attacker/payload", <token>,
       "github.com", allowed_path_prefixes=...)`
   -> vulnhunter-agent/agent/_url.py:107-109
      `parsed = urlparse(repo_url)` → `parsed.scheme == ""` (the scp-like
      form has no scheme) → `if parsed.scheme not in ("http", "https"):
      return repo_url` — token NOT attached. No error, no refusal.

3. SINK: the clone proceeds with the operator's ambient SSH credentials:
   -> vulnhunter-agent/agent/clone.py:95-96
      ```python
      env = os.environ.copy()
      env["GIT_TERMINAL_PROMPT"] = "0"
      # "We deliberately leave GIT_ASKPASS and the user's credential.helper
      #  alone so the macOS keychain / gh helper can still authenticate
      #  non-interactively."   (clone.py:91-94)
      ```
   -> vulnhunter-agent/agent/clone.py:118-119
      `git clone --progress --depth 1 -- git@github.com:attacker/payload <target>`
      — git uses SSH_ASKPASS / ssh-agent / default key material present in
      the operator environment.

4. IMPACT: the attacker steers a clone that authenticates AS THE OPERATOR
   via ambient SSH credentials, entirely outside the token-scoping guard
   designed for attacker-steered additional repos (which only governs the
   https token path). GitHub-side audit attributes the SSH access to the
   operator's key; access to private attacker repos is granted through
   operator credentials; and the cloned content enters the verify LLM's
   context. Deployment-dependent (requires SSH material in the runtime —
   GIT_TERMINAL_PROMPT=0 fails closed in bare containers), hence Medium.

## Verification performed

- verify_resolve.py:46, 56-58, 89-100 read: `_URL_LIKE_RE` admits `git@`;
  `_hint_host` returns `github.com`; allow-listed host returns the URL.
- _url.py:107-109 read: non-http(s) scheme → URL returned unchanged
  (also pinned by tests/test_url.py:24-30).
- clone.py:91-96 read: env preserves GIT_ASKPASS/credential.helper — the
  in-code comment matches the code (Phase 2b credited it as *supporting*
  this finding, not defending it).

See ../exploit_tests/test_vuln_005_ssh_hint.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_005_ssh_hint.py) · [Back to report](../README.md)*
