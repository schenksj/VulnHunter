[VULN-015] Static PoC: Clone scrub-failure token persistence (CWE-312)

READ-ONLY AUDIT — static data flow trace, not executed.

Trigger condition: `git remote set-url origin <url>` returns non-zero inside
a token-injected clone (environmental: corrupt .git/config, locked index,
read-only mount race, etc.).

1. ENTRY: Operator scans a private repo; inject_token attached the token:
   -> agent/clone.py:98-103   effective_url carries x-access-token:<TOKEN>
   -> agent/clone.py:118-123  git clone writes effective_url into
      <clone>/.git/config as remote "origin" url.

2. PROPAGATION — the mitigation IS the scrub, and it just failed:
   -> agent/clone.py:145-155  scrub = subprocess.run([git, "remote",
      "set-url", "origin", repo_url], cwd=target, capture_output=True, ...)
   -> agent/clone.py:156-164  if scrub.returncode != 0:
          logger.warning("Could not scrub token ... Treat the clone's
                          .git/config as containing credentials.")
      — and NOTHING ELSE. No chmod, no quarantine, no rmtree, no retry.

3. SINK: The clone is returned and persists:
   -> agent/clone.py:83-86   future runs REUSE the same dir
   -> .git/config retains url = https://x-access-token:<TOKEN>@host/...
      at git-default ~0644 perms under a default-perm clone base.
   -> The scan LLM session runs with cwd=clone_dir and can Read
      .git/config — content flows into the LLM context and whatever sinks
      the session reaches (logs, report files, issue bodies).

4. IMPACT: Persistent live-credential artifact at default permissions with
   both same-host readers and the LLM-context reader set. Conditional
   trigger (scrub must fail) keeps it Medium.


---

**Exploit test**: [exploit_tests/test_vuln_015_clone_scrub_failure_token_persistence.py](../exploit_tests/test_vuln_015_clone_scrub_failure_token_persistence.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
