# VULN-009: Confused deputy in additional-repo clone

## Static PoC

1. **ENTRY**: A cross-repo hint in a verify issue comment resolves to a
   same-host, different-repo URL, e.g.:
   ```text
   github.cloud.example/org/evil-repo
   ```

2. **PROPAGATION**: `agent/verify_resolve.py:63` `resolve_repo_hint` only checks
   that the URL host is in `(issue_host, config.verify.allowed_clone_hosts)`;
   it does not restrict the repo path. The helper
   `authorized_token_path_prefixes` derives prefixes from operator aliases.
   For an alias `shared = "https://github.cloud.example/org/legit-repo.git"`
   it produces the prefix `org` (`verify_resolve.py:103-122`).

3. **SINK**: `clone_additional_repo` -> `shallow_clone` -> `inject_token`
   (`clone.py:98`) attaches the operator token whenever the URL path is under
   an authorized prefix. Because the prefix is only the owner, the URL
   `https://github.cloud.example/org/evil-repo.git` receives the token:
   ```text
   https://x-access-token:<scan_token>@github.cloud.example/org/evil-repo.git
   ```

## Impact

Attacker-chosen repos within the same alias owner receive the operator's
GitHub token, allowing the attacker to read private source code or perform
privileged git operations as the agent.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_009_alias_prefix_token_leak.py)

