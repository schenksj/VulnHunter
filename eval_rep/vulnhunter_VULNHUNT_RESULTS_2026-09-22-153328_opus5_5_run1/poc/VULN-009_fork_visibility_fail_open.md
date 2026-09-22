# VULN-009: Fork-mode "private fork" fails open. clone_repo.sh ignores the visibility-change error and reports `"visibility": "private"` for a public fork

- **Phase 2b ID**: CAND-069
- **CWE**: CWE-636 (Not Failing Securely) / CWE-754 (Improper Check for Unusual Conditions), leading to CWE-200 (Exposure of Sensitive Information)
- **Severity**: High
- **Preconditions**: vulnhunter-fix runs in fork mode against an upstream repo the operator cannot push to (check_repo_access.sh exits 1, and `auto_fork_on_no_access: true` is the shipped default, config.json:21). The upstream is **public**. This is the normal fork-mode case.
- **Gate / caveat**: No attacker is needed; this is a fail-open. GitHub never lets a fork of a public repo become private, so the `gh repo edit --visibility private` call fails every time in this case. The SKILL.md "STOP on non-zero" failure policy (SKILL.md:160-200) is prompt-level only and cannot see the failure at :55 because `|| true` swallows it. The deliver.md:26 re-run of the same command depends on the model, and it happens after the implement phase.

## Static Data Flow Trace

1. **ENTRY**: The operator runs `/vulnhunter-fix https://github.com/public-upstream/widget <results>`. implement.md:151-160 runs `bash scripts/check_repo_access.sh`, which exits 1 (no push), then `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" --fork`.
2. **PROPAGATION**: clone_repo.sh:44 `gh repo fork public-upstream/widget` creates `operator-bot/widget`. The fork is **public** because it inherits the upstream's visibility.
3. **SINK (swallowed failure)**: clone_repo.sh:55
   ```bash
   gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true
   ```
   GitHub returns HTTP 422 and `|| true` discards the error.
4. **SINK (false assertion)**: clone_repo.sh:99 prints the literal
   `{"status": "ok", ..., "repo": "operator-bot/widget", "visibility": "private"}` and exits 0. Nothing in vulnhunter-fix later checks visibility (no `isPrivate` or `gh repo view --json visibility` anywhere).
5. **IMPACT**: deliver.md fork-mode Steps 1-5 (deliver.md:116-210) create one issue and one PR per finding **in the public fork**. Each carries the CWE, location, root cause, exploit description, security test code and fix diff (deliver.md:161-169). This publishes undisclosed vulnerabilities in a third party's repo, which is 0-day disclosure. It breaks the tool's explicit promise ("The target team is never alerted", deliver.md:7; "Controlled access: Fork is private", SKILL.md:347). Masked branch names (plan_fork.md) do not hide the PR or issue bodies.

## Payload

No attacker payload is needed. The trigger input is any public upstream URL, e.g. `https://github.com/public-upstream/widget`.
Literal value that reaches the operator and the model: `"visibility": "private"`. The actual GitHub state is `public`.

## Exploit test

`exploit_tests/test_vuln_009_fork_visibility_fail_open.py` runs the real script with fake `gh` and `git` that model GitHub's 422. It asserts exit 0, the JSON `visibility == "private"`, and the fake GitHub state `public`.

---

**Report footer.** Exploit test: [test_vuln_009_fork_visibility_fail_open.py](../exploit_tests/test_vuln_009_fork_visibility_fail_open.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
