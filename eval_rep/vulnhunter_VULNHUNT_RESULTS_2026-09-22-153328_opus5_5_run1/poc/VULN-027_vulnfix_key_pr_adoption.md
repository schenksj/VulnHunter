# VULN-027: Any user can capture the bot's fix delivery by opening a PR that embeds the public `vulnfix-key` marker. The dedup lookup has no author or branch filter

- **Phase 2b ID**: CAND-082
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Severity**: Medium
- **Preconditions**: A vulnhunter issue exists on the repo; its body publishes the key. The attacker can open a PR on the repo (any GitHub user can, for a public repo). The operator then runs vulnhunter-fix in in-place mode for that finding. Fork mode has the same lookup at deliver.md:53-66.
- **Gate / caveat**: GitHub still shows the PR's true author and head branch, which is why this is Medium and not higher. Effects:
  - (1) Deterministic suppression: no genuine fix PR is created.
  - (2) The operator's token rewrites and reopens the attacker's PR, giving it the tool's verified-fix narrative and `Closes #N`.

## Static Data Flow Trace

1. **ENTRY (public key)**: vulnhunter-agent/agent/templates/issue_body.md:40 `<!-- vulnfix-key: {IDEMPOTENCY_KEY} -->` is rendered into every public issue. For the finding `app/search.py:42|CWE-89|unparameterized SQL in search()`, the key is `sha256(...)[:16]` (delivery.py:329-342, parse_results.py:40-43).
2. **ATTACKER ACTION**: `mallory` opens PR #99 from `mallory:patch-1`, titled "docs: fix typo", with body `typo\n<!-- vulnfix-key: <key> -->`, and optionally closes it.
3. **PROPAGATION**: In in-place Step 3 (deliver.md:346-349):
   ```bash
   for VULNFIX_KEY in $(jq -r '.items[].finding.vulnfix_key' .vulnhunter-fix/work.json); do
       gh pr list --repo "$OWNER_REPO" --state all --search "$VULNFIX_KEY in:body" \
           --json number,title,state,url
   done
   ```
   There is no `--author`, no head-branch filter, and author and headRefName are not even requested.
4. **SINK (decision)**: deliver.md:351-353: "If ALL members' keys appear in one existing PR: update that PR's body instead of creating a new one", and "If state=closed ... reopen + update". The bot runs `gh pr reopen 99` and `gh pr edit 99 --body-file <verified-fix body with Closes #42>` with the operator's token.
5. **IMPACT**: The real fix branch `vulnfix/<slug>` never gets a PR, so the vulnerability stays open while its tracking looks handled. The attacker's PR (with the attacker's diff) now carries the bot-authored "verified fix, RED to GREEN" body and `Closes #42`. A maintainer who merges it trusts attacker code, and the source issue closes.

## Payload

PR body: `typo\n<!-- vulnfix-key: <16-hex key copied from issue #42> -->`
Literal value that reaches the search sink: `"<key> in:body"`. The result is `[{"number": 99, "state": "CLOSED", ...}]`.

## Exploit test

`exploit_tests/test_vuln_027_vulnfix_key_pr_adoption.py` runs the real Step 3 loop with the real `jq` and a fake `gh` that emulates GitHub body search. It asserts that the attacker's PR is the sole match and that no identity filter or identity field is used.

---

**Report footer.** Exploit test: [test_vuln_027_vulnfix_key_pr_adoption.py](../exploit_tests/test_vuln_027_vulnfix_key_pr_adoption.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
