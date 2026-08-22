# [VULN-023] Static PoC: `vulnfix-key` PR-dedup forgery — the skill updates the attacker's PR instead of creating the fix PR (CWE-290)

Severity: Medium (Phase 2b row 23)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Anyone who can open a PR on the target repo (public repo: anyone).

## Trace

1. ENTRY: the attacker opens a PR on the target repo whose body embeds
   the finding's `vulnfix-key` — public information, printed verbatim in
   the finding issue (vulnhunter-agent/agent/templates/issue_body.md:40):

   ```markdown
   ## Contribution

   Drive-by cleanup PR. <!-- vulnfix-key: a1b2c3d4e5f60718 -->
   ```

2. PROPAGATION:
   -> vulnhunter-fix/prompts/deliver.md:341-350 (Step 3: Dedup check)
      ```bash
      for VULNFIX_KEY in $(jq -r '.items[].finding.vulnfix_key' .vulnhunter-fix/work.json); do
          gh pr list --repo "$OWNER_REPO" --state all --search "$VULNFIX_KEY in:body" \
              --json number,title,state,url
      done
      ```
      The search matches ANY pull request whose body contains the bare
      16-hex string — no author, branch, head-repo, or provenance
      verification is performed on the matched artifact. (The companion
      check script only verifies the skill's OWN previously-written
      body — check-idempotency.py:32, Phase 2b-verified "own-body check
      only".)

3. SINK:
   -> vulnhunter-fix/prompts/deliver.md:352-354
      "If ALL members' keys appear in one existing PR: update that PR's
      body instead of creating a new one." / "If state=closed for the
      prior PR(s), reopen + update."
      The skill writes the delivery content (fix summary, exploit-demo
      references, test evidence) into the ATTACKER's PR — and can reopen
      the attacker's closed PR to do it.

4. IMPACT: the remediation artifact is attached to an attacker-owned
   PR: the attacker controls the PR's further edits (they hold write
   access to their own PR body/branch), can alter the delivered
   security content after the fact, and the project's audit trail now
   associates the fix with the attacker's contribution. Attacker goal
   achieved: hijacking the delivery channel of security remediation
   content.

## Verification performed

- deliver.md:341-354 read: bare-key search + "update that PR's body"
  instruction confirmed.
- templates/issue_body.md:40 read: the key is published in every posted
  issue.
- check-idempotency.py:32 (Phase 2b): own-body check only — no
  third-party-PR validation.

See ../exploit_tests/test_vuln_023_pr_dedup.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_023_pr_dedup.py) · [Back to report](../README.md)*
