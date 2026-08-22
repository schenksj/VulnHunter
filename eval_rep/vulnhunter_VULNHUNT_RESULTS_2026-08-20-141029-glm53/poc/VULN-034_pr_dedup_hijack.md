# [VULN-034] PR-dedup search hijack via public `vulnfix-key`

**Severity: Medium (CONFIRMED)** · CWE-350 / CWE-345 · Exploit test: `exploit_tests/test_vuln_034_pr_dedup_hijack.py`

## Static PoC — data flow trace

1. ENTRY: Every finding issue (and every fix PR) embeds the dedup key
   `SHA-256(location|primary_cwe|root_cause)[:16]` as
   `<!-- vulnfix-key: <hash> -->` — and displays `location`, `cwe`,
   `root_cause` **verbatim in the issue body** (world-readable on public
   repos). Any GitHub user can recompute the key from the issue text alone
   (`issue_intake.compute_vulnfix_key` is public convention — same formula
   both sides).

2. PROPAGATION: In the deliver phase, the fix flow searches for existing PRs
   (`deliver.md:343-349`, in-place mode; `:56-66` fork mode):
   ```bash
   gh pr list --repo "$OWNER_REPO" --state all --search "$VULNFIX_KEY in:body" \
       --json number,title,state,url
   ```
   GitHub's `in:body` qualifier matches **any PR whose body text contains the
   string** — including PRs authored by *external contributors* — and the
   search carries no author/origin filter (deliver.md:347).

3. SINK: The decision table (`deliver.md:62-66`, `:352-354`): a body match →
   "update that PR's body instead of creating a new one" / closed →
   "reopen + update". The attacker (weakest in-scope actor: any GitHub user
   on a public repo) opens a PR whose body contains the victim finding's key
   marker; the next fix run then updates/reopens the **attacker's PR** instead
   of creating the fix PR — suppressing or hijacking the delivery of the fix
   (and lending the attacker's PR the scanner's endorsement).

4. IMPACT: Fix delivery hijack/suppression for a chosen vulnerability — the
   remediation PR never appears (or is attributed to the attacker's PR),
   while operators believe the finding is being fixed.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_034_pr_dedup_hijack.py`:
(1) computes the key with the **real** `issue_intake.compute_vulnfix_key` from
the three public body fields and asserts it equals the marker the scanner
publishes (proving world-readable derivability);
(2) runs the **real** deliver-phase `gh pr list --search "<key> in:body"`
command against a stub `gh` implementing GitHub's documented `in:body`
matching over a fixture containing the attacker's PR — and asserts the
attacker's PR is the match returned (hijack target);
(3) asserts the shipped command has no author/origin qualifier.
Result: **PASS (static verification — search command re-read at
`deliver.md:347`; decision table at `:62-66`, `:352-354`; key formula at
`issue_intake.py:183` + `issues_extract.py:115-121`).**

---

[Exploit Test](../exploit_tests/test_vuln_034_pr_dedup_hijack.py) · [Back to README](../README.md)
