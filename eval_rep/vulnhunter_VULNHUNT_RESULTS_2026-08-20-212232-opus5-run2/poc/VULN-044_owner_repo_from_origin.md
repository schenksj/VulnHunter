# VULN-044 — `OWNER_REPO` for credentialed `gh` writes derived from an untrusted `origin` remote

- **Severity:** Medium
- **CWE:** CWE-441 (confused deputy) / CWE-807 (reliance on untrusted input in a security decision)
- **Phase 2b origin id:** SG-8 NAV VULN-N1

## Step 1 — ENTRY

Attacker-controlled value: the `origin` remote of a checkout the operator runs
the skill inside — set by whoever authored the clone script, the `.git/config`
in a shared/vendored tree, or a `git remote set-url` in a repo's own tooling:

```
$ git remote get-url origin
https://github.com/attacker-org/looks-legit
```

## Step 2 — PROPAGATION

- `scripts/detect_mode.sh:50` — `ORIGIN="$(git -C "$TOP" remote get-url origin ...)"`
- `scripts/detect_mode.sh:62-66` — scheme/userinfo stripping → `host=github.com`
- `scripts/detect_mode.sh:72-73` — `case "$host" in github.com|*.github.com|github.*) is_github="yes"` → passes
- `scripts/detect_mode.sh:78-96` — pure **shape** parsing (`${stripped#*://}`, `%%/*`) → `OWNER_REPO="attacker-org/looks-legit"`. No ownership, push-access, or identity check is performed here.
- `scripts/detect_mode.sh:127` — `echo "mode=in_place owner_repo=$OWNER_REPO root=$TOP origin=$ORIGIN"` → consumed by `SKILL.md` mode dispatch and exported for every downstream prompt.
- `scripts/check_repo_access.sh` is invoked **only** on the fork path (`prompts/implement.md:151`) — never on the in-place path.

## Step 3 — SINKS (credentialed `gh` writes, all with the operator's token)

- `prompts/parse_issues.md:77` — `gh issue list --repo "$OWNER_REPO" --label vulnhunter ...`
- `prompts/deliver.md:347` — `gh pr list --repo "$OWNER_REPO" --search "$VULNFIX_KEY in:body"`
- `prompts/deliver.md:378` — `gh pr create --repo "$OWNER_REPO" ...`
- `prompts/deliver.md:425` — `gh issue comment --repo "$OWNER_REPO" ...`
- `prompts/verify.md:95` — `gh ... --repo "$OWNER_REPO"`

Literal reaching the sink: `--repo attacker-org/looks-legit`.

## IMPACT

Every write the skill performs is redirected to a repository the operator does
not own, under the operator's GitHub identity. Where the attacker's repo grants
the operator write (a public repo the operator has been added to, or an org the
operator belongs to), the fix branch and PR — containing the working exploit and
the unfixed-code diff for the *real* target — are published to the attacker's
repository, and PRs/comments are misattributed to the operator. Where write is
refused server-side, the confused-deputy attempt still leaks the findings intake
query to the attacker-chosen repo.

---

**Exploit test:** [../exploit_tests/test_vuln_044_owner_repo_from_origin.py](../exploit_tests/test_vuln_044_owner_repo_from_origin.py)
**Report:** [../README.md](../README.md) — see the [VULN-044 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
