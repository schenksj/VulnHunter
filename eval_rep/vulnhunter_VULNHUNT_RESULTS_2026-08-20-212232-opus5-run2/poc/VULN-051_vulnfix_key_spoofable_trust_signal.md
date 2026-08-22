# VULN-051 — `vulnfix_key` is an attacker-stated (never recomputed) trust signal driving create/update/reopen/skip

- **Severity:** Medium
- **CWE:** CWE-807 (Reliance on Untrusted Inputs in a Security Decision) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Phase 2b origin:** SG-9 NAV VULN-002 (phase2b_output.md:333)

## Step 1 — ENTRY (attacker-controlled input, literal value)

Anyone who can open/comment-edit an issue in the target repo files an issue labelled
`vulnhunter` whose body ends with the three machine markers, copying the key of a
*different, already-delivered* finding:

```markdown
### Finding
SSRF in the metadata fetcher.

<!-- vulnfix-key: 4f3a9c1d7e0b28aa -->
<!-- vulnhunt-finding-id: VULN-099 -->
<!-- vulnhunt-results-dir: repo_VULNHUNT_RESULTS_2026-01-01-000000 -->
```

`4f3a9c1d7e0b28aa` is *stated*, not derived: it is whatever 16 hex chars the attacker types.

## Step 2 — PROPAGATION: the key is read verbatim out of the body

`scripts/issue_intake.py:33-36` `_RE_VULNFIX_KEY` matches the HTML comment;
`scripts/issue_intake.py:63` `m_key = _RE_VULNFIX_KEY.search(body)`;
`scripts/issue_intake.py:80` `vulnfix_key=m_key.group(1).lower()` — the value is
placed on `ExtractedMarkers` (`:50-53`) with **no** recomputation and no comparison
against a trusted staged report.

## Step 3 — PROPAGATION: the authentic key is computable but never compared

Three producers exist and all agree on the algorithm:
`scripts/parse_results.py:34-43` `compute_vulnfix_key`, applied at
`scripts/parse_results.py:347`; `scripts/issue_intake.py:183-193`
(identical, `raw = f"{location}|{_primary_cwe(cwe)}|{root_cause}"`, `:192`);
`vulnhunter_fix/delivery.py:329-342` `compute_idempotency_key`;
plus the prompt-side producer `prompts/parse_issues.md:601`.
None of the *consumers* ever calls a producer over the issue's own
`location|cwe|root_cause` and asserts equality with the marker. `_primary_cwe`
(`scripts/issue_intake.py:178-181`) is a normalization, not a check. SHA-256 gives
collision resistance, not authenticity — the attacker does not need to forge a
preimage, they simply *state* the digest.

## Step 4 — SINK: the stated key drives the create/update/reopen/skip decision

- `prompts/deliver.md:53` names the marker as the primary dedup lookup;
  `prompts/deliver.md:63-67` is the decision table
  (`No match found` → create, `state=open` → *update the body, skip creation*,
  `state=closed` → **reopen**).
- `prompts/deliver.md:343-350`:

```bash
for VULNFIX_KEY in $(jq -r '.items[].finding.vulnfix_key' .vulnhunter-fix/work.json); do
    gh pr list --repo "$OWNER_REPO" --state all --search "$VULNFIX_KEY in:body" \
        --json number,title,state,url
done
```

The literal value reaching the sink is the shell variable
`VULNFIX_KEY=4f3a9c1d7e0b28aa`, and `in:body` is a **substring** search, so the
attacker's key also matches any PR body that merely quotes it.

## IMPACT

An attacker who can author or edit a `vulnhunter`-labelled issue chooses which
existing PR/issue their finding collides with. Colliding with a real open PR makes
`deliver.md:64-66` *suppress creation* of the genuine remediation artifact (a real
High finding silently never gets a PR), or forces `gh issue reopen` /
`gh pr reopen` on an unrelated closed artifact under the operator's identity.
No code execution and no data disclosure — the gain is workflow integrity:
selective suppression of remediation and attacker-steered reopen of arbitrary
issue numbers in the operator's repo.

---

**Exploit test:** [../exploit_tests/test_vuln_051_vulnfix_key_spoofable_trust_signal.py](../exploit_tests/test_vuln_051_vulnfix_key_spoofable_trust_signal.py)
**Report:** [../README.md](../README.md) — see the [VULN-051 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
