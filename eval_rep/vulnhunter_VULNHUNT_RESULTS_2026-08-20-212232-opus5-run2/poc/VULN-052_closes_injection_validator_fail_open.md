# VULN-052 — `Closes #N` injectable via finding text, and the enforcing validator is invoked fail-open

- **Severity:** Medium
- **CWE:** CWE-390 (Detection of Error Condition Without Action) / CWE-74 (Injection)
- **Phase 2b origin:** SG-9 NAV VULN-003 (phase2b_output.md:334)

## Step 1 — ENTRY (attacker-controlled input, literal value)

The attacker files a `vulnhunter`-labelled issue whose **title** carries a close
keyword:

```
Prototype pollution in config merge (Closes #12)
```

(`entry_point` / `root_cause` prose work identically — any finding field that is
rendered into the PR body.)

## Step 2 — PROPAGATION: the title is rendered verbatim into the cluster PR body

`prompts/deliver.md:403` requires a per-finding H4 heading of the shape
`#### {VULN_ID} — {TITLE} (Closes #{ISSUE_NUMBER})`. With the payload above the
rendered heading is:

```markdown
#### VULN-007 — Prototype pollution in config merge (Closes #12) (Closes #7)
```

The body file is written to `.vulnhunter-fix/delivery/pr-body-${CLUSTER_KEY}.md`
(`prompts/deliver.md:374`).

## Step 3 — PROPAGATION: the validator *does* catch it, and *does* return non-zero

`scripts/validate_pr_body.py:44-47`:

```python
_CLOSE_KEYWORD_RE = re.compile(r"\b(?:closes|fixes|resolves)\b[ \t]+#(\d+)", re.IGNORECASE)
```

is unanchored, so `extract_closes` (`scripts/validate_pr_body.py:50-52`) returns
`{7, 12}`. `validate` (`:55-81`) computes `extra = found - expected = {12}` and
returns `(False, "unexpected `Closes #N` for [12] …")`; `main_with_argv`
exits 1.

## Step 4 — SINK: the non-zero exit is discarded

`prompts/deliver.md:373-375` is a bare statement inside the Step-4 bash block:

```bash
python3 "${SKILL_DIR}/scripts/validate_pr_body.py" \
    ".vulnhunter-fix/delivery/pr-body-${CLUSTER_KEY}.md" \
    --expected-issues "$EXPECTED_CLOSES"

gh pr create \
    --repo "$OWNER_REPO" \
    ...
    --body-file ".vulnhunter-fix/delivery/pr-body-${CLUSTER_KEY}.md" \
```

There is no `&&`, no `|| exit 1`, no `set -e`, and no `if` — `gh pr create`
(`prompts/deliver.md:377-384`) runs on the next line regardless of exit status.
The literal value reaching GitHub is the PR body containing `Closes #12`.
The only invocation of the validator in the whole skill is this one
(`prompts/deliver.md:373`). The local-report-mode counterpart
(`prompts/deliver.md:414`) is prose only — "count the `VULN-` references … confirm
`Closes #` is ABSENT" — with no script behind it.

## IMPACT

On merge of the security PR, GitHub auto-closes issue #12 — an issue the attacker
picked and which has nothing to do with the fix — under the merging operator's
identity and audit trail. Repeated across a cluster this silently closes arbitrary
tracked work (including other security issues) and chains into VULN-051: a closed
issue is exactly the state `prompts/deliver.md:67` reacts to with `reopen`, and a
closed *source* issue suppresses future remediation of that finding.

---

**Exploit test:** [../exploit_tests/test_vuln_052_closes_injection_validator_fail_open.py](../exploit_tests/test_vuln_052_closes_injection_validator_fail_open.py)
**Report:** [../README.md](../README.md) — see the [VULN-052 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
