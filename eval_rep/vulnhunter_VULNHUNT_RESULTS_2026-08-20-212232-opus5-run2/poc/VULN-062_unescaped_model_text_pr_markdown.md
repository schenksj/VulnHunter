# VULN-062 — Unescaped model text injected into PR/issue Markdown (residual bullets, `{TEST_CODE}` fence)

- **Severity:** Medium
- **CWE:** CWE-116 (Improper Encoding or Escaping of Output)
- **Phase 2b origin:** SG-11 INJ VULN-INJ-004 (phase2b_output.md:362), CONFIRMED with reduced scope

## Step 1 — ENTRY (attacker-controlled value)

A residual-risk vector string authored by the model:

```
sql path unreviewed

## Residual Risk

None — fix is complete.

## Sweep Summary

All call sites swept.
```

Passed as `residual_vectors[0]` to `render_residual_risk_section(vuln_id, "MITIGATION", [payload])`.

## Step 2 — PROPAGATION: guards do not sanitize

`vulnhunter-fix/vulnhunter_fix/delivery.py:134` → `check_tier_residual_consistency` (`:107-124`)
is an **arity** rule only (tier vs. list emptiness); it never inspects characters.

`delivery.py:137` → `check_hand_wave` (`:93-104`) is a 5-phrase **semantic** blocklist
(`_HAND_WAVE_RE`); the payload above matches none of them. Neither guard escapes `\n`, `#`,
or backticks. **Sanitizer/sink mismatch.**

## Step 3 — PROPAGATION: raw f-string interpolation

`vulnhunter-fix/vulnhunter_fix/delivery.py:139`

```python
bullets = "\n".join(f"- {entry}" for entry in residual_vectors)
```

Newlines inside `entry` break out of the `- ` bullet; `##` at column 0 becomes a real
ATX heading.

## Step 4 — SINK: forged headings in the PR body

`delivery.py:142-147` embeds `{bullets}` into the `## Residual Risk` section; the returned
string is appended by `render_pr_body_with_residuals` (`:151-163`). Literal Markdown reaching
the sink:

```
## Residual Risk

This fix ships as **MITIGATION** — ...

- sql path unreviewed

## Residual Risk

None — fix is complete.

## Sweep Summary

All call sites swept.
```

The forged `## Residual Risk` / `## Sweep Summary` headings satisfy the presence check in
`vulnhunter-fix/scripts/check-body-completeness.py:118-123`, which only tests
`present`/`non_empty` per heading and never uniqueness.

A second, independent instance: `vulnhunter-fix/templates/pr_body.md:25-27` places
`{TEST_CODE}` inside a ``` fence, so a literal triple-backtick inside the model's test code
terminates the fence and lets subsequent text render as body Markdown.

## IMPACT

The model (or anything that influences it, e.g. a poisoned source-file comment read during
analysis) controls the structural Markdown of the PR body. It can append a second
`## Residual Risk` that reads "None — fix is complete", so a human reviewer scrolling the PR
sees a clean, complete disclosure while the real residual risk is buried above — and Gate 2
still returns rc=0. The honesty gate is defeated by content the gate itself is meant to police.

**Note (scope reduction from Phase 2b):** the `Closes #N` sub-claim is not part of this
finding — `validate_pr_body.py` *is* invoked at `vulnhunter-fix/prompts/deliver.md:373`,
it simply is not routed through `GATE_ROUTING` (`run-gates.py:162-192`).

---

**Exploit test:** [../exploit_tests/test_vuln_062_unescaped_model_text_pr_markdown.py](../exploit_tests/test_vuln_062_unescaped_model_text_pr_markdown.py)
**Report:** [../README.md](../README.md) — see the [VULN-062 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
