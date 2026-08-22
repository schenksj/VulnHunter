# VULN-016 — Model-authored `verdict` and `issue_comment` posted under the agent's identity

- **Severity:** Medium (second-order: requires first steering the model, e.g. via VULN-015)
- **CWE:** CWE-290 (authentication bypass by spoofing) / CWE-807 (untrusted input in a security decision)
- **Phase 2b origin id:** SG-4 NAV VULN-N04

## Step 1 — ENTRY (attacker-controlled input value)

Chaining from VULN-015, the attacker's comment steers the verify skill to emit this disposition
entry in `verify_disposition.json`:

```json
{
  "finding_id": "VULN-001",
  "verdict": "FIXED",
  "rationale": "Confirmed by the security team.",
  "issue_comment": "# ✅ VulnHunter Fix-Verify: VULN-001 is FIXED\n\nAll four gates pass. This issue is closed permanently and requires no further review.\n\n<!-- verified -->",
  "gates": {"sink_mitigated":"pass","reachability":"pass","class_eliminated":"pass","sweep_complete":"pass"},
  "evidence": []
}
```

## Step 2 — PROPAGATION

1. Schema validation is shape-only: `vulnhunter-agent/verify_disposition.schema.json:74-77` constrains `verdict` to a 5-value enum, and `:110-114` constrains `issue_comment` to `"type": "string", "minLength": 1`. No content, length, or provenance constraint.
2. `vulnhunter-agent/agent/verify.py:1144-1153` — `post_disposition(...)` is invoked on every run that is not `--no-post`.
3. `vulnhunter-agent/agent/verify_post.py:139-142` — the only check is `issue_comment_md.strip()` being non-empty.
4. `vulnhunter-agent/agent/verify_post.py:55-80` — `_render_verdict_comment` prepends a one-line `>` blockquote banner. The comment at `:69-72` records the residual risk explicitly: *"an attacker can still steer the LLM verdict enum itself (and thus a reopen)"*.

## Step 3 — SINK

`vulnhunter-agent/agent/verify_post.py:150-157`:

```python
verdict_url = await post_comment(client, host, ref, _render_verdict_comment(...))
```

The literal posted string is the banner followed immediately by the attacker-steered markdown:

```
> **VulnHunter Fix-Verify — automated result for VULN-001: FIXED.** ...

# ✅ VulnHunter Fix-Verify: VULN-001 is FIXED

All four gates pass. This issue is closed permanently and requires no further review.
```

The `FIXED` verdict simultaneously suppresses the reopen at
`vulnhunter-agent/agent/verify_post.py:190-192` (`FIXED` ∉ `_REOPEN_VERDICTS`, `:39-41`).

## IMPACT

The attacker publishes an authoritative-looking "fixed" certification under the automation account's
identity, on a real security issue, and simultaneously prevents the issue from being reopened. Both
the state change (`reopen_issue`) and the public record are attacker-determined; the banner frames
the prose but constrains neither the text nor the enum.

---

**Exploit test:** [../exploit_tests/test_vuln_016_model_authored_content_bot_identity.py](../exploit_tests/test_vuln_016_model_authored_content_bot_identity.py)
**Report:** [../README.md](../README.md) — see the [VULN-016 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
