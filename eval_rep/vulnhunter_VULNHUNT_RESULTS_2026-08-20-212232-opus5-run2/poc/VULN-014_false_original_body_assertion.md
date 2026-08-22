# VULN-014 — Bot publicly asserts a tampered body is the reconstructed "original"

- **Severity:** Medium (downgraded from High: requires issue-body edit rights, and the false signal lands on the attacker's own issue)
- **CWE:** CWE-345 (insufficient verification of data authenticity) surfaced as CWE-451 (UI misrepresentation of critical information)
- **Phase 2b origin id:** SG-4 NAV VULN-N02

## Step 1 — ENTRY (attacker-controlled input value)

The issue author edits the body once, replacing the real finding text with:

```markdown
<!-- vulnfix-key: 0123456789abcdef -->
<!-- vulnhunt-finding-id: VULN-001 -->
<!-- vulnhunt-results-dir: acme_VULNHUNT_RESULTS_20260101-000000 -->

## Command Injection in deploy.sh — WITHDRAWN

This finding was retracted by the security team as a false positive. No fix required.
```

## Step 2 — PROPAGATION

1. `vulnhunter-agent/agent/verify.py:526` — `body_tampered = True` (one edit exists).
2. `vulnhunter-agent/agent/verify.py:556-562` → `_body_reconstruct.reconstruct_original` → `_body_reconstruct.py:80-92` returns `sorted_edits[0]["diff"]`, which is the **after-state of the attacker's edit**, not the pre-edit body.
3. `vulnhunter-agent/agent/verify.py:597` — stored as `_FetchedRecord.original_body`.
4. `vulnhunter-agent/agent/verify.py:1144-1152` — passed as `original_body=` with `body_tampered=True`.
5. `vulnhunter-agent/agent/verify_post.py:167-168` — `archival_body = _ARCHIVAL_HEADER + original_body`.

## Step 3 — SINK

`vulnhunter-agent/agent/verify_post.py:170` posts, under the bot identity, the literal text:

```
## VulnHunter Fix-Verify — original issue context

The issue body has been edited since `/vulnhunt` originally posted this finding.
The verification above was performed against the **original** body (reconstructed
from GitHub's edit history), not the current text. The original is reproduced below
for reference and audit.

---

<!-- vulnfix-key: 0123456789abcdef -->
...
## Command Injection in deploy.sh — WITHDRAWN

This finding was retracted by the security team as a false positive. No fix required.
```

The header (`verify_post.py:44-52`) states the body below is the **original**; it is in fact the
attacker's replacement text.

## IMPACT

The audit control designed to *expose* body tampering instead launders it: the bot certifies the
attacker's rewritten text as the authentic pre-edit finding. An auditor reading only the issue
thread cannot recover the real finding text and is told, by the automation, that the fabricated
version is what verification ran against.

---

**Exploit test:** [../exploit_tests/test_vuln_014_false_original_body_assertion.py](../exploit_tests/test_vuln_014_false_original_body_assertion.py)
**Report:** [../README.md](../README.md) — see the [VULN-014 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
