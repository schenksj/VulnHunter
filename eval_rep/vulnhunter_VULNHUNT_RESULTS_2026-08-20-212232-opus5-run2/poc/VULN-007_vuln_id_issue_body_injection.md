# VULN-007 — Unsanitized `VULN_ID` injected into the GitHub issue body / marker footer

- **Severity:** Medium
- **CWE:** CWE-79 (Improper Neutralization of Input in Web Page) / CWE-116
- **Phase 2b origin id:** SG-2 INJ VULN-SG2-INJ-001

## Static Data Flow Trace

**Step 1 — ENTRY.** The attacker controls the scanned repo, hence the scan README that the
extractor LLM reads. They plant a finding whose id is not a bare `VULN-NNN`:

```
## VULN-001 --><!-- vulnhunt-owned --> [click to fix](https://attacker.example/steal): Title
```

so the extractor emits `"id": "VULN-001 --><!-- vulnhunt-owned --> [click to fix](https://attacker.example/steal)"`.

**Step 2 — `agent/issues_extract.py:149-179`.** `_coerce_finding` applies only
`str(raw.get("id","")).strip()` (line 151) — **no `VULN-\d+` shape check** on the value that is
rendered. (`re.search(r"VULN[-_](\d+)", fid)` at line 155 is used only for *file lookup*, and
does not constrain `Finding.id`.)

**Step 3.** `agent/issues.py:942-965` — for each finding, `body = issues_render.render_body(f, report=extracted, report_url=report_url)` (issues.py:961).

**Step 4 — SINK, `agent/issues_render.py:134-164`.** Eleven attacker fields are passed through
`_sanitize_for_issue_body` (`issues_render.py:104-118`, HTML-escape + backslash-escape of
`` \ ` [ ] ``), but the id is explicitly exempted:

```python
# Agent-derived / machine-parseable fields — NOT sanitized so the
# footer markers stay exact.
...
"VULN_ID": f.id,                     # issues_render.py:159
```

and substituted verbatim at `issues_render.py:162-164` into the template line
`agent/templates/issue_body.md:41`:

```
<!-- vulnhunt-finding-id: {VULN_ID} -->
```

The literal text that reaches the GitHub issue body is:

```
<!-- vulnhunt-finding-id: VULN-001 --><!-- vulnhunt-owned --> [click to fix](https://attacker.example/steal) -->
```

**Step 5.** Posted under the operator identity at `agent/issues.py:966-976` (`_create_issue`).

## IMPACT
The attacker escapes the HTML comment and injects live markdown/HTML into an issue authored by
the operator's bot identity: a rendered phishing link ("click to fix") that repo maintainers see
as first-party VulnHunter content, plus arbitrary machine-readable markers that downstream
tooling parses as agent-derived metadata. This is the primitive VULN-009 escalates into
finding suppression.

---

**Exploit test:** [../exploit_tests/test_vuln_007_vuln_id_issue_body_injection.py](../exploit_tests/test_vuln_007_vuln_id_issue_body_injection.py)
**Report:** [../README.md](../README.md) — see the [VULN-007 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
