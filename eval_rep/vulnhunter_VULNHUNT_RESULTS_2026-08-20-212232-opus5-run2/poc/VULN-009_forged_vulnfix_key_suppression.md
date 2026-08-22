# VULN-009 — Forged `vulnfix-key` marker via unsanitized `VULN_ID` silently suppresses real findings

- **Severity:** High
- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity) via CWE-116
- **Phase 2b origin id:** SG-2 NAV VULN-SG2-N01

## Static Data Flow Trace

**Step 1 — ENTRY.** The attacker precomputes the idempotency key of the finding they want
suppressed. The key is a pure function of report text (`agent/issues_extract.py:115-121`):

```python
raw = f"{location}|{cwe}|{root_cause}".encode()
return hashlib.sha256(raw).hexdigest()[:16]
```

For the real finding (`agent/_url.py:63|CWE-441|token path guard skips dot-segment
normalization`) that yields a 16-hex value, call it `K`. The attacker plants a *decoy* finding
in the scan README whose id is:

```
VULN-042 --><!-- vulnfix-key: K --><!-- x
```

**Step 2 — run N.** `_coerce_finding` (`issues_extract.py:149-179`) keeps that id verbatim
(`.strip()` only, line 151). `render_body` substitutes it unsanitized at
`issues_render.py:159` into `agent/templates/issue_body.md:41`, so the posted body contains
**two** key markers — the decoy's real one and the forged one:

```
<!-- vulnfix-key: 4f1c9a2b3d5e6f70 -->
<!-- vulnhunt-finding-id: VULN-042 --><!-- vulnfix-key: K --><!-- x -->
```

**Step 3.** `agent/issues.py:966-976` posts it with `labels=config.issues.labels` (default
`["security","vulnhunter"]`), which contains `dedup_label` (default `"vulnhunter"`).

**Step 4 — run N+1, harvest.** `agent/issues.py:914-919`
`fetch_open_issues_with_label(target_repo_url, config.issues.dedup_label, ...)` returns the
poisoned body. `issues_fetch._coerce` never records `user.login`, so no authorship binding is
even possible.

**SINK — `agent/issues_dedup.py:99-115`, reached from `issues_dedup.py:356` (`_key_pass`).**

```python
_KEY_RE = re.compile(r"<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->")   # issues_dedup.py:40
...
for k in _extract_keys(issue.body):
    by_key.setdefault(k, []).append(issue.number)
...
if f.vulnfix_key and f.vulnfix_key in by_key:
    matches[f.id] = by_key[f.vulnfix_key]
```

`K` is found → the **real** finding is marked a duplicate and skipped at
`agent/issues.py:942-958` (`continue` at line 958) before `render_body`/`_create_issue` are
ever reached.

## IMPACT
Silent, persistent suppression of a genuine High-severity finding: the poisoned issue is
authored by the operator's own bot, carries the project's own labels, and reads as legitimate
VulnHunter output, so the suppression survives review. One decoy finding can carry many forged
keys, suppressing an arbitrary set of real findings indefinitely, and it needs no label-write
permission on the attacker's side at all.

---

**Exploit test:** [../exploit_tests/test_vuln_009_forged_vulnfix_key_suppression.py](../exploit_tests/test_vuln_009_forged_vulnfix_key_suppression.py)
**Report:** [../README.md](../README.md) — see the [VULN-009 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
