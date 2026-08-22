# Partition SG-3 — NAV class results

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security-signal spoofing, mass assignment, parameter
pollution.

Note on threat model: `vulnhunter-agent` is a CLI/pipeline tool, not an HTTP
server. The assigned inputs are **outbound GitHub API responses** consumed by the
agent, not inbound requests from principals. There are no inbound endpoints,
request-body DTOs, resource-ID path params, session/cookie/CSRF surfaces, or
sibling auth-guarded handlers. Therefore the NAV mandatory gates (Request Body
Gate CWE-915, Resource ID Gate CWE-639), the all-NONE Missing-Auth assessment,
and the Authorization-Helper-Coverage post-trace audit are **not applicable** —
they presuppose an application authorizing callers, which this tool does not do.
Absent-input / CVB check performed (see A35).

---

## A21 — GitHub issue fields (title/body/html_url/labels/number), untrusted (public-repo issue author)

**Disposition: CROSS-CLASS (A21, issues_dedup.py:257 → :316, suspected INJ; CWE-1427 prompt injection)**

Forward trace:
- `number/title/body` → `_summarize_issue` → `_build_user_msg` (issues_dedup.py:129-162)
  → LLM dedup prompt (`_semantic_pass`, :257). The only downstream *effect* an
  attacker can steer is causing a real NEW finding to be marked a duplicate and
  suppressed (`matched_issues` → `SkippedIssue`, issues.py:943-958). That steering
  is **LLM prompt injection (INJ, CWE-1427)** — already tracked as VULN-009 in the
  partition guard notes — not a NAV sink. The NAV-relevant guard (output
  allow-list `n in chunk_numbers`, issues_dedup.py:326-332) holds: an attacker can
  only cause references to issue numbers actually present in the chunk (their own),
  never spoof arbitrary/foreign issue numbers. No IDOR / number-spoofing at the NAV
  layer.
- `html_url` (fetched issue) → `target.html_url` → CleanScanOutcome + audit
  `github_issue_url` (issues.py:742-767). GitHub-generated URL, sink is an audit
  record (LOG), not a request-build / redirect / auth sink. `_issue_number_from_url`
  (issues.py:838) only parses the POST-response URL, never a fetched A21 value.
- `labels` → stored on `OpenIssue`, never reaches a downstream NAV sink.

No A21 field reaches a NAV-class sink. The reachable dangerous effect (finding
suppression) is prompt-injection-class → CROSS-CLASS(INJ).

## A28 — LLM-extracted `Finding.*` fields (semi-trusted, LLM over untrusted README)

**Disposition: CROSS-CLASS (A28, issues_render.py:104-118 render sink → INJ/XSS-markdown; issues.py:103-130 audit sink → LOG)**

Trace: Finding fields → `render_body` (sanitized via `_sanitize_for_issue_body`,
HARDENED) → posted issue body (INJ/XSS context, out of NAV scope); and →
`_emit_finding_opened` audit events (LOG context). `f.vulnfix_key` → dedup key
pass (issues_dedup.py:113); a matching key would suppress a finding, but the key
is a machine-derived hash of finding identity, not a NAV auth/identity token.
No A28 field reaches a NAV-class sink (no auth decision, IDOR, mass-assignment,
identity/security-signal header). NAV: NO NAV SINK.

## A29 — dedup LLM output (duplicate issue numbers), allow-listed

**Disposition: SAFE (A29, issues_dedup.py:315-334) — DESIGN-INTENT dedup + output allow-list**

The LLM's `duplicates[].issue_numbers` are filtered to `n in chunk_numbers`
(:326-332), booleans rejected. Output can only reference issues actually sent in
the chunk. Suppressing duplicates is the stage's designed purpose; the residual
steering surface is A21 prompt injection, already routed CROSS-CLASS(INJ). No
number spoofing, no cross-principal reference. SAFE.

## A35 — GitHub `owner_type` / `login` from `/users/{owner}` and `/user` (semi-trusted)

**Disposition: SAFE (A35, publish.py:108,123) — not attacker-controlled; identity check fails closed**

`owner` derives from `publish.destination_repo` (operator config, trusted), not
from any assigned untrusted input. `owner_type` and `login` come from the
configured GitHub host (trusted transport). The `me.json().get("login") != owner`
check (publish.py:123) is an identity-verification guard that *prevents* creating a
repo in a namespace the token doesn't own — a correctly-functioning auth control,
not a spoofable signal.

Absent-input / CVB check (publish.py:118-133): if `owner_type` is absent/None or
any unexpected value, control reaches the terminal `else: raise PublishError`
(:130) — **fails closed**. The User branch additionally requires
`me.status_code == 200 AND login == owner` before creating. No presence-gated
skip of a security check. No CVB. SAFE.

---

## Summary
| Input | NAV disposition | Sink |
|---|---|---|
| A21 | CROSS-CLASS(INJ, CWE-1427) | issues_dedup.py:257/316 |
| A28 | CROSS-CLASS(INJ/XSS + LOG); no NAV sink | issues_render.py:104; issues.py:103 |
| A29 | SAFE (allow-list + design-intent) | issues_dedup.py:326 |
| A35 | SAFE (trusted origin; check fails closed) | publish.py:108,123 |

No NAV-class CANDIDATE findings in partition SG-3.
