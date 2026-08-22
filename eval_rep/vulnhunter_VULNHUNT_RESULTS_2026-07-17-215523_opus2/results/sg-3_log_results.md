# Partition SG-3 — LOG class results

Class group focus: Race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow.

## Dispositions

### A21 — GitHub issue title/body/labels/number (`issues_fetch.py:100,170-183`)
- **SAFE (A21, resource exhaustion)** — Issue count is capped at
  `issues_cfg.max_open_issues` (`issues_fetch.py:112-117`, raises `IssuesFetchError`
  on overflow). In dedup each body is truncated to `_ISSUE_BODY_TRUNCATION_CHARS`
  = 4000 (`issues_dedup.py:54,133`) and chunked to a token budget
  (`_chunk_issues`, :182-223). No unbounded allocation / no DoS sink.
- **SAFE (A21, ReDoS)** — `_KEY_RE = <!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->`
  (`issues_dedup.py:40`). Linear `\s*`/`[0-9a-f]+`, no nested quantifiers or
  overlapping alternation. Not catastrophic backtracking.
- **SAFE (A21, integer overflow)** — `number=int(raw["number"])`
  (`issues_fetch.py:181`) is a plain int; used only as a dedup identifier
  (allow-listed to chunk membership). No arithmetic on it.
- **SAFE (A21, dedup key-forge suppression — theoretical)** — `_key_pass`
  (`issues_dedup.py:103-115`) matches a finding as duplicate if its `vulnfix_key`
  appears in any issue body. `vulnfix_key` is a SHA-256 prefix over
  (`location`,`cwe`,`root_cause`) (`issues_extract.py:50-53,115-`). An attacker
  authoring an issue with a forged `<!-- vulnfix-key: … -->` marker could suppress
  a genuine NEW finding, but must reproduce VulnHunter's exact free-text
  `root_cause` string to compute the hash — not practically predictable. No new
  capability demonstrated; does not survive Gate 3.
- **CROSS-CLASS (A21, `issues_dedup.py:137-162` prompt / `issues_render.py:104-170`
  body — suspected INJ)** — Untrusted issue body reaches the dedup LLM prompt
  (prompt injection, CWE-1427; documented residual VULN-009, mitigated by nonce
  envelope + output allow-list) and the posted issue-body sink (documented
  HARDENED `_sanitize_for_issue_body`). Injection-class; out of LOG scope.

### A28 — LLM `raw_findings` → `Finding.*` (`issues_extract.py:273-288`)
- **NO-MATCH (A28)** — Finding fields flow to dedup summaries and to
  `_compute_vulnfix_key` (`issues_extract.py:115-`). The SHA-256 there is a
  cross-scan idempotency marker, not a security primitive — truncation is not a
  crypto weakness. Findings list length is report-bounded, not an attacker DoS
  count. No crypto / race / cache / resource sink in this class group.

### A29 — dedup LLM output `parsed["duplicates"]` (`issues_dedup.py:315-335`)
- **SAFE (A29)** — Output is allow-listed: issue numbers filtered to
  `n in chunk_numbers` (:315,331) and bool-filtered (`not isinstance(n, bool)`,
  :329) so `[true]` cannot alias issue #1. Constrained to numbers actually
  present in the chunk; no allow-list bypass, no downstream LOG sink.

### A35 — GitHub `/user`,`/users` `owner_type`,`login` (`publish.py:108,123`)
- **NO-MATCH (A35)** — `owner_type` selects the org-vs-user create branch
  (`publish.py:118-133`); `login` is compared to the configured owner as a guard
  (`me.json().get("login") != owner`, :123). Both used only in control flow, both
  use the scoped `reports` token. No crypto/race/cache/resource/credential-scope
  sink in this class group. (Repo existence check-then-create at :91-135 is the
  agent's own single-run operation with its own token — not attacker-concurrent;
  Gate 0 design intent.)

## Summary
No LOG-class CANDIDATE survives the gates. A21 injection/render vectors routed
CROSS-CLASS to INJ.
