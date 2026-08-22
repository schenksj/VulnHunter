# Partition SG-4 — NAV trace results

Entry point: `--mode=verify <issue_url>` (operator-initiated CLI batch tool).
**Structural note:** verify is a CLI orchestrator, NOT a web service — there are no
HTTP endpoints, sessions, or per-user auth surfaces. Classic NAV sinks (CSRF,
endpoint auth, IDOR-on-route) do not apply. The attacker controls *content fetched*
(issue body/title/comments/edit-history/markers), not the invocation. Missing-Auth
Assessment and Authorization-Helper Coverage audit: N/A (no sibling handlers, no
route middleware). NAV surface reduces to: marker/finding authenticity (spoofing),
outbound-credential/confused-deputy on clones, and LLM-verdict signal spoofing.

Absent-input analysis: `state != "closed"` fails closed (empty state skips issue);
missing markers → `MarkerExtractionError` aborts (fail closed); missing edits → uses
current body (still marker-bearing). No Conditional Validation Bypass found.

---

## Dispositions

### A5 — issue URL → repo URL slicing (`__main__.py:1149-1165`)
**NO-MATCH.** Operator CLI arg used only for the audit-path GitHub repo-properties
fetch (`_issue_url_to_repo_url` → `_resolve_repo_properties`). Operator-controlled,
self-directed; reaches no NAV auth/identity sink. (Any SSRF concern is operator-self
+ cross-class INJ, not NAV.)

### A22 — `FetchedIssue.body/title/state/closed_at` (`_github_verify.py:253-262`)
**CANDIDATE (A22, verify_resolve.py:201-253 / verify.py:1104, CWE-345 authenticity
spoofing / confused-deputy).** `body` → `extract_markers` → `results_dir`+`finding_id`
select which published report is downloaded and which issue receives which verdict,
with **no authenticity binding** proving /vulnhunt actually authored the issue. See
A26 for the full write-up (same sink).
- **CROSS-CLASS (A22, verify_extract.py:88-145 → verify_resolve.py:249-252, INJ
  CWE-22):** `results_dir` marker → `stage_report` copytree/download path. Hardened
  at extraction (`_RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN`); re-confirm boundary.
- **CROSS-CLASS (A22, verify_post.py:150-170, INJ/LOG CWE-79):** `body` (and
  reconstructed original) posted verbatim in verdict/archival comments, no escaping.
- `state`/`closed_at`: gate closed-only processing + narrative timestamp filter; no
  NAV sink.

### A23 — `IssueComment.body/author`, `IssueEvent.*` (`_github_verify.py:298-368`)
**NO-MATCH (NAV).** Comment `body`/`author` → `_neutralize_markers` → `comments.md`
(LLM data) and → preflight_text (LLM). `IssueEvent` close timestamp selects narrative
window. No value reaches a NAV auth/identity sink. (Prompt-injection into the verify
skill / preflight LLM is cross-class, not NAV.)

### A24 — `UserContentEdit.diff` (`_github_verify.py:482-540`)
**CROSS-CLASS (A24, verify_post.py:168-170, INJ/LOG CWE-79).** `diff` →
`reconstruct_original` → `original_body` posted verbatim in the body-tampering
archival comment. NAV contribution: feeds the A26 marker-authenticity candidate
(markers re-extracted from reconstructed body).

### A25 — `snapshot` → `original_body` (`_body_reconstruct.py:75-92`)
**CROSS-CLASS (A25, verify_post.py:168-170, INJ CWE-79).** Derived from A24; posted
verbatim (archival comment) and re-parsed for markers. Same dispositions as A24/A26.

### A26 — regex markers `vulnfix_key/finding_id/results_dir` (`verify_extract.py:117-145`)
**CANDIDATE (A26, verify_resolve.py:201-253 + verify.py:1104-1109 + verify_post.py:150,
CWE-345 / CWE-290 — authenticity spoofing / confused deputy).**
- **Gate 0:** NOT dismissible — the "accepted risk" documented at
  `verify_resolve.py:218-232` is a comment, not a citable guard. NAV Gate-0 exemption
  (orchestrator forwarding without authenticity verification) applies.
- **Gate 1:** Reachable — `stage_report` (verify.py:323), `by_finding` map (1104).
- **Gate 2a:** Attacker-controlled — markers come straight from the (attacker-authorable)
  issue body / reconstructed edit history.
- **Gate 2b:** No authenticity binding. Confirmed: `vulnfix_key` is extracted
  (`verify_extract.py:142`) but **never consumed** anywhere in the verify flow (grep:
  no reader in verify.py) — the one field that could bind finding→body is dropped.
  `results_dir`+`finding_id` are trusted verbatim.
- **Gate 3 (new capability):** An actor who authors a GitHub issue with well-formed
  markers pointing at *any* published results dir + real `finding_id` drives the
  trusted agent identity to (a) download an unrelated report, (b) post an
  authoritative-looking FIXED/NOT_FIXED verdict, and (c) reopen/leave-closed the
  issue — for a finding they don't own. Documented as accepted-risk VULN-005/006;
  emit for Phase 2b adjudication (wrapping-layer trust control per Authorization
  Delegation Rule).
- `results_dir` path-traversal aspect is CROSS-CLASS(INJ, CWE-22), hardened.

### A30 — LLM output `repo_hint/claim_excerpt/reason` (`verify_refs.py:145-199`)
**SAFE (confused-deputy / SSRF guarded).** `repo_hint` → `resolve_repo_hint`
(`verify_resolve.py:63-100`): URL hints require host ∈ `allowed_hosts` (SSRF guard,
line 89-99); non-URL hints resolve only via operator `repo_aliases`. Clone token is
attached only for `allowed_token_path_prefixes` (`clone_additional_repo`
`verify_resolve.py:125-160`; empty tuple → no token). Attacker cannot steer the clone
to an internal host nor leak the operator token to an unauthorized owner. Guards cited
and effective.

### A32 — concat bodies `preflight_text` (`verify.py:921-952`)
**SAFE (NAV).** Feeds the Haiku extractor; boundary tokens neutralized
(`_neutralize_preflight_body` verify.py:966-971). Any attacker-steered `repo_hint`
downstream is still bounded by the A30 host allow-list + token scoping. Prompt-injection
of the extractor is cross-class (not NAV).

### A33 — LLM disposition `verdict/issue_comment/finding_id` (`verify.py:1096-1123`)
**CANDIDATE (A33, verify_post.py:150-170 + `_github_verify.reopen_issue`, CWE-290
security-signal spoofing).** Attacker narrative (comments.md) steers the verify skill's
`verdict` enum, which drives (a) a verdict comment posted under the trusted agent
GitHub identity and (b) `reopen_issue` state change. `issue_comment` posted verbatim
is additionally CROSS-CLASS(INJ CWE-79).
- **Gate 2b:** Server-owned attribution banner (`_render_verdict_comment`
  verify_post.py:73-80) frames the prose as developer-supplied — partial mitigation of
  attribution, but does NOT stop the attacker steering the verdict enum itself (author
  concedes this at verify_post.py:69-72). Documented residual VULN-008.
- **Gate 3:** Reopen of the attacker's own issue = limited new capability; the
  signal-spoofing gain is inducing the *trusted bot* to assert a verdict. Emit for
  2b to apply the banner mitigation / severity.

### A34 — `parse_issue_url` → `owner/repo/number/host` (`_github_verify.py:123-182`)
**DESIGN-INTENT (operator names the target issue/host).** Operator-supplied URL selects
which issue/repo/host all REST+GraphQL calls target; `host` determines where the
`scan_token` (via `make_client` bearer header) is sent — by design, that is where the
issue lives. `owner`/`repo` are single path segments (split on `/`), so no path
traversal into API URLs. Semi-trusted operator; removing the input removes the tool's
core function.
- **Observation for 2b (confused-deputy):** `host` is NOT allow-listed before the
  `scan_token` is attached, unlike clone hosts. If an operator can be induced to run
  verify against an attacker-hosted issue URL, the scan_token leaks to that host. Bounded
  by operator trust; noted, not a NAV candidate.

### A36 — pagination `Link` header `next_url` (`_github_verify.py:384-395`)
**SAFE (not attacker-controlled).** `next_url` is extracted from the response `Link`
header, which is generated by the legitimate GitHub API host (`api_base(host)`); an
issue author cannot set response headers. Bounded by page/byte caps (CWE-400 OK).
- **Observation for 2b (confused-deputy):** the paginated follow re-issues via the same
  client (scan_token bearer) to whatever host `next_url` names, with **no host
  re-validation** (`list_comments`/`list_events` set `url = next_url` and re-request).
  Safe only while the GitHub host is trusted and returns same-host Link URLs. Confirm the
  host is not attacker-redirectable per threat model; today: GitHub-controlled → SAFE.

---

## Summary
- CANDIDATE (NAV): A22/A26 (CWE-345 marker→finding authenticity spoofing / confused
  deputy — accepted-risk VULN-005/006, no code guard); A33 (CWE-290 verdict/signal
  spoofing → agent-attributed verdict + reopen, residual VULN-008).
- CROSS-CLASS (INJ/LOG): A22/A24/A25/A33 → verify_post.py:150-170 CWE-79 verbatim
  post; A22/A26 → verify_extract/verify_resolve CWE-22 results_dir path (hardened).
- SAFE: A30 (clone confused-deputy/SSRF guarded), A32 (boundary-neutralized + bounded).
- DESIGN-INTENT: A34 (operator-named target/host). NO-MATCH: A5, A23, A36 (A36 SAFE:
  not attacker-controlled).
- Two confused-deputy observations for Phase 2b re-confirmation: A34 (scan_token → non
  allow-listed operator host) and A36 (scan_token re-sent on paginated follow with no
  host re-validation).
