# SG-2 NAV (Navigation/Auth) Trace Results

Partition SG-2 — verify session + posting path. Entry point group: `--mode=verify`
→ `run_verify` (verify.py) → `run_verify_session` (verify_runner.py) →
`_post_dispositions` / `post_disposition` (verify.py / verify_post.py).

Files traced: verify.py, verify_runner.py, verify_post.py, build_settings.py,
_stream_events.py, verify_extract.py, verify_resolve.py, verify_refs.py,
_github_verify.py, _llm.py (call_json), _body_reconstruct.py,
issues_remote_report.py, clone.py/_url.py (guards), audit.py (emitters),
auth.py, config.py, __main__.py (dispatch).

Threat model (Phase 1, all-NONE): no entry point authenticates, binds, or
authorizes an inbound caller. `--mode=verify` is production-reachable via
`python -m agent --mode=verify <issue_url>...` (agent/__main__.py:1296 →
_amain_verify:1089 → run_verify) with no env gates.

---

## Input dispositions

| Input | Disposition |
|---|---|
| #23 — issue-body markers (`vulnfix_key`, `finding_id`, `results_dir`) | **CANDIDATE** (SG2-01, SG2-02 below) |
| #31 — SDK session stream (verify session) | **CANDIDATE** (SG2-03; CROSS-CLASS LOG for event rendering) |
| #32 — LLM JSON outputs (verify path = pre-flight cross-repo extractor) | **SAFE** for NAV-class sinks (clone-dispatch confused-deputy guards verified); **CROSS-CLASS** flags for 2 sinks |

---

## CANDIDATES

### [SG2-01] Issue-body markers select the verification target (report + finding) with no authenticity binding; `vulnfix_key` is extracted but never verified

- **Input**: #23 — `vulnfix_key`, `finding_id`, `results_dir` extracted at
  verify_extract.py:109-145 from the issue body (reconstructed when edited).
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity); NAV
  framing per Resource ID Gate / Missing Auth Assessment: CWE-639/CWE-306
  (bearer-less identifiers as sole access control over a service-credentialed
  resource fetch + state-changing posting).
- **Severity**: High (remote-unauth attacker steers a security verdict, gets a
  comment posted and an issue reopened under the operator's GitHub token, and
  forges findings-stream audit transitions).
- **Location**: verify.py:323-328 (`stage_report(..., markers.results_dir, ...)`),
  verify_resolve.py:236 (`download_named_report`), verify_extract.py:109-145
  (extraction), verify.py:222/686-689 (marker-derived `report_id` keys audit
  records).
- **Gate 0 (intended behavior?)**: Not dismissible. The NAV class file's
  Missing Auth Assessment makes "bearer-less identifier as sole access control
  with no cryptographic session binding" a CANDIDATE by rule. The code
  documents this exact gap as accepted risk (verify_resolve.py:218-233,
  "VULN-005/VULN-006 — accepted risk", CWE-345) and defers enforcement to a
  hypothetical wrapping orchestrator — that is an assumed upstream defense not
  visible in the audited codebase, which the shared rules forbid using to
  downgrade. No Gate 0 exemption applies; the NAV-specific exemption for
  orchestrator services ("forwarding without verifying resource ownership is a
  missing authz check") points the same direction.
- **Gate 1 (reachable?)**: Production path: `python -m agent --mode=verify`
  → run_verify (verify.py:132) → `_fetch_all_issues` (verify.py:199) →
  `extract_markers` (verify.py:576) → `stage_report` (verify.py:323) →
  `download_named_report` (issues_remote_report.py:169) → session →
  `_post_dispositions` (verify.py:404). No dev-only guards on any hop.
- **Gate 2a (attacker-controlled?)**: Yes, two ways. (a) Attacker-created
  issue: `_fetch_all_issues` checks only `issue.state == "closed"`
  (verify.py:508); the issue author is never checked (FetchedIssue doesn't
  even carry an author — _github_verify.py:74-86). Anyone who can open an
  issue in the target repo (any GitHub principal on a public repo) can author
  a body containing the three public-format markers and close it; with zero
  edits, `body_tampered=False` and the current (attacker) body is used
  verbatim (verify.py:573-574). (b) Attacker-edited body: see SG2-02 — a
  single edit that *replaces* the markers survives "reconstruction". Phase 1
  assigned #23 trust level `remote-unauth` for exactly this reason.
- **Gate 2b (sanitization?)**: The three regexes (verify_extract.py:77-95)
  validate *format only* (16-hex, `VULN-\d{3}`, results-dir basename shape) —
  format validation is not authorization. The one marker designed as a
  binding secret, `vulnfix_key`, has **zero consumers** in the verify path
  (grep across agent/: only issues_dedup.py:106-114 uses it, on the scan
  side). The downloaded report's `scan_manifest.json` carries a per-finding
  `vulnfix_key` (scan_manifest.schema.json:78,153) that could bind
  issue↔finding↔report in-process; no such comparison exists anywhere in
  verify.py / verify_resolve.py / verify_post.py. The disposition's
  `scan_id` field is likewise never cross-checked against
  `markers.results_dir` (`_verify_entry_count`, verify.py:1069-1084, checks
  finding-id set equality only). No effective, context-matched defense.
- **Gate 3 (new capability?)**: The attacker deterministically selects which
  published report is treated as ground truth and which `VULN-NNN` is claimed
  verified — a capability the Phase 1 baseline (arbitrary text entering the
  pipeline / influencing model output) does not include. Concrete outcome:
  point `results_dir` at a different real scan of the same repo (it must exist
  under `<owner>/<repo>/` in the publish destination, issues_remote_report.py:245-255)
  whose `VULN-001` is a different, genuinely-fixed finding → the skill returns
  `FIXED` → the issue stays closed with an authoritative verdict comment
  posted under the operator's bot identity (verify_post.py:150-157), and the
  audit stream records `report_id:VULN-001 → RESOLVED` for that *other*
  report's finding (verify.py:686-727, audit.py:138-155 `finding_id_for`) —
  forged resolution state for a finding the attacker never fixed. Reverse
  direction (`NOT_FIXED` → forced reopen) also available. The marker author
  cannot post comments or reopen issues under the operator's identity by any
  other path (their own comments carry their own identity and cannot reopen).
- **Entry Point**: `--mode=verify <issue_url>` (operator-run CLI; attacker
  controls the issue content, not the invocation).
- **Data Flow**: GitHub issue body (#23) → `_fetch_all_issues`
  (verify.py:576-579, `extract_markers`) → `_FetchedRecord.markers` →
  `stage_report(target_repo_url, records[0].markers.results_dir, ...)`
  (verify.py:323-328) → `download_named_report` with the `reports_token`
  service credential and no identity forwarded
  (issues_remote_report.py:198-284) → report content + `fixed_ids`
  (markers.finding_id, verify.py:340) → kickoff prompt / skill session →
  disposition → `post_disposition` (verify.py:1144-1154) → `post_comment` /
  `reopen_issue` under the operator's `scan_token`
  (_github_verify.py:546-585) and `_emit_verify_dispositions` keyed by
  marker-derived `report_id` (verify.py:222, 686-727).
- **Root Cause**: The three markers are honored as authoritative resource
  selectors although any issue author/editor controls them; `vulnfix_key` —
  the marker that exists specifically to bind an issue to a finding — is
  required at extraction and then never compared against the staged report's
  manifest.
- **Exploitability**: High. Markers are public-format HTML comments; a single
  attacker-authored (or single-edit-replaced, SG2-02) body suffices; the
  operator/scheduler supplies the issue URL. Constraint: the named results dir
  must be a real published report for the same source repo (fails closed
  otherwise). Suggested in-process fix: after `stage_report`, load
  `scan_manifest.json` and require `markers.vulnfix_key ==
  manifest.findings[markers.finding_id].vulnfix_key` (and
  `disposition.scan_id == markers.results_dir`) before any posting.

### [SG2-02] `reconstruct_original` returns the oldest *edit*, not the original body — marker replacement defeats tamper detection, and the archival comment launders attacker content as "the original"

- **Input**: #23 (via #20 GraphQL edit diffs).
- **Class**: CWE-345 (provenance/authenticity), with CWE-290-flavored
  misattribution: attacker-authored text is posted under the operator's
  identity and labeled as the authentic original.
- **Severity**: Medium (audit-provenance forgery; also the mechanism that
  extends SG2-01 to bot-created issues).
- **Location**: _body_reconstruct.py:43-92 (`reconstruct_original` returns
  oldest edit's snapshot), verify.py:556-579 (reconstruction → marker
  extraction), verify_post.py:167-186 + 44-52 (archival comment asserting
  "reconstructed from GitHub's edit history… The original is reproduced
  below").
- **Gate 0**: No — the tamper-handling exists to *establish* authenticity and
  fails at that purpose for replacement edits; a security check producing a
  wrong-trust result is a vulnerability in the check.
- **Gate 1**: Production path, same chain as SG2-01 (verify.py:519-579).
- **Gate 2a**: Attacker = anyone who can edit the issue body (issue author or
  repo collaborators — precisely the malicious-developer threat the verifier
  exists to police).
- **Gate 2b**: None. The module docstring's fail-closed claim
  (_body_reconstruct.py:23-28) covers only marker *removal* ("reconstruction
  yields the post-marker-removal state… better to refuse"); when the first
  edit *replaces* the markers with well-formed attacker markers, extraction
  succeeds. The claim in verify_extract.py:8-10 ("We never trust markers
  extracted from a tampered body") is therefore false for this case: the
  reconstructed body IS the attacker's snapshot. Test suite
  (tests/test_body_reconstruct.py:42-57) only exercises
  marker-preserving/erasing first edits, never replacement.
- **Gate 3**: New outcomes vs. baseline: (1) marker substitution on bot-posted
  issues despite `body_tampered=True` detection (feeds SG2-01); (2) the
  archival comment (verify_post.py:168-175) posts the attacker snapshot under
  a server-owned header asserting it is the original body the verifier worked
  from — a forged audit artifact under the operator's identity that readers
  (and downstream skills) are explicitly told to trust.
- **Entry Point**: same as SG2-01.
- **Data Flow**: edit diffs (#20, _github_verify.py:439-540) →
  `reconstruct_original` (verify.py:556-562 → _body_reconstruct.py:72-92) →
  `original_body` → (a) `extract_markers` (verify.py:576) [→ SG2-01]; (b)
  `post_disposition(body_tampered=True, original_body=...)` (verify.py:1151-1152)
  → `_ARCHIVAL_HEADER + original_body` (verify_post.py:168) → `post_comment`
  (verify_post.py:170).
- **Root Cause**: GitHub's `userContentEdits` does not capture the creation
  body, so "oldest edit snapshot" ≠ original; the code treats it as the
  original for both marker trust and audit archival.
- **Exploitability**: Single edit by the issue author/collaborator. Combos
  with SG2-01: edit 1 replaces markers (drives verification), edit 2 restores
  an innocent-looking current body — current body looks clean while the run
  used attacker markers, and the archival comment still launders the snapshot.

### [SG2-03] Attacker-steerable LLM verdict drives GitHub state change and verbatim posting under the operator identity (documented VULN-008 residual)

- **Input**: #31 (verify-session output `verify_disposition.json`, written by
  the skill session under `out_dir`) with #32 as the same 2nd-order class.
- **Class**: CWE-290 (security-signal spoofing / identity spoofing — the
  verdict enum is the security signal; the posted comment is the outbound
  assertion), confused-deputy shape (operator token acts on untrusted-steered
  instructions).
- **Severity**: Medium (documented residual; requires prompt-injection success
  against the skill's R0-R7 rules; single-request effect once steered).
- **Location**: verify_post.py:190-199 (`if allow_reopen and verdict in
  _REOPEN_VERDICTS: reopen_issue(...)`), verify_post.py:139-157 (verbatim
  `issue_comment_md` posted under the banner), verify.py:1107-1166
  (`_post_dispositions` forwards `verdict`/`issue_comment` unfiltered),
  verify.py:661-727 (audit `verify_decision`/finding events carry the LLM
  `rationale` as `evidence_text`/`root_cause`).
- **Request Body Gate (CWE-915) analysis** — the disposition document is the
  body consumed at this endpoint: (a) exactly one writer endpoint (the skill
  session) and one consumer chain (posting + audit); (b) sensitive fields =
  `verdict` (status field driving reopen), `issue_comment` (posted content),
  `rationale` (audit evidence); (c) no endpoint overrides/strips any field —
  the only server-owned addition is the attribution banner
  (verify_post.py:73-80); schema validation (verify_disposition.schema.json)
  is format-only ("Schema/format validation is NOT a mass assignment
  defense"); (d) `_post_dispositions`/`_emit_verify_dispositions` copy
  verdict, issue_comment, and rationale through unfiltered; (e) no
  higher-trust endpoint restricts them. Every sensitive field is an
  unfiltered pass-through → candidate per the gate.
- **Gate 0**: The NAV class file exempts identity/security-signal spoofing
  from Gate 0 dismissal. The code itself documents the residual risk
  (verify_post.py:69-72: "an attacker can still steer the LLM verdict enum
  itself (and thus a reopen). Independent evidence verification lives in the
  /vulnhunt-fix-verify skill, not here.") — i.e., the defense is delegated to
  skill prose, which is not a verifiable in-agent control.
- **Gate 1**: Production: run_verify → `_run_skill` (verify.py:360-372) →
  `run_verify_session` → `classify_output` (verify_runner.py:334) →
  `_verify_entry_count` → `_post_dispositions` → `post_disposition`.
- **Gate 2a**: 2nd-order per partition: the session's context = scanned-repo
  content + issue comments (#21) + attacker-selected report content (SG2-01);
  any of these can carry injection text that steers the verdict enum or the
  `issue_comment` prose.
- **Gate 2b**: Defenses present: BEGIN/END UNTRUSTED wrapping and marker
  neutralization for comment bodies (verify_extract.py:34-70, 222-228,
  278-304), pre-flight boundary neutralization (verify.py:960-971), the
  attribution banner (verify_post.py:55-80), skill-side R0-R7 rules (not in
  agent code). None of these bind the verdict to independently verified
  evidence in-process; the banner explicitly does not cover the verdict enum.
  No defense mismatch to test — the acknowledged gap is the finding.
- **Gate 3**: New capability: a state change on GitHub (reopen) plus
  attacker-influenced prose published as the operator-bot's authoritative
  verification result, and audit records (`RESOLVED`/`REOPENED` transitions,
  evidence text) reflecting it. A malicious fix author's goal — a false
  `FIXED` verdict keeping their backdoor's issue closed with an
  authoritative-looking verification comment — is not achievable by
  commenting alone (own identity, no reopen, no audit transition).
- **Entry Point**: `--mode=verify` (same chain as SG2-01).
- **Data Flow**: repo/comments/report content → skill session (LLM, tools
  Read/Write/Edit/Glob/Grep/Agent; permission_mode default `acceptEdits`,
  config.py:546-548) → `verify_disposition.json` (#31) → `classify_output` +
  schema validation (verify_runner.py:156-234) → `parsed["dispositions"]` →
  `_post_dispositions` (verify.py:1107-1166) → `post_disposition(verdict=…,
  issue_comment_md=…)` (verify_post.py:107-221) → `post_comment` /
  `reopen_issue` under operator `scan_token` (_github_verify.py:546-585); and
  → `_emit_verify_dispositions` (verify.py:420-429, 661-727) → audit streams.
- **Root Cause**: A state-changing GitHub mutation and an authoritative
  outbound assertion are keyed directly on an LLM-produced verdict whose
  input context is attacker-influenced, with no independent in-agent check of
  the verdict against the evidence gates the disposition itself records.
- **Exploitability**: Medium — depends on injection defeating the skill's
  comment rules; the code acknowledges the enum is steerable. Possible
  hardening: post reopen only when the disposition's own `gates` all read
  `pass`/`n/a` consistently with the verdict, and cross-check
  `gates.sink_mitigated == "pass"` before honoring `FIXED`.

---

## CROSS-CLASS flags (input reaches a non-NAV sink)

1. **CROSS-CLASS (#32 → INJ)**: LLM-extracted `repo_hint` →
   `clone.py:_derive_repo_name` (clone.py:44-53) uses only the last URL path
   segment and preserves `.`/`..`, so a hint like `https://github.com/a/..`
   resolves `target = base/".."`; the exists-reuse branch (clone.py:83-87)
   then returns the parent dir without cloning, and the path is appended to
   `state.additional_repos` (verify.py:1030-1032) and rendered into the
   kickoff prompt (verify_runner.py:148-151) as
   `…/additional_repos/..`. Path canonicalization / prompt-path issue for the
   INJ agent (clone dispatch is SG-1's assigned path). Bounded to one level
   up (last-segment only) — low.
2. **CROSS-CLASS (#32 → INJ)**: unresolvable repo hints land in
   `state.ignored_hints` → `render_comments_file` writes them into the
   **trusted** agent-annotation region of `comments.md`
   (verify_extract.py:305-324, after END_UNTRUSTED, rendered verbatim as
   `` - `{hint}` ``) **without** `_neutralize_markers` — contrast comment
   bodies/authors which ARE neutralized (verify_extract.py:222-228). Hint
   values are LLM-copied "verbatim" from attacker comments
   (verify_refs.py:96-98), so attacker text containing
   `vulnhunt-fix-verify` marker substrings can reach the region the skill's
   phase-0 marker-integrity check treats as agent-owned. Prompt-boundary
   injection — INJ agent should evaluate.
3. **CROSS-CLASS (#31 → LOG)**: session events render through
   `_stream_events.py` loggers (verbatim TextBlock prose at v0, per-line) and
   `verify_runner.py:290-315` writes the prompt + one-line event summaries to
   `agent.log`. Redaction applied (`_url.redact`); log-forging/content
   concern is LOG-class. runner.py:1025-1192 (scan mode) consumes #31 for
   rate-limit/auth-failure counters — SDK-transport-derived, not NAV sinks.

---

## SAFE dispositions (NAV-class sinks only)

- **#32 → clone dispatch (confused deputy / CWE-441, SSRF / CWE-918)**:
  SAFE. `resolve_repo_hint` requires a URL-shaped hint whose host is in
  `allowed_hosts = (issue_host, *config.verify.allowed_clone_hosts)`
  (verify.py:909, verify_resolve.py:89-100) — issue_host derives from the
  operator's CLI URLs (#18, local trust), aliases are operator TOML config.
  Token attachment to additional-repo clones is scoped by
  `authorized_token_path_prefixes` (verify_resolve.py:103-122), defaulting to
  the empty set → `inject_token` attaches **no** token at all
  (_url.py:96-119, verified: empty iterable denies all attachment), so a
  same-host attacker-chosen owner/repo never receives the operator token.
  Clone argv is hardened (`--` separator + `_reject_option_like`,
  clone.py:107-119). The residual effect — cloning a public repo on an
  allowed host referenced in a comment — is the designed pre-flight feature
  (Gate 0: remove it and cross-repo verification is lost). The content
  influence it adds to the session folds into SG2-03.
- **#23 → path handling of `results_dir`**: SAFE for traversal (and CWE-22 is
  not my class): regex char class excludes `/` and `\`
  (verify_extract.py:88-92), explicit `..`/`/`/`\` rejection
  (verify_extract.py:95, 136-140), flat-basename match `p.name ==
  results_dir_name` (issues_remote_report.py:247-249), and `_contained_run_dir`
  containment assert for the run dir (verify.py:751-764). The NAV exposure of
  this value is SG2-01 (binding), not its path shape.
- **#31 → `_dispatch_event` / `_stream_events.py`**: SAFE for NAV —
  rendering/logging only, redacted; verify mode deliberately consumes no
  security decision from event content (verify_runner.py:337-404).
- **build_settings.py**: SAFE — no attacker-controlled value reaches the
  settings; `auth_token`/model/scan_id ("out", from out_dir parent) are
  config/agent-owned; token goes only into the SDK env.
- **auth.py / config.py (verify knobs)**: SAFE — token minting and all
  verify gates (`repo_aliases`, `allowed_clone_hosts`,
  `token_path_prefixes`) are operator config; no attacker path writes them.

---

## Absent-input analysis (mandatory)

All security-relevant conditionals in this path **fail closed**:

- Markers missing/malformed → `MarkerExtractionError` → exit 1
  (verify_extract.py:127-130, verify.py:203-205).
- `scan_token` missing → exit 3 (verify.py:174-180). Mixed hosts → exit 1
  (verify.py:188-193). Heterogeneous markers → exit 1 (verify.py:622-640).
- `verify_disposition.json` missing/unparseable/schema-invalid → EMPTY /
  SCHEMA_INVALID → exit 1, no posting (verify_runner.py:156-234,
  verify.py:374-383). All disposition fields are schema-required; `verdict`
  absent/unknown → not in `_REOPEN_VERDICTS` → no reopen
  (verify_post.py:190); empty `issue_comment` → ValueError → POST_FAILED
  (verify_post.py:139-142); disposition finding-id set ≠ marker set →
  abort (verify.py:1078-1084); unmatched finding → skip post
  (verify.py:1110-1121).
- **Companion-input observation (not a fail-open, but the trust hole)**: the
  `body_tampered` gate only fires when GitHub reports edits. When edits are
  *absent*, the current body is trusted outright — so an attacker-authored
  issue (created with forged markers, closed by its author) never trips
  tamper detection at all. This is the "attacker-created issue" leg of SG2-01,
  recorded here per the absent-input companion-pattern rule.
- No CVB (conditional validation bypass) found in the posting path: every
  security-relevant conditional has an explicit deny/abort branch. SG2-01/02
  are unbinding weaknesses, not presence-gate bypasses.

## Authorization-helper coverage audit (mandatory)

Grep for `can*/has*/check*Access/require*Role/authorize*` across
`vulnhunter-agent/agent/`: the only hit is
`verify_resolve.py:103 authorized_token_path_prefixes` (a config-derivation
helper, not an authorization decision). No handler in the codebase invokes
authentication or authorization — consistent with Phase 1's all-NONE table;
there are no sibling handlers that enforce auth to compare against. The
structural absence is expressed through SG2-01 (bearer-less markers as sole
access control on a credentialed resource fetch + state change) and SG2-03
(credentialed mutation keyed on untrusted-steered signal) rather than a
per-handler gap. The posting mutations (`post_comment`, `reopen_issue`,
`_github_verify.py:546-585`) run under the operator's `scan_token` with no
per-principal identity forwarded on any channel.

## Summary counts

- CANDIDATE: 3 (SG2-01 High CWE-345/639/306; SG2-02 Medium CWE-345; SG2-03
  Medium CWE-290/915-shaped via Request Body Gate).
- SAFE: 5 dispositions (NAV-class sinks only).
- CROSS-CLASS: 3 (2× INJ, 1× LOG).
- Every inventory row (#31, #32, #23) has a disposition.
