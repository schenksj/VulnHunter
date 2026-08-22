# SG-1 NAV (Navigation/Auth) Trace Results — `--mode=verify` remote intake

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution.

Repo: `/Users/schenksj/tmp/x/hunting/vulnhunter`. Entry point: `python -m agent --mode=verify`
(`__main__.py:1133` → `verify.py:132 run_verify`). Production-reachable (partition confirms;
no env gates in the dispatch path).

## Disposition summary (all inputs #18–#26 resolved)

| # | Input | Disposition |
|---|---|---|
| 18 | CLI issue URLs → `IssueRef` | SAFE (local operator input; see below) |
| 19 | GitHub REST issue body (current) | CANDIDATE (VULN-001) + CROSS-CLASS (LOG) |
| 20 | GitHub GraphQL edit diffs | CANDIDATE (VULN-001, VULN-004) + CROSS-CLASS (LOG) |
| 21 | GitHub issue comments | CANDIDATE (VULN-003, VULN-005 source) + CROSS-CLASS (INJ, LOG) |
| 22 | GitHub issue events | SAFE (API-authenticated fields; chronological filter only) |
| 23 | Issue-body markers (`vulnfix_key`/`finding_id`/`results_dir`) | CANDIDATE (VULN-001, VULN-002) |
| 24 | LLM extractor `repo_hint` | CANDIDATE (VULN-003) + CROSS-CLASS (INJ) |
| 25 | Resolved repo hint URL → clone argv | CANDIDATE (VULN-003) + CROSS-CLASS (INJ) |
| 26 | Published-report repo content | CANDIDATE (VULN-005 ground-truth channel) + CROSS-CLASS (INJ) |

---

## Candidates

#### [VULN-001] Spoofable issue markers select the verified report and drive agent-identity GitHub mutations (no authenticity binding)
- **Input**: #23 (markers from issue body; #19 current body when unedited, #20 reconstructed snapshot when edited)
- **Class**: CWE-345: Insufficient Verification of Data Authenticity (security signal / identity spoofing family)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/verify_extract.py:109-145` (extraction, shape-only validation); sink chain `verify.py:323-328` → `verify_resolve.py:201-255` → `issues_remote_report.py:169-284` (report selection) and `verify.py:1104`/`1144-1154` → `verify_post.py:150-157`, `190-192` (post + reopen under agent identity)
- **Gate 0 (intended behavior?)**: Not dismissible. The `stage_report` docstring (`verify_resolve.py:218-233`) documents this exact gap as accepted risk (VULN-005/006) and defers enforcement to a hypothetical wrapper. Per partition threat model, docstrings asserting wrapper-level responsibility are NOT credited as enforcement, and the NAV class file exempts security-signal spoofing from Gate 0 dismissal.
- **Gate 1 (reachable?)**: Production path — `run_verify` from `__main__.py:1133`; `stage_report` called at `verify.py:323`; `post_disposition` at `verify.py:1144`. No test-only callers found (grep of `agent/`).
- **Gate 2a (attacker-controlled?)**: Yes — issue bodies are authored/edited by any GitHub principal with access to the referenced issues (remote-unauth per partition). Markers are plain HTML comments in that body.
- **Gate 2b (sanitization?)**: Regex shape validation only (`_RE_RESULTS_DIR` etc., `verify_extract.py:77-95`). Per class rules, format validation does not satisfy authorization. The one field designed as a binding — `vulnfix_key` — is extracted at `verify_extract.py:142` and **never consumed anywhere in the verify flow** (grep across `agent/`: no reader of `markers.vulnfix_key`). The published report's `scan_manifest.json` carries per-finding `vulnfix_key` and `github_issue_url` (`scan_manifest.schema.json:78-87,105`) — the data needed to bind issue↔finding exists at the sink and is unused. No defense present.
- **Gate 3 (new capability?)**: Attacker gains: (a) selection of which published report the verifier runs against (any `*_VULNHUNT_RESULTS_*` dir under the source repo's namespace — `issues_remote_report.py:246-263` matches by attacker-chosen name only); (b) authoritative-looking verdict comments posted under the **operator's agent identity** (scan token) with an agent-owned banner asserting "automated result for {finding_id}: {verdict}" (`verify_post.py:73-80`) where `finding_id` is attacker-chosen; (c) issue reopen (state change) via a steered verdict; (d) audit-stream records carrying attacker-chosen `report_id`/`finding_id` under the agent actor (`verify.py:222`, `689-726`) — audit-trail integrity impact. Baseline: the attacker can comment only under their own identity and cannot reopen issues they lack write access to. CWE-306/639-style all-NONE baseline also applies (Gate 3 exemption).
- **Entry Point**: `--mode=verify <issue_url...>`
- **Data Flow**: issue body (#19/#20) → `verify.py:576-579 extract_markers` → `verify_extract.py:117-145` (regex-only) → `markers.results_dir` → `verify.py:325` → `verify_resolve.py:236-241 download_named_report` → `issues_remote_report.py:246-263` (name-match, no binding check) → staged report steers skill verdict → `markers.finding_id` → `verify.py:1104 by_finding` map → `verify.py:1144` → `verify_post.py:150` post + `:190-192` reopen (scan-token-authenticated mutations).
- **Root Cause**: The three markers are treated as trusted scanner credentials but are unauthenticated free text in an issue body; the `vulnfix_key` binding field is parsed and discarded, and the report manifest (which carries the binding data) is never consulted.
- **Exploitability**: Any GitHub principal able to author (public repos: anyone) or edit the referenced issue plants markers naming a different published scan; the operator's verify run then posts a verdict comment under the agent identity and can reopen the issue, with the verdict computed against the attacker-chosen report. Practical and single-request-per-run.

#### [VULN-002] Verify entry point performs cross-principal GitHub mutations with no inbound caller authentication (bearer-less reference IDs as sole access control)
- **Input**: #23 (primary); the whole #18–#26 remote intake
- **Class**: CWE-306: Missing Authentication for Critical Function (all-NONE threat model → Missing Auth Assessment)
- **Severity**: High (cross-principal state changes: comment + reopen under agent identity)
- **Location**: `verify.py:132-477` (`run_verify`); mutations at `verify_post.py:150`, `170`, `192`
- **Gate 0**: Not applicable — missing-auth findings are immune (shared rules, Gate 3 exemption; NAV Missing Auth Assessment).
- **Gate 1**: Production entry (`__main__.py:1133`).
- **Gate 2a**: Issue/comment content is remote-unauth (any GitHub principal with access to the issues). The agent authenticates *itself* to GitHub (Bearer scan token) but never authenticates or binds the *inbound* principal whose content drives mutations.
- **Gate 2b**: No inbound authentication or authorization code exists on this path. Structural evidence: `FetchedIssue` (`_github_verify.py:73-84`) does not even capture the issue author; `UserContentEdit.editor` is logged but never checked; there is no allowlist of bot-authored issues. Grep across `agent/` finds no authorship/identity-verification helper invoked anywhere in the verify flow (authorization-helper coverage audit, below).
- **Gate 3**: Immune per all-NONE baseline. Attacker gets agent-identity mutations (post/reopen) they cannot perform directly.
- **Entry Point**: `--mode=verify`
- **Data Flow**: remote issue content (#19–#24) → `run_verify` (no caller authentication at any stage) → skill verdict → `verify_post.py:150/170/192` scan-token mutations on principal-scoped resources (issues).
- **Root Cause**: The verify pipeline's only "access control" for which report to read and which issue to mutate is the bearer-less reference IDs embedded in unauthenticated issue text; no cryptographic session binding, no authorship check.
- **Exploitability**: Same chain as VULN-001 (they compound: VULN-002 is the structural absence; VULN-001 the unverified binding). Independent finding per class rules (do not subsume).

#### [VULN-003] Confused deputy: attacker-steered additional-repo clones attach the operator scan token at owner-level path granularity, with an un-normalized prefix check
- **Input**: #24 (`requested_sources[].repo_hint`, LLM output derived from #21 comments) and #25 (resolved URL)
- **Class**: CWE-441: Untrusted Data Containment / Confused Deputy (token attachment decision steered by attacker)
- **Severity**: Medium
- **Location**: `verify.py:974-1033` (`_process_clone_request`), `verify.py:904-912` (token + prefix wiring), `verify_resolve.py:103-122` (`authorized_token_path_prefixes`), `verify_resolve.py:125-159` (`clone_additional_repo`), `_url.py:63-77` (`_path_is_authorized`), `_url.py:80-126` (`inject_token`), sink `clone.py:98-103`/`118-123`
- **Gate 0**: Cloning additional repos is the designed feature, but the token-attachment scope is the security control under review; the NAV Gate 0 exemption for confused-deputy patterns applies (flag when the caller obtains data/access they wouldn't otherwise have).
- **Gate 1**: Production: `_preflight_clone_requests` (`verify.py:352-358`) → `_process_clone_request` (`verify.py:901`). Only caller.
- **Gate 2a**: `repo_hint` originates from issue comments (#21, remote-unauth) filtered through an LLM extractor — indirect control confirmed through the chain #21 → `_build_preflight_text` (`verify.py:921-952`) → `verify_refs.py:109-199` → #24.
- **Gate 2b (verified in source)**: Host allow-list works — `verify.py:909` `allowed_hosts=(host, *config.verify.allowed_clone_hosts)`; `resolve_repo_hint` (`verify_resolve.py:89-100`) refuses non-allow-listed hosts; `inject_token` (`_url.py:107-119`) requires host match, refuses URLs with existing userinfo, and applies path prefixes. Two residual gaps:
  1. **Owner-granular prefix derivation**: `authorized_token_path_prefixes` (`verify_resolve.py:115-121`) takes only the FIRST path segment (owner) of each alias URL. An operator alias `shared-libs = https://github.com/acme/shared-libs` authorizes token-bearing clones of **every** repo under `acme/` — the operator authorized one repo, the guard grants the namespace. An attacker commenting `https://github.com/acme/<any-private-repo>` gets an operator-token-authenticated clone of a repo they cannot read.
  2. **No path normalization in the prefix check**: `_path_is_authorized` (`_url.py:70-77`) compares raw path strings; a hint URL like `https://github.com/acme/../other-org/repo` passes `candidate.startswith("acme/")` and the token is attached before git consumes the URL. Dot segments are not rejected anywhere in the chain.
- **Gate 3**: New capability — attacker without access to org-private repos causes the agent (deputy) to authenticate and clone them with the scan token; the cloned content enters the skill session whose verdict narrative is posted back to the attacker-readable issue (exfiltration channel requiring LLM cooperation, cf. VULN-005). Absent this flaw, the attacker could not get token-authenticated reads of org repos they don't have access to.
- **Entry Point**: `--mode=verify` (comment on any referenced issue)
- **Data Flow**: comment body (#21) → `_build_preflight_text` (`verify.py:947-951`) → `verify_refs.py:132-153` LLM extract → `repo_hint` (#24) → `verify.py:1001 resolve_repo_hint` (host gate passes; `verify_resolve.py:93`) → `verify.py:1012 clone_additional_repo` → `verify_resolve.py:148-155` → `clone.py:98-103 inject_token` (scan token from `verify.py:904` attached when path matches owner-level prefix) → `clone.py:118-123` authenticated clone.
- **Root Cause**: The confused-deputy guard scopes token attachment by owner segment rather than by the exact repos the operator aliased, and matches paths lexically without normalizing dot segments.
- **Exploitability**: One comment referencing a same-host URL under an aliased owner. Verified guards (host allow-list, alias exact-match, empty-tuple denial, userinfo refusal) block the cruder token-leak paths; the namespace-granularity and normalization gaps remain.

#### [VULN-004] Edit-history "reconstruction" trusts the earliest editor's snapshot as the original body; provenance assertion posted under agent identity
- **Input**: #20 (GraphQL `UserContentEdit.diff` snapshots; also `editor`, which is parsed but unused)
- **Class**: CWE-345: Insufficient Verification of Data Authenticity (identity/provenance spoofing)
- **Severity**: Medium
- **Location**: `verify.py:519-572` (fetch + reconstruct), `_body_reconstruct.py:43-92` (oldest-snapshot logic), `_github_verify.py:107-112` (`UserContentEdit.editor` — never checked), `verify_post.py:44-52` + `167-175` (archival comment asserting "the original")
- **Gate 0**: Not dismissible — the tamper-detection mechanism is the security check under review, and it inverts: for a bot-created issue whose first edit is an attacker's, the "reconstructed original" IS the attacker's text.
- **Gate 1**: Production (`_fetch_all_issues` → `reconstruct_original`, `verify.py:556-562`).
- **Gate 2a**: Diffs/snapshots are written by whoever edits the issue (attacker with edit access, remote-unauth).
- **Gate 2b**: No defense. `UserContentEdit.editor` (the identity needed to detect a non-bot earliest editor) is available in the dataclass and only logged (`verify.py:545-554`). The docstring's fail-closed claim (`_body_reconstruct.py:23-28`) covers only marker *removal*; an edit that retains the markers but alters the finding prose passes and is treated as the trusted original.
- **Gate 3**: Attacker (issue editor) gets the verification run against their tampered finding description (skewing the verdict on a REAL finding), and an archival comment posted under the agent identity that labels their text as "the original body" — a false provenance assertion the agent's readers trust.
- **Entry Point**: `--mode=verify` (issue edited by attacker after bot creation)
- **Data Flow**: edit snapshots (#20) → `verify.py:555-562 reconstruct_original` → `_body_reconstruct.py:75-92` (returns oldest edit's after-state = first editor's text) → `verify.py:576-579 extract_markers` (on attacker text) and `verify.py:336-339`/`post_disposition(original_body=...)` → `verify_post.py:168-170` posts attacker text under agent identity with header "The issue body has been edited since `/vulnhunt` originally posted... The original is reproduced below" (`verify_post.py:44-52`).
- **Root Cause**: Reconstruction equates "earliest captured edit snapshot" with "creation body"; GitHub never captures the creation body, so the earliest *editor* controls the "original". The editor identity needed to distinguish this is fetched and discarded.
- **Exploitability**: Requires edit rights on a bot-posted issue (the attacker class the pipeline already treats as untrusted). Marker-retaining edits proceed silently.

#### [VULN-005] Attacker-steerable verdict drives agent-identity reopen and verdict post (documented residual, re-flagged)
- **Input**: #21 (comments → narrative → skill context) and #26 (published-report content as ground truth)
- **Class**: CWE-290: Authentication Bypass by Spoofing / security signal spoofing (verdict = security signal derived from untrusted input)
- **Severity**: Medium
- **Location**: `verify_extract.py:194-237` + `243-326` (narrative/comments.md), `verify_runner.py:118-153` (kickoff prompt incl. report + additional_repos), `verify.py:374-411` (disposition handling), `verify_post.py:55-80` (banner) + `190-211` (reopen)
- **Gate 0**: The code itself documents this as residual risk (VULN-008, CWE-290) at `verify_post.py:69-72`: "an attacker can still steer the LLM verdict enum itself (and thus a reopen)". Per class rules, a declared downstream mitigation must be read and empirically confirmed; the R0–R7 rules (`vulnhunt-fix-verify/comment_rules.md`) are LLM-enforced prose constraints, not deterministic enforcement — they cannot be empirically verified to block the attack, so Gate 2b treats them as partial.
- **Gate 1**: Production (single disposition path).
- **Gate 2a**: Comments (#21) and report content (#26, 2nd-order per partition) are attacker-influenced and constitute the evidence base the verdict rests on.
- **Gate 2b**: Mitigations present and verified in source: UNTRUSTED markers + `_neutralize_markers` (`verify_extract.py:34-70`), pre-flight boundary substitution (`verify.py:960-971`), verdict banner (`verify_post.py:73-80`), R0–R7 evidence rules in the skill. None binds the verdict/reopen decision to verified identity or authenticity (see VULN-001/002); the reopen mutation executes on the LLM's enum value alone (`verify_post.py:190-192`).
- **Gate 3**: Attacker (commenter/report-controller) achieves a GitHub state change (issue reopen) and an agent-identity verdict comment they could not produce under their own principal — though the operator must run verify against content they influence, which is the designed workflow.
- **Entry Point**: `--mode=verify`
- **Data Flow**: #21/#26 → comments.md / staged report → `verify_runner.py:295-296` skill session → disposition JSON → `verify.py:404-411` → `verify_post.py:150-157` (post) and `190-192` (reopen on NOT_FIXED/PARTIAL/INCONCLUSIVE).
- **Root Cause**: A trust-bearing action (reopen + agent-identity verdict) is keyed to an LLM decision whose entire evidence base is unauthenticated remote content.
- **Exploitability**: Requires prompt-injection success through the narrative or report content (R7 rule is the countermeasure); the mechanism and residual are acknowledged in-repo.

---

## SAFE / NO-MATCH details (own class group only)

- **#18 — SAFE**: Local operator input (CLI positionals). Sinks reached: token-bearing target clone (`verify.py:307-314`, `inject_token` unrestricted-prefix mode) and issue fetch/post on operator-selected refs — the designed operation. No remote principal steers these sinks except via #19–#24, traced separately. Resource ID Gate: caller is the local operator; no per-principal authorization concept applies to a CLI positional.
- **#22 — SAFE**: `IssueEvent.event/actor/created_at/commit_id` come from GitHub's authenticated REST events feed; the code uses them only as a chronological filter for narrative inclusion (`verify_extract.py:181-221`). `actor`/`commit_id` never reach an authorization or identity decision. An attacker with comment rights cannot forge close events.

## Cross-class flags

- **CROSS-CLASS (#19, `verify.py:540-544`, suspected class: LOG)** — current issue body first-120 logged via `logger.info`.
- **CROSS-CLASS (#20, `verify.py:545-554`, suspected class: LOG)** — editor + diff first-200 logged verbatim to the run log.
- **CROSS-CLASS (#21, `verify_refs.py:132-139`, suspected class: INJ)** — raw comment text enters the LLM user prompt; boundary-token neutralization (`verify.py:960-971`) is a partial defense. Also **(#21, `verify_extract.py:243-326` → `verify_runner.py:138-153`, INJ)** — comments.md content enters the skill kickoff prompt.
- **CROSS-CLASS (#21, `verify.py:896-900`, suspected class: LOG)** — reference/excerpt logging.
- **CROSS-CLASS (#24/#25, `clone.py:119` and `clone.py:250-259`, suspected class: INJ)** — resolved URL reaches git argv; `_reject_option_like` + `--` separator (`clone.py:109`, `249`) and the host allow-list (`verify_resolve.py:89-100`) are present guards for the INJ agent to verify.
- **CROSS-CLASS (#26, `verify_runner.py:266-280` kickoff `report:` arg, suspected class: INJ)** — published-report README/poc file contents are read inside the skill session; 2nd-order prompt-injection surface.

## Mandatory audit records

**Request Body Gate (CWE-915)** — executed. No request-body DTO is deserialized across multiple endpoints in this flow. The two dict payloads consumed are handled field-by-field with explicit extraction and no catch-all mapper: `_process_clone_request` reads only `repo_hint` (`verify.py:998`); `_post_dispositions` reads only `finding_id`/`verdict`/`issue_comment` (`verify.py:1108-1123`); `_emit_verify_dispositions` reads only `finding_id`/`verdict`/`rationale` (`verify.py:686-690`). No mass-assignment or cross-endpoint field-injection candidates.

**Resource ID Gate (CWE-639)** — executed per ID: `results_dir` (no ownership binding to the issue — VULN-001); `finding_id` (self-declared, never checked against the report manifest that carries it — VULN-001; note `verify.py:1104` dict collision silently drops duplicate finding_ids across issues); `owner/repo/number` (local #18 — SAFE); `repo_hint`/URL (host allow-list + prefix gate verified — VULN-003 residual). Downstream calls carry only service credentials (scan/reports tokens) with no user-identity forwarding — flagged under VULN-002/003 per gate (b).

**Absent-input / CVB audit** — all security-gating conditionals fail closed: missing `scan_token` → exit 3 (`verify.py:174-180`); missing `reports_token` → hard error (`issues_remote_report.py:198-202`); missing markers → `MarkerExtractionError` → exit 1 (`verify_extract.py:127-130`); empty `repo_hint` → skipped (`verify.py:999`); unresolvable hint → ignored-hints annotation (`verify.py:1002-1008`); empty `issue_comment_md` → refuse to post (`verify_post.py:139-142`); disposition/ID mismatch → hard failure (`verify.py:1078-1084`); empty token in `inject_token` → URL unchanged. One fail-open filter noted: unparsable comment timestamps over-include pre-close comments (`verify_extract.py:218-221`) — a relevance filter over already-untrusted content, not a security boundary. No CVB finding.

**Authentication branch enumeration** — single credential per outbound surface: Bearer `scan_token` for REST/GraphQL/target clone/additional clones, Bearer `reports_token` for publish-destination clone; both resolved via `get_github_token` (broker file or config; `token_client.py:55-64`) — no weaker-credential branch, no query-param or header-presence auth. Inbound: no branches at all (see VULN-002).

**Authorization helper coverage (post-trace audit)** — no inbound authentication/authorization helper exists anywhere in the verify path; `FetchedIssue` does not capture the issue author, `UserContentEdit.editor` is unused, and no authorship allowlist is consulted. Per the Missing Auth Assessment (mutating principal-scoped resources; bearer-less reference IDs as sole access control), this is emitted as VULN-002 rather than a per-handler gap list, since the module has a single handler (`run_verify`) with zero coverage.

**Severity-context check** — `inject_token` was evaluated against the most dangerous URL the guards permit (same-host, dot-segment path, owner-level prefix) rather than the expected alias URL (VULN-003). Sanitizer-sink match: regex marker validation (format validator) against an authorization-shaped decision → recorded CANDIDATE, not SAFE (VULN-001).
