# SG-2 — NAV class group results (agent verify flow, EP-2)

**Partition:** SG-2 · **Class group:** NAV (CSRF, IDOR, auth bypass, conditional validation
bypass, identity spoofing, confused deputy, security-signal spoofing, mass assignment,
parameter pollution)
**Repo:** `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a` · **Mode:** read-only static analysis

Threat model note (from `_common.md`): every entry point is a local CLI process; all three
Phase-1 auth fields are `NONE`. The operating trust boundary for this partition is **GitHub
actor identity**, not a network session: AP-B (any GitHub issue participant) supplies inputs
#25–#31, and the agent both consumes those as security decisions and emits content back
**under the operator's GitHub identity** with the operator's `scan_token`.

---

## Disposition table

| # | Source | Disposition |
|---|---|---|
| 2 | CLI issue URLs | DESIGN-INTENT — operator-supplied (P); `parse_issue_url` shape-validates; owner/repo interpolated into API paths but Gate 2a fails (not attacker-controlled) |
| 7 | `--scratch-dir` | SAFE — operator (P); sink `_contained_run_dir` (`verify.py:751-764`) asserts containment of the derived run_id |
| 8 | `--commit` | SAFE — `clone.py:205` `_COMMIT_SHA_RE` `^[0-9a-f]{7,40}$` before any git argv |
| 9 | `--audit-*-path` | NO-MATCH — operator-only; reaches audit file writer, no NAV sink |
| 10 | `--repo-property` | NO-MATCH — operator-only; `_cli_repo_properties` (`__main__.py:704-723`) → audit metadata only, no authorization decision |
| 11 | `VULNHUNT_AGENT_CONFIG` | DESIGN-INTENT — env is operator-equivalent (same privilege as running the binary) |
| 12 | `VULNHUNT_<SECTION>_<KEY>` | DESIGN-INTENT — can widen `verify.allowed_clone_hosts` / `verify.token_path_prefixes` / `github.host`, but the setter already has operator privilege (`config.py:357-400`) |
| 13 | `ANTHROPIC_API_KEY` | NO-MATCH |
| 14 | TOML config | DESIGN-INTENT — operator-authored trusted config (`config.py:421`) |
| 15 | `os.environ.copy()` → git env | SAFE — operator env; `GIT_TERMINAL_PROMPT=0` set (`clone.py:95-96`, `issues_remote_report.py:67-68`) |
| 16 | token-broker file | NO-MATCH |
| 22 | GitHub repo properties | SAFE — `_coerce_from_payload` (`repo_properties.py:195-220`) filters to operator-declared `property_map`; values land in audit records only, never in an auth decision |
| 24 | remote git tree matches | SAFE — `download_named_report` (`issues_remote_report.py:245-270`) requires exact basename equality, rejects >1 match, requires `README.md`; `results_dir_name` cannot carry glob metacharacters (see #31) |
| 25 | issue body → markers | **CANDIDATE** → VULN-002 (also feeds VULN-001) |
| 26 | issue comments | **CANDIDATE** → VULN-001, VULN-005 |
| 27 | issue events | **CANDIDATE** (folded into VULN-001) — `IssueEvent.actor` (`_github_verify.py:365`) is captured and **never read anywhere in the codebase**; the close actor is not authorization-checked |
| 28 | `userContentEdits` nodes | **CANDIDATE** → VULN-003 |
| 29 | `Link: rel="next"` header | **CANDIDATE** → VULN-004 |
| 30 | oldest edit `diff` = "original body" | **CANDIDATE** → VULN-003 |
| 31 | extracted markers | **CANDIDATE** → VULN-002. CWE-22 traversal specifically is **SAFE**: `_RE_RESULTS_DIR` (`verify_extract.py:88-92`) constrains to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` and `_RESULTS_DIR_FORBIDDEN` (`:95,136-140`) rejects `..`, `/`, `\`. The recon lead's suspected traversal is **remediated**. |
| 32 | LLM `repo_hint` | SAFE for NAV/confused-deputy — `resolve_repo_hint` (`verify_resolve.py:89-99`) enforces a host allow-list, and `inject_token` (`_url.py:116-119`) refuses token attachment for paths outside `authorized_token_path_prefixes`, which is empty by default (`verify_resolve.py:103-122`, `config.py:283`) → fails closed. `_sanitize_clone_subdir` (`verify.py:1053-1063`) strips `.` so `..` cannot survive. **CROSS-CLASS (input #32, `verify.py:901-913` → `verify_runner.py:148-151`, suspected class: INJ)** — an attacker-authored comment can still steer a clone of any public repo on the allow-listed host, whose contents then enter the verifier's LLM context as an "additional repo". |
| 33 | `verify_disposition.json` | SAFE at this hop — JSON-schema validated (`verify_runner.py:204-228`) and entry-count-checked against `fixed_ids` (`verify.py:1069-1084`); flows to #34 |
| 34 | `verdict` / `issue_comment` | **CANDIDATE** → VULN-005 |
| 40 | config `repo_aliases` | SAFE — operator-authored config, trusted by design (`verify_resolve.py:100`) |

---

## Candidates

### [VULN-001] Any GitHub user's issue comment is consumed as authoritative "developer narrative" with no author authorization check
- **Input**: #26 (issue comments, `_github_verify.py:298-308`) + #27 (issue events, `:360-367`)
- **Class**: CWE-862 (missing authorization) / CWE-290 (identity spoofing)
- **Severity**: **High**
- **Location**: `vulnhunter-agent/agent/verify_extract.py:216-232`; `vulnhunter-agent/agent/verify.py:336-339, 941-952`
- **Gate 0 (intended behavior?)**: No. The design's purpose is to evaluate the *developer's*
  fix story. Treating an arbitrary third party's prose as that story is not the feature; it
  is a missing actor check. NAV Gate-0 exemption for identity spoofing also applies.
- **Gate 1 (reachable?)**: `build_narrative` called at `verify.py:337` on every verify run;
  `_build_preflight_text` at `verify.py:867`. 2 production call sites, no dev guard.
- **Gate 2a (attacker-controlled?)**: Yes. `list_comments` (`_github_verify.py:268-330`)
  returns every comment on the issue. On a public repo, issue comments are world-writable —
  AP-B, the lowest-privilege remote profile in the threat model.
- **Gate 2b (sanitization?)**: The only processing is `_neutralize_markers`
  (`verify_extract.py:58-70`), which replaces the literal `vulnhunt-fix-verify` substring,
  and `_neutralize_preflight_body` (`verify.py:966-971`), which rewrites two boundary
  strings. Both are **prompt-delimiter** defenses; neither is an authorization check.
  `IssueComment` carries `author` (`_github_verify.py:304`) but it is used only as a display
  label (`verify_extract.py:228`, `verify.py:948`). GitHub's `author_association` field is
  never requested — grep over `vulnhunter-agent/agent/*.py` returns zero hits. There is no
  allow-list of collaborators, no bot-identity check, no `Can*/Has*/check*Access/authorize*`
  helper invoked anywhere in the verify module.
- **Gate 3 (new capability?)**: AP-B's baseline is "can post an issue comment." The new
  capability is: **steer the verifier's FIXED/NOT_FIXED verdict on a security finding, and
  have that verdict posted and enforced (issue left closed) under the operator's GitHub
  identity** (`verify_post.py:150-157, 190-199`). Nothing in the baseline grants an outside
  commenter the ability to close out a security finding on the operator's behalf.
- **Entry Point**: EP-2 `agent --mode=verify <issue-url>`
- **Data Flow**: attacker posts issue comment → `ghv.list_comments` `_github_verify.py:298-308`
  → `_FetchedRecord.comments` `verify.py:591-601` → `build_narrative` `verify_extract.py:216-232`
  (author unchecked) → `render_comments_file` `verify_extract.py:292-302` → `comments.md`
  `verify_extract.py:329-340` → kickoff prompt `verify_runner.py:138-153` → LLM verdict
  → `_post_dispositions` `verify.py:1107-1165` → `post_disposition` `verify_post.py:150-199`
- **Root Cause**: The verify path binds "developer narrative" to *comment position in the
  thread* (post-close timestamp) rather than to *actor identity or repository association*.
- **Exploitability**: High. Single comment on a public repo's `/vulnhunt` issue, posted after
  close, with a plausible fix story. No account privileges beyond a GitHub login.
- **Note**: `IssueEvent.actor` is likewise captured but never read — the close event's actor
  is not verified either, so the "who closed this" signal that gates the whole verify flow
  is unauthenticated as well.

### [VULN-002] Issue markers select the report and finding to verify with no authenticity binding; `vulnfix_key` is extracted and never validated
- **Input**: #25 / #31 (`verify_extract.py:117-145`)
- **Class**: CWE-345 (insufficient verification of data authenticity) / CWE-639 (resource-ID
  authorization)
- **Severity**: **High**
- **Location**: `vulnhunter-agent/agent/verify_extract.py:141-145`;
  `vulnhunter-agent/agent/verify_resolve.py:201-255`; `vulnhunter-agent/agent/verify.py:222, 323-328, 340`
- **Gate 0**: Not intended behavior. NAV Gate-0 exemption applies (CWE-639 in an
  orchestrator: forwarding is its purpose, forwarding *without an ownership/authenticity
  check* is a missing authz check). The self-documented "accepted risk" note at
  `verify_resolve.py:218-232` is a comment, not a control — per Gate 2b/Gate 3 rules only
  defenses citable at a file:line count.
- **Gate 1 (reachable?)**: `extract_markers` called at `verify.py:576`; `results_dir` used at
  `verify.py:222` (audit `report_id`), `:324` (`stage_report`), `:628` (homogeneity key),
  `:776` (run-dir name); `finding_id` at `verify.py:340` (`fixed_ids` → skill prompt),
  `:1104` (issue routing map). All production.
- **Gate 2a (attacker-controlled?)**: Yes. Markers are read from the issue body — the
  *current* body when unedited (`verify.py:574`), or from the attacker-supplied oldest edit
  snapshot when edited (`verify.py:556-562` → VULN-003). Trust tier **U** per `_common.md`.
- **Gate 2b (sanitization?)**: Shape validation only. `_RE_RESULTS_DIR`/`_RE_FINDING_ID`
  constrain *format* (`verify_extract.py:80-92`); per the NAV Resource ID Gate, format
  validation does not satisfy (a). Critically, **`vulnfix_key` — the SHA-256 content hash
  that joins a finding to its issue (`issues_extract.py:115`, `issues_render.py:158`) — is
  parsed at `verify_extract.py:142` and then never referenced again.** Grep across
  `vulnhunter-agent/agent/*.py` finds no consumer of `ExtractedMarkers.vulnfix_key`. The one
  field designed to bind issue↔finding is dead.
- **Gate 2b (each ID, per Resource ID Gate (c))**: `results_dir` and `finding_id` are two
  independent identifiers; neither is checked against the other, and neither is checked
  against the report actually downloaded. `download_named_report` scopes the search under
  `<owner>/<repo>` of the target repo (`issues_remote_report.py:209-210`), which bounds the
  blast radius to that repo's own published scans, but any of that repo's scans is selectable.
- **Gate 3 (new capability?)**: Attacker retargets verification at an unrelated scan report
  and/or an unrelated `VULN-NNN`, so the verifier evaluates evidence for finding X while the
  disposition is posted against finding Y, producing a `FIXED` verdict and leaving a real
  security issue closed. Gate-3 exemption for CWE-639 under the all-NONE auth baseline also
  applies.
- **Entry Point**: EP-2
- **Data Flow**: issue body / oldest edit snapshot → `extract_markers` `verify_extract.py:117-145`
  → `ExtractedMarkers` → `stage_report(records[0].markers.results_dir)` `verify.py:323-328`
  → `download_named_report` `issues_remote_report.py:245-270` → skill inputs
  `verify_runner.py:138-153`; and `markers.finding_id` → `fixed_ids` `verify.py:340` →
  `by_finding` routing `verify.py:1104`
- **Root Cause**: The agent trusts the markers as self-describing metadata without ever
  recomputing or comparing `vulnfix_key` against the finding in the downloaded report.
- **Exploitability**: Requires the ability to author or edit the issue body (issue author, or
  any user via VULN-003's edit path). Practical on public repos.

### [VULN-003] "Original" issue body is reconstructed from the oldest attacker-supplied edit snapshot and then posted verbatim as an authoritative archival record
- **Input**: #28 / #30 (`_github_verify.py:482-539`, `_body_reconstruct.py:81`)
- **Class**: CWE-345 / CWE-290 (security-signal spoofing)
- **Severity**: **High**
- **Location**: `vulnhunter-agent/agent/_body_reconstruct.py:72-92`;
  `vulnhunter-agent/agent/verify.py:526-574`; `vulnhunter-agent/agent/verify_post.py:165-186`
- **Gate 0**: Not intended behavior — the whole point of `_body_reconstruct` is to defeat
  body tampering. NAV Gate-0 exemption (security-signal spoofing) applies regardless.
- **Gate 1 (reachable?)**: `reconstruct_original` called at `verify.py:556`; its output is
  used at `verify.py:576` (marker extraction) and `verify.py:1151` → `verify_post.py:168`
  (archival comment). Production, no guard.
- **Gate 2a (attacker-controlled?)**: Yes. The module's own docstring
  (`_body_reconstruct.py:22-28`) concedes GitHub does not capture the creation body as a
  `UserContentEdit`, so the oldest node is the state **after the first edit**. If the
  attacker is the first editor, they author the value the tool labels "the original."
- **Gate 2b (sanitization?)**: None relevant. `list_user_content_edits` applies only CWE-400
  size caps (`_github_verify.py:506-531`). `node["editor"]["login"]` is captured
  (`:532`) and never authorization-checked — the edit's author is irrelevant to whether its
  snapshot is accepted. The `body_tampered` flag is derived from `bool(edits)`
  (`verify.py:526`) — a presence check, not an integrity check.
- **Gate 3 (new capability?)**: Two concrete outcomes. (1) The attacker chooses the marker
  set the whole run keys on (feeds VULN-002). (2) `post_disposition` posts
  `_ARCHIVAL_HEADER + original_body` (`verify_post.py:168-170`) as a comment **under the
  operator's GitHub identity**, asserting "The verification above was performed against the
  **original** body … reproduced below for reference and audit" — i.e., the agent vouches
  for attacker-authored text as the audit-of-record original. Baseline ("can edit an issue")
  does not include emitting operator-attributed audit records.
- **Entry Point**: EP-2
- **Data Flow**: attacker edits issue body → GraphQL `userContentEdits.nodes[].diff`
  `_github_verify.py:499-539` → `verify.py:556-562` → `reconstruct_original`
  `_body_reconstruct.py:75-92` (returns `sorted_edits[0]["diff"]`) → `original_body`
  → `extract_markers` `verify.py:576` **and** → `post_disposition(original_body=…)`
  `verify.py:1151` → `post_comment` `verify_post.py:170` → `_github_verify.py:546-565`
- **Root Cause**: "Oldest observable edit" is treated as equivalent to "creation state," and
  the archival comment presents that value with an unconditional authenticity claim.
- **Exploitability**: High where the attacker is the issue author or has edit rights;
  requires only being the first editor.

### [VULN-004] `Link: rel="next"` pagination URL is followed with the operator's GitHub token attached and no host re-validation
- **Input**: #29 (`_github_verify.py:311, 370`)
- **Class**: CWE-441 (confused deputy) / credential forwarding to an unvalidated host
- **Severity**: **Low**
- **Location**: `vulnhunter-agent/agent/_github_verify.py:329, 380` (`url = next_url`) with
  `_next_link` at `:384-395` and the client at `:591-599`
- **Gate 0**: Following `Link` is intended pagination, but attaching the operator credential
  to a host the code never re-validates is not — the client-level `Authorization: Bearer`
  header (`_github_verify.py:598` via `_headers`, `:115-120`) rides on **every** subsequent
  `client.request` regardless of the URL's host.
- **Gate 1 (reachable?)**: 2 production call sites — `list_comments` (`verify.py:581`) and
  `list_events` (`verify.py:588`).
- **Gate 2a (attacker-controlled?)**: Partially. The header originates from the GitHub host
  named in the operator's issue URL, so control requires a hostile/compromised API host or a
  GHE deployment path — a prerequisite the shared severity rubric maps to Low.
- **Gate 2b (sanitization?)**: `_next_link` (`:384-395`) does bracket extraction only. It
  performs no scheme check, no `api_base(host)`-prefix comparison, and no allow-list. Contrast
  with `resolve_repo_hint` (`verify_resolve.py:89-99`), which *does* host-allow-list — the
  defense exists elsewhere in the partition and is simply absent here.
- **Gate 3 (new capability?)**: The `scan_token` (a GitHub credential with clone + issue-write
  scope) is transmitted to an arbitrary host of the responding server's choosing. Per the
  shared rules, no unverified network/infrastructure control may be credited as mitigation.
- **Entry Point**: EP-2
- **Data Flow**: `resp.headers["link"]` `_github_verify.py:311/370` → `_next_link` `:384-395`
  → `url` `:329/380` → `_request_with_retry` `:209` → `client.request` with `_headers(token)`
  `:598`
- **Exploitability**: Low — requires influence over the GitHub API host's responses.
- **Note**: also readable as SSRF; **CROSS-CLASS (input #29, `_github_verify.py:209`,
  suspected class: NAV primary / INJ-SSRF secondary)**.

### [VULN-005] LLM-authored verdict and comment markdown are posted verbatim under the operator's GitHub identity and drive issue state, from attacker-authored input
- **Input**: #34 (`verify.py:1122-1123`), derived from #33 ← #26
- **Class**: CWE-290 (security-signal spoofing / identity misattribution)
- **Severity**: **High**
- **Location**: `vulnhunter-agent/agent/verify_post.py:55-80, 139-157, 190-199`;
  `vulnhunter-agent/agent/verify.py:1122-1154`
- **Gate 0**: NAV Gate-0 exemption for security-signal spoofing applies: the `verdict` enum is
  a trust decision (`FIXED` → issue stays closed; `NOT_FIXED` → reopen) computed over
  attacker-supplied prose and then published as an operator assertion.
- **Gate 1 (reachable?)**: `post_disposition` called at `verify.py:1144`, guarded only by
  `--no-post` (an operator opt-out, default off). Production.
- **Gate 2a (attacker-controlled?)**: Indirectly but fully — the disposition's `issue_comment`
  is model output whose sole variable input is `comments.md`, built from AP-B comments
  (VULN-001 chain). Per Gate 2a, indirect control through a store/model still counts.
- **Gate 2b (sanitization?)**: The schema check (`verify_runner.py:204-228`) validates shape,
  not content — an explicit sanitizer/sink mismatch under the shared rule. The only content
  control is `_render_verdict_comment` (`verify_post.py:73-80`), which **prepends** a banner
  and concatenates `f"{banner}\n\n{issue_comment_md}"`; the markdown body is unmodified and
  unescaped. The code's own comment at `:69-72` concedes the residual risk. `issue_comment` is
  checked only for non-emptiness (`verify_post.py:139-142`).
- **Gate 3 (new capability?)**: The attacker obtains (a) a comment published under the
  operator's GitHub account with arbitrary markdown below a one-line banner, and (b) control
  of the issue's open/closed state via `reopen_issue` / non-reopen (`verify_post.py:190-199`,
  `_github_verify.py:568-585`) — a state mutation using the operator's `scan_token`. Baseline
  ("can post a comment as themselves") includes neither.
- **Entry Point**: EP-2
- **Data Flow**: attacker comment → `comments.md` (VULN-001) → LLM →
  `verify_disposition.json` `verify_runner.py:165-171` → `session_result.parsed`
  `verify.py:1107` → `entry["verdict"]` / `entry["issue_comment"]` `verify.py:1122-1123`
  → `post_disposition` `verify_post.py:150-157` → `post_comment` `_github_verify.py:546-565`;
  and `verdict` → `_REOPEN_VERDICTS` `verify_post.py:39-41, 190` → `reopen_issue` `:192`
- **Root Cause**: Model output derived from untrusted input is treated as a server-owned
  assertion at the point of publication; the attribution banner mitigates *framing* but not
  *authorship* or *state change*.
- **Exploitability**: High — same one-comment precondition as VULN-001.

---

## Absent-input analysis (per shared §"Absent-input analysis")

Checked each input that gates a security-critical block for fail-open behavior:

- **`userContentEdits` absent** (`verify.py:526`, `bool(edits)`): falls through to
  `original_body = issue.body` (`:574`) — markers read from the *current* (possibly edited)
  body with no tamper signal and no archival comment. This is the boolean-gate trap: the flag
  is a presence check, and the value is consumed either way. Not an independent bypass
  (VULN-002/003 already cover both branches), but it means "no edit history returned" is
  indistinguishable from "never edited."
- **`allowed_clone_hosts` / `token_path_prefixes` absent**: `resolve_repo_hint` falls back to
  `(host,)` only (`verify.py:909`) and `authorized_token_path_prefixes` returns `()`
  (`verify_resolve.py:113-122`), which `_url.py:116-119` treats as *deny all token
  attachment*. **Fails closed — correct.**
- **`repo_aliases` absent**: `aliases.get(cleaned)` → `None` → hint recorded as ignored
  (`verify.py:1001-1009`). Fails closed.
- **`--commit` absent**: clones default-branch HEAD (`verify_resolve.py:179-194`) rather than
  the commit the fix landed on. A freshness weakening, not an auth bypass; the verifier's own
  evidence rules govern. Not recorded as a candidate.
- **Close events absent**: `_latest_close_timestamp` falls back to `issue.closed_at`
  (`verify_extract.py:181-191`); if both are empty, `close_ts is None` and **every** comment
  in the thread is included in the narrative (`verify_extract.py:218-219`), widening
  VULN-001's window to pre-close comments. Folded into VULN-001 rather than reported
  separately (same fix surface).
- **Pre-flight LLM failure**: `extract_cross_repo_references` returns `[]`
  (`verify_refs.py:154-160`) and the run proceeds with no additional repos. Fails closed.

No independent Conditional-Validation-Bypass candidate survived: every security-gating
presence check in this partition either fails closed or is already the subject of a candidate
above.

## Mandatory post-trace audit: authorization-helper coverage

Grepped `vulnhunter-agent/agent/` for `Can*`, `Has*Permission`, `check*Access`, `require*Role`,
`authorize*`. **Zero authorization helpers exist in the codebase**, so the "siblings do, this
one doesn't" structural comparison yields no additional finding — there is no sibling handler
invoking an authorization check that `run_verify` omits. The absence of any actor-authorization
concept in the verify flow is reported as VULN-001 (GitHub-actor layer) rather than as a
separate CWE-306 entry, since the process-level entry point is a local CLI with an all-NONE
threat model and the operator is the legitimate principal there.

## Cross-class referrals

- **CROSS-CLASS (input #32, `verify.py:901-913` → `verify_resolve.py:146-159` →
  `verify_runner.py:148-151`, suspected class: INJ)** — attacker-influenced `repo_hint`
  selects a repo whose contents are handed to the verifier LLM as an "additional root."
  Host allow-listing and token scoping hold (NAV-clean); the residual concern is untrusted
  content entering the model context.
- **CROSS-CLASS (input #29, `_github_verify.py:209`, suspected class: INJ/SSRF)** — secondary
  reading of VULN-004.
