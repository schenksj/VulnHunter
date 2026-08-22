# Partition SG-4 — NAV class-group trace results

**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security-signal spoofing, mass assignment, parameter
pollution.
**Scope:** `--mode=verify` (`__main__.py:1297`), 35 assigned inputs.
**Repo root:** `/Users/schenksj/tmp/x/vulnhunter` (read-only static analysis).

Threat model context (Phase 1, G2): app-layer auth `NONE`, caller identity binding
`NONE`, per-resource authorization `NONE`. Attacker baseline for G2 = *"open, edit,
or comment on an issue in a repo they can already file issues on."* Per the shared
rules, the all-NONE baseline routes this partition through the **Missing Auth
Assessment** and makes CWE-306/639 findings Gate-3-exempt.

---

## Disposition table

| # | Input | Disposition |
|---|---|---|
| AC-15 | `--commit` | SAFE — operator-supplied; hex-SHA gated `clone.py:203-207` |
| AC-16 | `--scratch-dir` | SAFE — operator-supplied; containment-checked `verify.py:750-761` |
| AC-17 | `--no-post` | SAFE — suppresses an outbound post, not a security check |
| AC-18 | `--no-reopen` | SAFE — see CVB analysis below (operator-only, fails toward no-mutation) |
| AC-43 | GitHub issue object | **CANDIDATE** VULN-N01, VULN-N02 |
| AC-44 | Issue comment (`body`,`user.login`) | **CANDIDATE** VULN-N03 |
| AC-45 | Issue events (`event`,`actor.login`,`created_at`) | SAFE (NAV) — server-set fields; used only for close-timestamp ordering `verify_extract.py:181-191` |
| AC-46 | `Link` header → next request URL | **CANDIDATE** VULN-N06 |
| AC-47 | GraphQL `userContentEdits` nodes | **CANDIDATE** VULN-N02 |
| AC-48 | GraphQL `errors[]` → exception text | CROSS-CLASS (LOG) `_github_verify.py:483-486` |
| AC-49 | `resp.text[:500]` → exception text | CROSS-CLASS (LOG) `_github_verify.py:232-234` |
| AC-50 | new-comment `html_url` | SAFE — returned and printed only (`verify.py:1183`) |
| AP-19 | LLM `requested_sources[]` | SAFE (NAV) — see VULN-N06 note; confused-deputy guard verified below |
| AP-20 | LLM `repo_hint` → clone URL | SAFE (NAV) / CROSS-CLASS (INJ) — see analysis |
| AP-21 | LLM `claim_excerpt` | SAFE — logged/never a NAV sink (`verify.py:889-893`) |
| AP-22 | LLM `reason` | SAFE — defaulted string, never reaches a sink |
| AP-23 | disposition payload | SAFE — Draft-2020-12 validated `verify_runner.py:180-232` |
| AP-24 | `finding_id` | SAFE — `^VULN-\d{3}$`, set-equality checked `verify.py:1085-1101` |
| AP-25 | `verdict` | **CANDIDATE** VULN-N04 (drives reopen state machine) |
| AP-26 | `issue_comment` | **CANDIDATE** VULN-N04 |
| AP-27 | `rationale` | SAFE (NAV) — audit evidence text only `verify.py:695-712` |
| AP-43 | Issue `body` (REST) | **CANDIDATE** VULN-N01 |
| AP-44 | `userContentEdits[].diff` → `original_body` | **CANDIDATE** VULN-N02, VULN-N05 |
| AP-45 | `editedAt` | SAFE (NAV) — sort key only `_body_reconstruct.py:75` |
| AP-46 | `editor` | SAFE (NAV) — logged only `verify.py:527-534` |
| AP-47 | `vulnfix-key` marker | **CANDIDATE** VULN-N07 (extracted, never verified) |
| AP-48 | `vulnhunt-finding-id` marker | **CANDIDATE** VULN-N07 |
| AP-49 | `vulnhunt-results-dir` marker | **CANDIDATE** VULN-N01; CROSS-CLASS (INJ, CWE-22 — guarded) |
| AP-50 | comment `body` | **CANDIDATE** VULN-N03 |
| AP-51 | comment `author` | **CANDIDATE** VULN-N03 |
| AP-52 | comment `created_at` | SAFE — server-set; see CVB analysis |
| AP-53 | event `event`/`created_at` | SAFE — server-set |
| AP-54 | issue `state` | SAFE — fails closed (`verify.py:475-486`: non-`closed` is skipped) |
| AP-55 | issue `closed_at` | SAFE — fallback close timestamp only |
| AP-56 | issue URL → owner/repo/number | **CANDIDATE** VULN-N08 (host never pinned); operator-controlled, see Gate 2a |

---

## Candidates

### [VULN-N01] Issue-body markers consumed with no authorship or authenticity binding
- **Input**: AC-43 / AP-43 / AP-49 — GitHub issue `body` and the `vulnhunt-results-dir` marker
- **Class**: CWE-345 (insufficient verification of data authenticity) / CWE-306
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/verify.py:566-576`; `verify_extract.py:109-145`; `verify_resolve.py:201-255`
- **Gate 0**: Not intended behavior. The verify path's *purpose* is to adjudicate a
  finding the scanner itself filed. Consuming markers from an arbitrary author is a
  missing authenticity check, not a feature. Gate 0 does not apply to a security
  check that is simply absent.
- **Gate 1 (reachable?)**: `run_verify` → `_fetch_all_issues` → `extract_markers` is
  the only marker path and is invoked from `__main__._amain_verify` (`__main__.py:1089,1297`).
  Production-reachable; no dev-only guard.
- **Gate 2a (attacker-controlled?)**: Yes. Per the Phase 1 attacker profile for G2,
  any GitHub user who can open an issue in the repo authors the entire body. The
  three markers are matched anywhere in that body (`verify_extract.py:117-119`).
- **Gate 2b (sanitization?)**: Format validation only —
  `_RE_VULNFIX_KEY` (16 hex), `_RE_FINDING_ID` (`VULN-\d{3}`), `_RE_RESULTS_DIR`
  (`*_VULNHUNT_RESULTS_*` + `..`/`/`/`\` rejection at `:136-140`). Per the shared
  rules, format validation is **not** an authorization control. There is no check
  that the issue was authored by the agent's own GitHub identity, no
  `author_association` check, and no signature over the marker block. `verify_resolve.py:218-232`
  *documents* the gap as accepted risk (VULN-005/VULN-006) — documentation is not a
  cited guard.
- **Gate 3 (new capability?)**: Yes, and Gate-3-exempt under the all-NONE rule. The
  Phase 1 baseline explicitly excludes "choosing which report directory is staged"
  and "causing the agent to post content under its own identity." The attacker gains
  both: `records[0].markers.results_dir` selects the staged report (`verify.py:325`),
  which becomes the ground truth the verifier reasons over, and the run terminates in
  agent-identity comments plus issue reopen/close state changes (`verify_post.py:150-210`).
- **Entry Point**: `python -m agent --mode=verify <issue-url>...`
- **Data Flow**: issue body (`_github_verify.py:259`) → `_FetchedRecord.original_body`
  (`verify.py:576`) → `extract_markers` (`verify_extract.py:109-145`) → `markers.results_dir`
  → `stage_report` (`verify.py:324-328`) → `download_named_report` (`issues_remote_report.py:204-262`)
  → report handed to the verify skill (`verify.py:823-833`).
- **Root Cause**: The verify orchestrator treats the issue body as trusted scanner
  output because the scanner normally wrote it, but never verifies that provenance.
- **Exploitability**: Practical wherever the operator (or a scheduler) feeds
  `--mode=verify` an issue URL that is not provably bot-authored. **Partial bound
  worth citing:** `issues_remote_report.py:212-214` scopes the sparse checkout to
  `<owner>/<repo>` derived from the issue URL, so the chosen report must already be
  published under that repo's namespace — this limits report selection to that repo's
  scan history rather than any repo's.

### [VULN-N02] Body-tamper "reconstruction" is not an authenticity control, yet the agent publicly asserts it is
- **Input**: AC-43 / AC-47 / AP-44 — issue body plus `userContentEdits[].diff`
- **Class**: CWE-290 (spoofing by falsified security signal) / CWE-345
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/_body_reconstruct.py:72-92`; `verify.py:497-576`; `verify_post.py:44-52,167-170`
- **Gate 0**: Exempt. This is a security control (use the untampered body) that fails
  open, plus an outbound assertion about that control's result — squarely inside the
  NAV Gate-0 exemption for security-signal spoofing.
- **Gate 1 (reachable?)**: `reconstruct_original` has exactly one production caller,
  `verify.py:556-562`, on every closed issue whose GraphQL edit list is non-empty.
- **Gate 2a (attacker-controlled?)**: Yes. Whoever can edit the issue body authors
  every `UserContentEdit.diff` snapshot the API returns.
- **Gate 2b (sanitization?)**: None. `reconstruct_original` sorts edits by `editedAt`
  and returns `sorted_edits[0]["diff"]` verbatim (`_body_reconstruct.py:75-92`). By the
  module's own documented semantics (`:6-11`, `:57-60`) `diff` is the **after-state
  snapshot of that edit** — so when the first edit *is* the tamper, the returned
  "original" is already the attacker's text. The module docstring at `:23-28`
  acknowledges GitHub never captures the creation body, i.e. the control cannot
  return the true original by construction. Markers are then extracted from that
  reconstructed text (`verify.py:566-576`).
- **Gate 3 (new capability?)**: Yes. `body_tampered=True` propagates to
  `post_disposition` (`verify.py:1136-1146`) which posts `_ARCHIVAL_HEADER`
  (`verify_post.py:44-52`) stating verification "was performed against the **original**
  body (reconstructed from GitHub's edit history), not the current text." The attacker
  obtains a bot-signed assertion that a tampered body is the authentic original —
  an outcome unavailable through any other path in the baseline.
- **Entry Point**: `--mode=verify`
- **Data Flow**: `userContentEdits.nodes[].diff` (`_github_verify.py:499-539`) →
  `edits` (`verify.py:542-548`) → `reconstruct_original` (`_body_reconstruct.py:80-92`)
  → `original_body` → `extract_markers` (`verify.py:566-576`) **and** →
  `post_disposition(original_body=...)` (`verify.py:1143`) → archival comment
  (`verify_post.py:167-170`).
- **Root Cause**: The design assumed `userContentEdits[].diff` yields the pre-edit
  original; the implementation notes it is the post-edit snapshot, so the "original
  body" is attacker-authored while downstream code and the posted comment both treat
  it as authoritative.
- **Exploitability**: Requires the ability to edit the issue body (author or
  triage/write on the repo) — a strictly smaller set than "any commenter," which is
  why this is High rather than High+.

### [VULN-N03] No author authorization on issue comments feeding the verdict narrative
- **Input**: AC-44 / AP-50 / AP-51 — comment `body` and `user.login`
- **Class**: CWE-290 (identity spoofing) / CWE-862 (missing authorization)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/verify_extract.py:194-237,243-326`; `verify.py:913-940`
- **Gate 0**: Exempt (NAV identity-spoofing exemption). Consuming *developer* narrative
  is the feature; consuming *anyone's* narrative as the developer's is the defect.
- **Gate 1 (reachable?)**: `build_narrative` → `write_comments_file` runs on every
  verify session (`verify.py:336-339,808-812`); `_build_preflight_text` runs on every
  session with comments (`verify.py:874-880`).
- **Gate 2a (attacker-controlled?)**: Yes — any GitHub user who can comment on the
  issue (Phase 1, G2 attacker profile).
- **Gate 2b (sanitization?)**: The only processing is `_neutralize_markers`
  (`verify_extract.py:58-70`), which rewrites the literal string `vulnhunt-fix-verify`,
  and `_neutralize_preflight_body` (`verify.py:948-953`), which rewrites the
  `----- BEGIN/END COMMENTS -----` boundaries. Both are **marker-integrity** defenses;
  neither is an authorization control. Grepping the entire verify path for
  `author_association`, `collaborator`, `OWNER`, or `MEMBER` returns **zero** hits —
  no code anywhere restricts which principals' comments enter the narrative.
- **Gate 3 (new capability?)**: Yes, Gate-3-exempt under all-NONE. The comment block
  is rendered under the header "This file collects the closure narrative from each
  GitHub issue… Each section below is one issue's fix story" with per-comment
  attribution `### Comment from @<login>` (`verify_extract.py:230-232,264-272`) and fed
  to the verify model. An unprivileged third party thereby steers the FIXED/NOT_FIXED
  verdict and, through it, whether a real vulnerability's issue stays closed
  (`verify_post.py:39-41,190-199`). The BEGIN/END UNTRUSTED wrapper and the skeptical
  prose at `verify_extract.py:278-288` are prompt-level mitigations in a model prompt,
  not an enforced control.
- **Entry Point**: `--mode=verify`
- **Data Flow**: `list_comments` (`_github_verify.py:298-308`) → `_FetchedRecord.comments`
  → `build_narrative` (`verify_extract.py:216-232`) → `comments.md`
  (`verify_extract.py:329-340`) → kickoff prompt (`verify_runner.py:145`) → model verdict
  → `_post_dispositions` → reopen/leave-closed (`verify_post.py:188-199`).
  Second path: same comments → `_build_preflight_text` (`verify.py:930-940`) → Haiku
  extractor (`verify_refs.py:132-161`) → `repo_hint` → clone.
- **Root Cause**: Comment authorship is rendered as attribution but never used as an
  authorization input.
- **Exploitability**: Single unauthenticated comment on a public repo's issue, no
  interaction required beyond the operator running verify.

### [VULN-N04] Model-authored `verdict` and `issue_comment` posted under the agent's GitHub identity
- **Input**: AP-25 / AP-26
- **Class**: CWE-290 (attribution spoofing / confused deputy)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/verify_post.py:55-80,139-157,188-199`; `verify.py:1122-1146`
- **Gate 0**: Exempt — the agent adding its own trust-bearing assertion (a bot-signed
  verdict) on behalf of content it does not control is the NAV security-signal case.
- **Gate 1 (reachable?)**: `post_disposition` is called from `verify.py:1136-1146` on
  every non-`--no-post` run.
- **Gate 2a (attacker-controlled?)**: Second-order but real. Per the partition trust key,
  model output inherits the taint of the unauth text it read; the model's only
  narrative input is the attacker-authorable comments file (VULN-N03).
- **Gate 2b (sanitization?)**: `verify_disposition.schema.json` constrains `verdict` to
  a 5-value enum and `issue_comment` to `minLength: 1` — i.e. **arbitrary markdown of
  arbitrary length** is accepted and posted verbatim (`verify_post.py:150-157`). The
  server-owned banner at `verify_post.py:73-79` frames the narrative but does not
  constrain its content, and `verify_post.py:69-72` records the residual risk itself.
- **Gate 3 (new capability?)**: Yes. Phase 1's G2 baseline explicitly excludes "causing
  the agent to post content under its own identity" and "suppressing a finding." The
  attacker gains bot-signed comment text plus control of the reopen decision
  (`_REOPEN_VERDICTS`, `verify_post.py:39-41`) — a FIXED verdict leaves a live
  vulnerability's issue closed.
- **Entry Point**: `--mode=verify`
- **Data Flow**: attacker comment → `comments.md` → verify skill → `verify_disposition.json`
  → `classify_output` (`verify_runner.py:155-180`) → `_post_dispositions` (`verify.py:1122-1146`)
  → `post_comment` / `reopen_issue` (`_github_verify.py:546-585`).
- **Root Cause**: The disposition schema authorizes the *shape* of model output but
  nothing authorizes its *content* before it is published under the agent's identity.
- **Exploitability**: Requires winning the model's judgment; the banner limits how
  authoritative the prose reads but not what it says.

### [VULN-N05] Archival comment republishes attacker-authored body text with no attribution banner
- **Input**: AP-44 — `original_body`
- **Class**: CWE-290
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/verify_post.py:165-186`
- **Gate 0**: Exempt (security-signal / identity). Separate finding from VULN-N04:
  fixing the verdict-comment banner would not fix this sink — it is a different call
  site with no banner at all.
- **Gate 1 (reachable?)**: Reached whenever `body_tampered` is true (`verify.py:1143`).
- **Gate 2a**: Yes — `original_body` is the oldest edit snapshot, attacker-authored
  (see VULN-N02).
- **Gate 2b**: None. `archival_body = _ARCHIVAL_HEADER + original_body`
  (`verify_post.py:168`) — verbatim concatenation, no length bound, no framing of the
  appended region as untrusted (contrast `_render_verdict_comment`, which does frame).
- **Gate 3**: The attacker gets arbitrary content posted by the bot, prefixed by a
  header asserting it is the authentic original — see VULN-N02's Gate 3.
- **Data Flow**: `userContentEdits[].diff` → `original_body` (`verify.py:556-576`) →
  `post_disposition(original_body=...)` (`verify.py:1143`) → `post_comment`
  (`verify_post.py:170`).
- **Root Cause**: The banner defense added for the verdict comment was not applied to
  the second posting path.

### [VULN-N06] `Link: rel="next"` URL is followed verbatim by a client carrying the operator's bearer token
- **Input**: AC-46
- **Class**: CWE-441 (confused deputy) / CWE-522 (credential exposure)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/_github_verify.py:311-312,329,370-371,380,384-395,194-234,591-599`
- **Gate 0**: Exempt — the agent attaches trust-sensitive metadata of its own (the
  `Authorization` header) to a destination it did not choose.
- **Gate 1 (reachable?)**: Two production call sites — `list_comments` and
  `list_events`, both driven from `_fetch_all_issues` (`verify.py:578-586`).
- **Gate 2a (attacker-controlled?)**: Partially. `_next_link` parses a response header
  from whatever host `api_base(host)` resolved to; that host comes from the operator's
  issue URL and is never pinned (see VULN-N08). Against `api.github.com` the header is
  GitHub-controlled, so this is Low rather than High.
- **Gate 2b (sanitization?)**: None. `_next_link` returns the substring between `<`
  and `>` (`:393-394`) with **no scheme check, no host check, and no comparison against
  the request's own host**, and `_request_with_retry` issues it on the same
  `AsyncClient` whose default headers include `Authorization: Bearer <scan_token>`
  (`make_client`, `:591-599`). Contrast `_url.inject_token:114-119`, which *does*
  host-pin token attachment for clone URLs — the pattern exists in the codebase but is
  not applied here.
- **Gate 3 (new capability?)**: The Phase 1 baseline states the operator's token "does
  **not** have any capability on *other* hosts." A `Link` header naming a different
  host sends that token there. Note `httpx` does not follow redirects by default, so
  the `Link` header is the only such vector in this module.
- **Data Flow**: `resp.headers["link"]` (`:311,370`) → `_next_link` (`:384-395`) →
  `url` (`:329,380`) → `client.request(...)` with token headers (`:209`).
- **Root Cause**: Pagination trusts a server-supplied absolute URL as an authorization
  scope for the credential the client already holds.

### [VULN-N07] `vulnfix-key` and `finding-id` are required, parsed, then never verified
- **Input**: AP-47 / AP-48
- **Class**: CWE-345 / CWE-862 (defined binding value not checked)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/verify_extract.py:102-145`; `verify.py:222,325,337,340,628,776,1104`
- **Gate 0**: Exempt — this is the absence of an authorization/binding check, not a feature.
- **Gate 1 (reachable?)**: `ExtractedMarkers.vulnfix_key` is populated on every run
  (`verify_extract.py:142`). Grepping every `markers.` access in `verify.py`,
  `verify_post.py`, and `verify_runner.py` yields only `results_dir` and `finding_id` —
  **`vulnfix_key` has zero consumers after extraction**.
- **Gate 2a (attacker-controlled?)**: Yes — both markers come from the issue body.
- **Gate 2b (sanitization?)**: Regex shape only. `vulnfix_key` is the scanner's content
  hash over `(location, cwe, root_cause)` (`issues_extract.py:115,178`) and is exactly
  the value that could bind an issue to a specific published finding — but it is never
  compared against the staged report. Likewise `finding_id` is only checked for
  set-equality against the model's own output (`verify.py:1085-1101`), never against
  the report's finding list.
- **Gate 3 (new capability?)**: The one available integrity binding between the issue
  and the report goes unused, so nothing detects the VULN-N01 substitution. Emitted as
  an independent finding per the class file's "defined authorization helpers not
  invoked" rule — it is not subsumed by VULN-N01 (fixing marker provenance would not
  by itself make the key checked, and vice versa).
- **Root Cause**: The marker contract defines an idempotency/binding key that the
  consumer parses for well-formedness and then discards.

### [VULN-N08] Issue-URL host is never pinned to `config.github.host`, and the target-repo clone attaches the token with no path scoping
- **Input**: AP-56
- **Class**: CWE-441 (confused deputy) / CWE-522
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/verify.py:180-190,305-315,646-650`; `_url.py:96-97,104-119`
- **Gate 0**: Exempt — trust-sensitive credential attachment decided by unpinned input.
- **Gate 1 (reachable?)**: `host` from `ghv.issue_host` flows into every REST/GraphQL
  call (`verify.py:190` → `api_base`) and into `clone_target_repo(github_host=host)`
  (`verify.py:313`). Production path, no guard.
- **Gate 2a (attacker-controlled?)**: **No** under this threat model — issue URLs are
  CLI positionals, and Phase 1 lists CLI flags under "attacker does NOT control."
  Recorded as a Low candidate rather than eliminated because it is the enabling
  condition for VULN-N06 and because the codebase pins hosts everywhere else
  (`issues_remote_report.py:108,212` both pass `config.github.host`; `verify.py:305-315`
  does not).
- **Gate 2b (sanitization?)**: `parse_issue_url` validates only scheme ∈ {http, https}
  and path shape (`_github_verify.py:147-182`); `issue_host` returns any hostname
  (`:185-191`). The set `{hosts}` is checked for *self-consistency* across URLs
  (`verify.py:181-190`), never against configuration. `clone_target_repo` calls
  `shallow_clone`/`clone_at_commit` **without** `allowed_token_path_prefixes`
  (`verify_resolve.py:178-194`), so `inject_token` takes the `None` branch —
  "attach on host match, no path restriction" (`_url.py:96-97,116-119`). Contrast
  `clone_additional_repo` (`verify_resolve.py:125-159`), which *does* pass prefixes.
- **Gate 3 (new capability?)**: With a mistyped or hostile host the scan token is sent
  in `Authorization` headers and injected into a clone URL for a host it was not minted
  for. Bounded by Gate 2a, hence Low.
- **Root Cause**: `--mode=verify` derives its GitHub host from the target identifier
  rather than from configuration, and exempts the target-repo clone from the
  path-scoping guard applied to every other attacker-influenceable clone.

---

## Absent-input analysis (mandatory)

Each input that gates a security-relevant block, evaluated for fail-open behavior when
omitted:

- **`state` / `closed_at` absent** — `verify.py:475-486` requires `state == "closed"`
  before any processing; a missing field yields `""` and the issue is **skipped**.
  Fails closed. SAFE.
- **`userContentEdits` empty** — `body_tampered = bool(edits)` (`verify.py:549`) and
  `reconstruct_original` returns `current_body` unchanged (`_body_reconstruct.py:72-73`).
  This is the *no-tamper* path and is correct; the tampered path is VULN-N02. Note the
  attacker cannot suppress their own edit history via the API, so this is not an
  independent bypass.
- **`created_at` absent on a comment** — `build_narrative` (`verify_extract.py:216-220`):
  `if close_ts is not None and comment_ts is not None and comment_ts < close_ts: continue`.
  A comment with an unparseable timestamp is **included** regardless of the close
  window; the code documents this as deliberate over-inclusion (`:219-220`). Fail-open,
  but `created_at` is server-set and not attacker-forgeable → **SAFE** at Gate 2a.
  Recorded here because it would become exploitable if comment timestamps ever became
  client-supplied.
- **Close events absent** — `_latest_close_timestamp` returns `""` →
  `_parse_iso("")` → `None` → the post-close filter is skipped entirely and **every**
  comment enters the narrative. Fail-open, but the post-close filter is a relevance
  filter (design §9.2), not a security control, and its bypass only widens VULN-N03's
  existing surface. **SAFE** as an independent finding.
- **`verdict` unknown/absent in a disposition row** — schema `required` includes
  `verdict` with an enum, so absence is caught at `verify_runner.py:213-232` (run aborts,
  no GitHub mutation). Downstream `_map_verify_verdict` (`verify.py:730-748`) and
  `_REOPEN_VERDICTS` (`verify_post.py:39-41`) both default to *no state transition* —
  fail-closed with respect to mutation. SAFE.
- **`--no-reopen` / `--no-post`** — operator-only; both suppress outbound mutations
  (fail toward inaction, never toward skipping a check). SAFE.

**No Conditional Validation Bypass candidate found.** No security-critical block in
this partition is gated on the mere *presence* of an attacker-suppressible input.

## Authentication branch enumeration

`--mode=verify` has a single credential path: `get_github_token("scan", config)`
(`verify.py:172-179`), which fails closed with `_EXIT_AUTH_FAILURE` when empty. No
multi-branch authentication exists on this entry point. The report download uses a
second role token, `get_github_token("reports", config)`
(`issues_remote_report.py:196-202`), also fail-closed. No weaker-credential branch.

## MANDATORY post-trace audit: authorization helper coverage

Grep across the verify path for authorization-helper shapes (`Can*`, `Has*Permission`,
`check*Access`, `require*Role`, `authorize*`, `author_association`, `collaborator`)
returns **no helper definitions and no invocations**. There is therefore no sibling
handler asymmetry to report — the module has **no authorization layer at all**, which
is the Missing Auth Assessment result recorded as VULN-N01/N03/N07 rather than as a
separate per-handler gap. The single authorization-shaped helper that does exist,
`authorized_token_path_prefixes` (`verify_resolve.py:103-122`), *is* invoked — but only
for additional-repo clones (`verify.py:899-901`), not for the target-repo clone
(VULN-N08).

## Missing Auth Assessment (all-NONE threat model)

`--mode=verify` **mutates resources scoped to distinct principals** — it comments on
and reopens/leaves-closed GitHub issues owned by the repo, driven by content authored
by third parties (VULN-N01, N03, N04). It is not self-service initiation: the caller
(operator) is not the subject (issue author / repo maintainers). It is not a
health/status endpoint. Result: **CANDIDATE**, already captured as VULN-N01
(cross-principal state change, High).

## Confused-deputy verification (negative result, recorded per §Outgoing Credential Analysis)

`clone_additional_repo` was evaluated and found **adequately guarded** — recorded so
the analysis is not re-derived:
- Host allow-list: `resolve_repo_hint` (`verify_resolve.py:89-99`) resolves a URL-shaped
  hint only when its host is in `allowed_hosts`, assembled as
  `(host, *config.verify.allowed_clone_hosts)` (`verify.py:897`), default empty
  (`config.py:277`). Non-URL hints resolve only through operator-authored aliases.
- Token scoping: `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) derives
  prefixes from operator aliases, and `_url._path_is_authorized` (`_url.py:63-77`)
  normalizes and prefix-matches on `owner`/`owner/repo` boundaries (`candidate == prefix
  or candidate.startswith(prefix + "/")` — no partial-segment match). An empty tuple
  denies all attachment (`_url.py:98-102,116-119`).
- Directory containment: `_sanitize_clone_subdir` (`verify.py:1030-1058`) strips `.`,
  rejects dot/underscore-only names, and falls back to a SHA-256 prefix.
Result: **SAFE (NAV)** for AP-19/AP-20 under the confused-deputy and IDOR gates. The
residual concern — a same-host attacker-named public repo being cloned (tokenless) and
read by the verifier — is prompt-injection surface, recorded as CROSS-CLASS below.

## Resource ID Gate results

- `markers.results_dir` (AP-49) — no ownership check binding it to the caller;
  **CANDIDATE VULN-N01**. Partial bound: sparse path scoped to the issue's
  `owner/repo` (`issues_remote_report.py:212-214`).
- `markers.finding_id` (AP-48) — never checked against the staged report;
  **CANDIDATE VULN-N07**.
- `ref.owner` / `ref.repo` / `ref.number` (AP-56) — evaluated **independently** per
  gate (c). All three derive from the operator's own CLI argument and select resources
  the operator's token is already scoped to; per Gate 2a there is no cross-principal
  IDOR. Recorded **SAFE (NAV)**; the residual host-pinning issue on the same input is
  VULN-N08. Note for the fix author: `parse_issue_url` does not reject `..` as an
  `owner` segment (`_github_verify.py:169-182`), and `owner` flows into
  `sparse_path` → `workdir / sparse_path` (`issues_remote_report.py:212,232-233`); not
  attacker-controlled today, so not a candidate, but the guard is thin.

## Request Body Gate

**Not applicable.** This partition has no HTTP request-body / DTO deserialization
surface — the entry point is a CLI, and the only structured inbound documents are
(a) GitHub API responses, mapped field-by-field into frozen dataclasses with explicit
`str()`/`int()` coercion and no catch-all forwarding (`_github_verify.py:254-262,
298-308,360-367,532-539`), and (b) `verify_disposition.json`, validated with
`additionalProperties: false` at every level of `verify_disposition.schema.json` and
read field-by-field at `verify.py:678-690,1122-1128`. No unfiltered mapper exists, so
there is no CWE-915 mass-assignment or parameter-pollution candidate in SG-4.

## CSRF

**Not applicable** — no HTTP server, no browser-originated state change, no cookie or
ambient-credential session in this partition.

---

## Cross-class referrals

- **CROSS-CLASS (AP-49, `verify_extract.py:88-95,133-140` → `issues_remote_report.py:250-254`,
  `verify.py:750-761`, suspected INJ/CWE-22)** — `results_dir` reaches an `rglob`
  pattern, a `shutil.copytree` destination, and a scratch-dir join. Guards observed and
  verified: character class excludes `/` and `\`, explicit `..` rejection at
  `verify_extract.py:136-140`, and `_contained_run_dir` containment assertion at
  `verify.py:750-761`. Referred for INJ confirmation, not flagged by NAV.
- **CROSS-CLASS (AP-20, `verify_resolve.py:89-100` → `clone.py:98-121,240-262`,
  suspected INJ/CWE-88 + CWE-918)** — model-derived `repo_hint` becomes a git argv
  element. Guards observed: host allow-list, `_reject_option_like`, and a `--`
  end-of-options separator on both `clone` and `fetch`.
- **CROSS-CLASS (AP-50/AC-44, `verify.py:874-893`, `verify_extract.py:243-326`,
  suspected INJ — LLM prompt injection)** — attacker comment text reaches two model
  prompts. Boundary-token neutralization exists (`verify.py:945-953`,
  `verify_extract.py:58-70`) but is a marker-integrity defense, not a content defense.
  NAV captured only the *authorization* half (VULN-N03); the injection half belongs to INJ.
- **CROSS-CLASS (AC-48/AC-49, `_github_verify.py:232-234,483-486,492-495`,
  suspected LOG/CWE-209+CWE-117)** — attacker-influenceable `resp.text[:500]`, GraphQL
  `errors[]`, and the full `data!r` payload are interpolated into exception messages
  that reach logs.
- **CROSS-CLASS (AC-44/AC-45, `_github_verify.py:38-42,313-328,372-379`,
  suspected LOG/CWE-400)** — the pagination caps are correct as resource bounds, but
  their *eviction* behavior is security-relevant in a way NAV cannot adjudicate: an
  attacker who posts >2000 comments pushes the genuine developer narrative out of the
  fetched window (`break` at `:320,328,379`), silently changing what the verdict is
  based on. Referred for LOG severity assessment.

---

## Summary

- **CANDIDATE**: 8 (VULN-N01 … VULN-N08) — 3 High, 3 Medium, 2 Low
- **SAFE**: 20
- **CROSS-CLASS**: 5 referrals (3 INJ, 2 LOG)
- **DESIGN-INTENT**: 0
- **NO-MATCH**: 0

Dominant root cause across VULN-N01/N02/N03/N07: `--mode=verify` treats *the GitHub
issue thread* as trusted scanner output, but every field it reads — body, markers, edit
history, comments — is authored by parties the code never authenticates, and the one
value that could bind the thread to a real published finding (`vulnfix_key`) is parsed
and discarded.
