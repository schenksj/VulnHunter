# Partition SG-4 — LOG trace results (`--mode=verify`)

Class group: race conditions, cache/state isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow.
Repo root: `/Users/schenksj/tmp/x/vulnhunter` (canonical source =
`vulnhunter-agent/agent/`; `.vulnhunter-fix/worktrees/*` copies ignored).
Scan mode: READ-ONLY static analysis.

## Summary

| Disposition | Count |
|---|---|
| CANDIDATE | 3 |
| SAFE | 24 |
| CROSS-CLASS | 5 |
| DESIGN-INTENT | 2 |
| NO-MATCH | 1 |

Prototype pollution: **N/A** (Python-only partition). Integer overflow: **N/A**
(CPython arbitrary-precision ints; no allocation-size arithmetic on
attacker values in scope). Crypto: no weak algorithm, no insecure RNG, no
disabled TLS — `resolve_verify` (`auth.py:53-58`) returns `True` or a CA-bundle
path and is never able to return `False`; `make_client`
(`_github_verify.py:589-598`) is called once, with that value
(`verify.py:196-197`). `_compute_vulnfix_key` (`issues_extract.py:115-121`) is
SHA-256 with a `|` delimiter and is an idempotency marker, not a secret.

---

## CANDIDATES

### [VULN-L1] Issue-body tamper "reconstruction" is a no-op — a single edit fully controls the verify markers
- **Input**: AC-43 (issue `body`), AC-47 (`userContentEdits[].diff`), AP-43..AP-46
  (`original_body` snapshot), AP-48 (`vulnhunt-finding-id`), AP-49 (`vulnhunt-results-dir`)
- **Class**: CWE-345 Insufficient Verification of Data Authenticity, realized as a
  broken-logic flaw (LOG: security check that does not check)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/_body_reconstruct.py:72-92`
  (sink), reached from `vulnhunter-agent/agent/verify.py:556-574`
- **Gate 0 (intended behavior?)**: Does NOT apply. This code exists *only* as an
  anti-tampering control — `verify_extract.py:8-10` states "We never trust markers
  extracted from a tampered body." Gate 0 is expressly inapplicable to a security
  check being skipped/neutered.
- **Gate 1 (reachable?)**: `reconstruct_original` has exactly one production call
  site, `verify.py:556`, inside `_fetch_all_issues`, on the `--mode=verify` path
  (`__main__.py:1297`). Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes. `edits[i]["diff"]` is the GraphQL
  `userContentEdits` node fetched at `_github_verify.py:482-539` — per the module's
  own docstring (`_body_reconstruct.py:5-11`) `diff` is the **raw body snapshot at
  that edit's after-state**, i.e. text the editor typed. Trust level **unauth** per
  the partition threat model (G2).
- **Gate 2b (sanitization?)**: None that bears on authenticity. `extract_markers`
  (`verify_extract.py:109-145`) only shape-validates: 16-hex key, `VULN-\d{3}`,
  and a `_VULNHUNT_RESULTS_` basename with `..`/`/`/`\` rejected
  (`:88-95,134-140`). Shape validation is not authenticity — the attacker supplies
  well-formed values. The companion `vulnfix-key` is extracted
  (`verify_extract.py:142`) and then **never compared to anything** (grep for
  `vulnfix_key` across `vulnhunter-agent/` finds only issue-side producers in
  `issues_extract.py`/`issues_render.py`/`issues_dedup.py`; verify never reads it).
- **Gate 3 (new capability?)**: Yes. The logic bug: `reconstruct_original` sorts
  the edits and returns `sorted_edits[0]["diff"]` — the **after-state of the first
  edit**. With exactly one edit, the "reconstructed original" is byte-identical to
  the tampered current body, so the control provides *zero* protection. With N
  edits it returns the first edit's result, still fully attacker-authored. The
  attacker therefore chooses `vulnhunt-finding-id` (which VULN the verifier is told
  to adjudicate, `verify.py:340` → `fixed_ids`, and which issue receives the verdict
  comment / reopen, `verify.py:1105-1161`) and `vulnhunt-results-dir` (which
  published scan report is staged, `verify.py:322-326` → `verify_resolve.stage_report`
  → `issues_remote_report.download_named_report:245-252`). The partition threat model
  states the G2 baseline does **not** include "choosing which report directory is
  staged" or "suppressing a finding" — this is a new capability. LOG Gate-3 rule
  also applies: this is a business-logic invariant violation.
- **Entry Point**: `python -m agent --mode=verify <issue-url>` (`__main__.py:1297`)
- **Data Flow**:
  `GraphQL userContentEdits.nodes[].diff` (`_github_verify.py:482-539`)
  -> `edits` (`verify.py:521-527`)
  -> `body_tampered = bool(edits)` (`verify.py:528`)
  -> `reconstruct_original(issue.body, [{editedAt, diff}...])` (`verify.py:556-562`)
  -> `sorted_edits[0]["diff"]` returned as `original_body` (`_body_reconstruct.py:75-92`)
  -> `extract_markers(original_body)` (`verify.py:576-579`)
  -> `markers.results_dir` -> `stage_report` (`verify.py:322-326`, `verify_resolve.py:236-252`)
  -> `markers.finding_id` -> `fixed_ids` -> skill prompt (`verify.py:340`, `verify_runner.py:135-153`)
  and -> `_post_dispositions` issue routing (`verify.py:1105-1112`).
  `original_body` is *also* re-posted verbatim to the issue as the archival comment
  (`verify_post.py:167-170`).
- **Root Cause**: GitHub's `userContentEdits[].diff` is an *after*-state snapshot,
  not a reverse diff, so the oldest node is the product of the first edit rather
  than the pre-edit body. GitHub never surfaces the creation body as an edit node,
  so no amount of walking this list can recover it — the reconstruction premise is
  unsound, and the code treats its output as trusted. The docstring
  (`_body_reconstruct.py:23-28`) anticipates only the marker-*removal* case
  ("marker extraction then fails by design") and misses the marker-*substitution*
  case, which succeeds.
- **Exploitability**: Practical, single request. Any GitHub user with issue-edit
  rights on the target repo edits the bot-posted issue once, changing the
  `vulnhunt-results-dir` and/or `vulnhunt-finding-id` marker values. No race, no
  timing, no privileged position. Note the report search is scoped to
  `<owner>/<repo>` (`issues_remote_report.py:210,245`), so report substitution is
  bounded to other published scans of the same repo — that bounds impact but does
  not remove the capability.

### [VULN-L2] Operator GitHub token attached to a cleartext `http://` clone URL derived from an attacker-influenced comment hint
- **Input**: AP-20 (`repo_hint` from the verify-refs LLM pre-flight, second-order
  from AC-44 issue-comment text)
- **Class**: CWE-319 Cleartext Transmission of Sensitive Information (credential
  scope / credential exposure)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/_url.py:107-119` (`inject_token` accepts
  scheme `http`), reached via `clone.py:98-103` and `clone.py:239-244`
- **Gate 0 (intended behavior?)**: No. `inject_token`'s contract
  (`_url.py:87-102`) is explicitly *"a token never leaks to a different host"* plus
  a path-prefix confused-deputy guard for "attacker-influenceable additional-repo
  clones". Protecting the token is the stated purpose; transmitting it in cleartext
  defeats it. Not a feature.
- **Gate 1 (reachable?)**: `inject_token` production call sites: `clone.py:98`,
  `clone.py:239`, `issues_remote_report.py:110-112,211-213`, plus publish-stage
  callers. The attacker-influenced one is
  `verify.py:1001-1015` -> `verify_resolve.clone_additional_repo:148-155` ->
  `clone.shallow_clone:98`. Production-reachable on `--mode=verify`.
- **Gate 2a (attacker-controlled?)**: Yes, transitively. Issue comment (unauth,
  AC-44) -> `_build_preflight_text` (`verify.py:924-946`) -> Haiku/scan-model prompt
  (`verify_refs.py:132-153`) -> `repo_hint` copied verbatim by the model
  (`verify_refs.py:96-99` instructs "copied verbatim") -> `_coerce_sources:182`
  -> `resolve_repo_hint` (`verify.py:1001`). Trust level per partition table:
  **model → clone URL**, inheriting unauth taint.
- **Gate 2b (sanitization?)**: Two guards exist and both pass the attack through.
  (a) `_URL_LIKE_RE = ^(https?://|git@[^:]+:|ssh://)` (`verify_resolve.py:46`)
  **admits `http://`**. (b) The host allow-list (`verify_resolve.py:89-99`) checks
  only the hostname against `(host, *config.verify.allowed_clone_hosts)`
  (`verify.py:1015`) — scheme is never examined. (c) `inject_token`'s own check is
  `if parsed.scheme not in ("http", "https"): return repo_url` (`_url.py:108-109`),
  which *permits* `http`. (d) The path-prefix guard (`_url.py:116-119`,
  `verify_resolve.py:103-122`) restricts the owner but not the scheme. So a hint of
  the form `http://<allowed-host>/<alias-authorized-owner>/<anything>` receives
  `x-access-token:<scan_token>@` (`_url.py:123`) and is handed to
  `git clone` (`clone.py:118-123`) over plaintext HTTP.
- **Gate 3 (new capability?)**: Yes — the operator's `scan_token` is transmitted in
  cleartext basic-auth on the wire to a network position that could not otherwise
  obtain it (passive on-path observer / MITM), yielding whatever scope the token was
  minted with on `config.github.host`. Per the partition's own baseline, the G2
  attacker "does not control the Anthropic/GitHub credentials themselves". Note the
  token *is* scrubbed from `.git/config` afterwards (`clone.py:145-164`), which
  addresses at-rest leakage but not in-transit.
- **Entry Point**: `python -m agent --mode=verify <issue-url>` (`__main__.py:1297`),
  pre-flight cross-repo stage (`verify.py:846-919`)
- **Data Flow**: issue comment body (`_github_verify.py:298-308`) ->
  `_build_preflight_text` (`verify.py:938-946`) ->
  `extract_cross_repo_references` (`verify_refs.py:145-161`) ->
  `_coerce_sources` `repo_hint` (`verify_refs.py:182`) ->
  `_process_clone_request` (`verify.py:998-1001`) ->
  `resolve_repo_hint` (`verify_resolve.py:89-99`, scheme unchecked) ->
  `clone_additional_repo` (`verify_resolve.py:148-155`) ->
  `shallow_clone` (`clone.py:98-103`) ->
  `inject_token` (`_url.py:107-126`, `http` permitted) ->
  `git clone -- <http://x-access-token:TOKEN@host/...>` (`clone.py:118-123`)
- **Root Cause**: `inject_token` gates on host and path but not on transport
  scheme, and `_URL_LIKE_RE` accepts `http://` alongside `https://`. The credential
  guard was written against *where* the token goes, never *how* it travels.
- **Exploitability**: Requires an operator who has populated
  `config.verify.repo_aliases` (or `token_path_prefixes`) — with both empty,
  `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) returns `()` and
  `_path_is_authorized` denies all attachment, which fails closed. Given aliases are
  configured (the feature's normal state), the attacker needs one issue comment
  naming `http://<host>/<alias-owner>/x` persuasively enough for the extractor to
  copy it verbatim. `http://github.com` 301-redirects to HTTPS, but git sends the
  basic-auth credential on the initial cleartext request.

### [VULN-L3] Unbounded attacker-controlled comment text concatenated into the pre-flight LLM prompt (cost/resource amplification)
- **Input**: AC-44 / AP-50 (issue comment `body`), AP-19 (`comments_text`)
- **Class**: CWE-400 Uncontrolled Resource Consumption
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/verify.py:924-946` (`_build_preflight_text`),
  consumed at `verify_refs.py:132-153`
- **Gate 0 (intended behavior?)**: No. The surrounding code is explicitly bounded
  for exactly this reason — `_github_verify.py:34-42` declares CWE-400 bounds and
  `VerifyConfig` (`config.py:284-290`) carries `max_timeline_bytes`,
  `max_comment_pages`, `max_edit_*`. The prompt-assembly step is the one hop in the
  chain with no cap, so this is a gap in a control the codebase already asserts, not
  a designed feature.
- **Gate 1 (reachable?)**: `_build_preflight_text` is called once, at
  `verify.py:867`, inside `_run_preflight_cross_repo`, on the verify path. One
  production call site. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes. Comment bodies, unauth (G2). Any GitHub
  user who can comment on the target issue controls both the count and the size of
  the comments.
- **Gate 2b (sanitization?)**: `_neutralize_preflight_body` (`verify.py:962-967`)
  only substitutes the `----- BEGIN/END COMMENTS -----` boundary tokens — a
  prompt-boundary defense, not a size cap. Sanitizer-sink mismatch: no length
  bound anywhere. The fetch-side cap is per-issue
  (`max_timeline_bytes = 5_000_000`, `_github_verify.py:280-296`) and the check is
  applied *after* each 100-item page, so a single issue can yield ~5 MB plus one
  page. `_build_preflight_text` then sums this across **every** issue in the run
  (`verify.py:938-946`) with no aggregate cap, and `_llm.call_json`
  (`verify_refs.py:145`) applies no truncation to the user message (no `truncat`/
  prompt-size logic in `_llm.py`).
- **Gate 3 (new capability?)**: Marginal but affirmative — the attacker converts
  "post comments on an issue" into a multiplied, metered spend of the operator's
  Anthropic quota per verify run, plus proportional memory and disk
  (`comments.md` via `verify_extract.write_comments_file:329-340`). It is bounded
  and self-limiting: an oversized prompt is rejected by the API, `LLMError` is
  caught at `verify_refs.py:154-160`, and the pre-flight degrades to `[]` rather
  than aborting the run. Sizing just under the context window maximizes billed
  input tokens per run. No integrity or confidentiality impact — hence Low.
- **Entry Point**: `python -m agent --mode=verify <issue-url>` (`__main__.py:1297`)
- **Data Flow**: comment bodies (`_github_verify.py:298-308`, page-capped) ->
  `record.comments` (`verify.py:582-600`) -> `_build_preflight_text` join, no cap
  (`verify.py:938-946`) -> `preflight_text` (`verify.py:867`) ->
  `user_msg` (`verify_refs.py:132-139`) -> `_llm.call_json` (`verify_refs.py:145`)
- **Root Cause**: The CWE-400 budget is enforced per issue at the fetch boundary
  and then discarded — the aggregation step that fans N issues into one prompt
  reintroduces unbounded growth.
- **Exploitability**: Easy but low-yield. Requires only comment access; effect is
  metered cost and wasted work per run, with graceful degradation.

---

## CROSS-CLASS

- **CROSS-CLASS (AP-47, `verify_extract.py:142` → no consumer; documented at
  `verify_resolve.py:218-232`, suspected class: NAV/CWE-345)** — `vulnfix-key` is
  extracted as a 16-hex idempotency marker and never verified against the staged
  report or the finding under review. There is no authenticity binding between the
  issue and the report it names. The maintainers document this as accepted risk
  (VULN-005/VULN-006) and push the control to "the party wrapping this container".
  It is the precondition that makes VULN-L1 above impactful; routing the
  authenticity-binding question itself to NAV.
- **CROSS-CLASS (AC-44 / AP-19, `verify_refs.py:132-153`, suspected class: INJ)** —
  attacker-authored comment prose is placed in an LLM user message whose output
  (`repo_hint`) directly steers a `git clone`. `_neutralize_preflight_body`
  (`verify.py:962-967`) substitutes only the two boundary tokens; the system prompt
  (`verify_refs.py:52-106`) is the sole instruction/data separation. Prompt-injection
  adjudication belongs to INJ. (The credential-scope consequence is VULN-L2 above.)
- **CROSS-CLASS (AP-26, `verify_post.py:150-157` and `:168-170`, suspected class:
  INJ)** — the model's `issue_comment` is posted verbatim under the agent's GitHub
  identity, and `original_body` (attacker-authored per VULN-L1) is re-posted as the
  archival comment. `_render_verdict_comment` prepends a banner
  (`verify_post.py:73-80`) but does not fence or escape the payload. Markdown/content
  injection under a bot identity — INJ.
- **CROSS-CLASS (AP-49, `verify.py:322-326` → `issues_remote_report.py:245-252`,
  suspected class: NAV/CWE-639)** — `results_dir` selects which published report
  directory is staged with no ownership or authenticity check tying it to the
  issue. Path traversal *is* blocked (`verify_extract.py:88-95,134-140`) and the
  search is scoped to `<owner>/<repo>` (`issues_remote_report.py:210,245`), so the
  residual is resource-selection within one repo's report set — NAV's call.
- **CROSS-CLASS (AC-43 `issue.body` → `issues_dedup.py:106-114`, suspected class:
  NAV)** — outside this partition's entry point, but noted while exhausting readers
  of the marker store: `issues_dedup` matches a finding's `vulnfix_key` against
  *any open issue's body*, so an attacker who posts an issue containing a known
  `vulnfix-key` marker could suppress that finding from being filed. Belongs to the
  scan/issues partition; flagged so it is not lost.

---

## SAFE / DESIGN-INTENT / NO-MATCH (per input)

| # | Input | Disposition | Reason |
|---|---|---|---|
| AC-15 | CLI `--commit` | SAFE | Type-constrained to a 7-40 char hex SHA before any argv (`clone.py:205-208`, `_COMMIT_SHA_RE` at `:28`); `_reject_option_like` (`clone.py:31-41`) plus `--` separators (`clone.py:119`, `:256`). Operator trust. No LOG sink. |
| AC-16 | CLI `--scratch-dir` | SAFE | Operator-supplied; `expanduser().resolve()` then `_contained_run_dir` (`verify.py:751-764`) asserts the run dir stays under the root before `mkdir`. No crypto/race/exhaustion sink. |
| AC-17 | CLI `--no-post` | DESIGN-INTENT | Dry-run switch. Absent-input check: omission leaves posting **enabled** (`verify.py:1122-1140`) — fails toward producing the audit trail, not away from it. |
| AC-18 | CLI `--no-reopen` | DESIGN-INTENT | Suppresses reopen only (`verify_post.py:190`); comment still posts. Omission leaves reopen enabled. Fail-closed. |
| AC-43 | Issue `state`, `state_reason`, `title`, `closed_at`, `html_url` | SAFE | `state` gates a skip (`verify.py:508-518`) and every-issue-open raises (`verify.py:600-608`) — fail-closed. `closed_at`/`created_at` are server-set and only parsed by `datetime.fromisoformat` inside try/except (`verify_extract.py:166-178`) and string-compared. `title`/`html_url` reach logs and the summary only. (`body` → VULN-L1.) |
| AC-45 | Issue events `event`, `actor.login`, `created_at`, `commit_id` | SAFE | Consumed only by `_latest_close_timestamp` (`verify_extract.py:181-191`, string `max`) and the narrative timestamp filter (`:216-219`). `commit_id` is never read. No allocation, no crypto, no argv. Server-set fields. |
| AC-46 | `Link: rel="next"` → next request URL | SAFE | Gate 2a fails. `_next_link` (`_github_verify.py:376-387`) parses a response header emitted by the very API host the bearer token is already being presented to (`api_base(host)`, `_github.py:24-33`); the unauth G2 attacker (issue/comment author) cannot set response headers. Recorded residual, not a finding: the extracted URL is re-requested on the same token-bearing client (`_github_verify.py:329`, `:380`) with no re-pin of host against `host` — a *compromised* GHE endpoint could bounce the token onward, but it already holds it, so no new capability (Gate 3). |
| AC-48 | GraphQL `errors[]` → exception | SAFE | Exits the codebase into a `GitHubVerifyError` message (`_github_verify.py:483-486`) caught at `verify.py:172-176`/`:200-206` and logged. Log-only sink. |
| AC-49 | `resp.text[:500]` into error string | SAFE | Bounded to 500 chars at the slice (`_github_verify.py:233`), `!r`-quoted, terminates in a log line. Explicitly bounded — no exhaustion. |
| AC-50 | New comment `html_url` | SAFE | Server-generated by GitHub on POST (`_github_verify.py:564-565`), carried into `PostResult.verdict_comment_url` and printed in the summary. Exits the codebase. |
| AC-47 | `userContentEdits[].diff` | **CANDIDATE** | → VULN-L1. Resource side separately SAFE: per-edit truncation to `max_edit_diff_bytes` and a cumulative `max_edit_total_bytes` break (`_github_verify.py:503-539`), node count capped by `first: 100` (`:406`, `:422`). |
| AC-47b | `editedAt` (sort key) | SAFE | Server-set timestamp; used as the `sorted()` key at `_body_reconstruct.py:75` with `KeyError` handled (`:76-79`). A missing key aborts the run (fail-closed). Attacker cannot forge ordering — but note ordering is irrelevant to VULN-L1, which holds for any N ≥ 1. |
| AC-47c | `editor.login` | SAFE | Only `str()`-coerced (`_github_verify.py:531-536`) and logged (`verify.py:548-554`). No sink. |
| AP-19 | `requested_sources[]` (list) | SAFE | Bounded by the model's own output and iterated once (`verify_refs.py:179-198`, `verify.py:996`); each `_process_clone_request` iteration performs a network clone with `timeout_seconds` (`clone.py:121`) and dedupes via `state.ignored_hints` (`verify.py:999`). Request-DTO collection check: this is an LLM JSON response, not an HTTP request body; no unbounded server-side allocation. |
| AP-20 | `repo_hint` | **CANDIDATE** | → VULN-L2. Traversal side SAFE: `_sanitize_clone_subdir` (`verify.py:1037-1063`) maps every non-`[A-Za-z0-9-_]` char to `_`, truncates to 80, and falls back to a SHA-256 prefix for dot/empty results. |
| AP-21 | `claim_excerpt` | SAFE | Truncated to 200 chars at `verify_refs.py:185`, then logged at `verify.py:898-899` (further sliced to 120). Log-only. |
| AP-22 | `reason` | SAFE | Defaulted when empty (`verify_refs.py:187-191`); never reaches a sink — `_process_clone_request` reads only `repo_hint` (`verify.py:998`). |
| AP-23 | `verify_disposition.json` payload | SAFE | Draft-2020-12 schema validation before any consumption (`verify_runner.py:204-228`); parse/OS errors collapse to `SCHEMA_INVALID` (`:195-203`) which the orchestrator treats as infra failure with no GitHub mutation. Fail-closed. |
| AP-24 | `finding_id` | SAFE | Set-equality against the requested `fixed_ids` (`verify.py:1076-1085`) rejects any missing/extra id before posting; the post loop re-looks-up via `by_finding` and skips unmatched entries (`verify.py:1105-1119`). |
| AP-25 | `verdict` | SAFE | Compared against the frozen sets `_REOPEN_VERDICTS` (`verify_post.py:39-41`) and the `_map_verify_verdict` ladder (`verify.py:730-748`); unknown values fall through to FAIL with no state transition. Enum-constrained. |
| AP-26 | `issue_comment` | CROSS-CLASS (INJ) | Empty-check only (`verify_post.py:139-142`), then posted verbatim. See CROSS-CLASS above. |
| AP-27 | `rationale` | SAFE | `str()`-coerced and stripped into the audit record (`verify.py:679-690`); audit writer applies `redact` (`_url.py:28-48`). No LOG sink. |
| AP-43..46 | `body` / `original_body` / `editedAt` / `editor` | **CANDIDATE** | → VULN-L1. |
| AP-47 | `vulnfix-key` marker | CROSS-CLASS (NAV) | Shape-validated 16-hex (`verify_extract.py:77-79`) then unused. See CROSS-CLASS above. |
| AP-48 | `vulnhunt-finding-id` marker | **CANDIDATE** | → VULN-L1. Shape `VULN-\d{3}` (`verify_extract.py:80-82`) constrains form, not authenticity. |
| AP-49 | `vulnhunt-results-dir` marker | **CANDIDATE** | → VULN-L1 + CROSS-CLASS (NAV). Path traversal blocked at `verify_extract.py:88-95` (charset `[A-Za-z0-9._-]`) plus the `..`/`/`/`\` post-check (`:134-140`), and the sink-side `_contained_run_dir` guard (`verify.py:751-764`). Glob-injection into `owner_dir.rglob(results_dir_name)` (`issues_remote_report.py:245-248`) is blocked by the same charset — `*`, `?`, `[`, `]` cannot appear. |
| AP-50 | Comment `body` | **CANDIDATE** | → VULN-L3, + CROSS-CLASS (INJ). |
| AP-51 | Comment `author` | SAFE | `_neutralize_markers` applied (`verify_extract.py:228`) and interpolated into a heading. No LOG sink. |
| AP-52 | Comment `created_at` | SAFE | Server-set; `_parse_iso` in try/except (`verify_extract.py:166-178`), used as a sort/filter key only. |
| AP-53 | Event `event` / `created_at` | SAFE | Same as AC-45. |
| AP-54 | Issue `state` | SAFE | See AC-43; skip-and-warn with an all-open abort. Fail-closed. |
| AP-55 | `closed_at` | SAFE | Server-set fallback in `_latest_close_timestamp` (`verify_extract.py:191`). Absent-input check: with no close event and empty `closed_at`, `close_ts` is `None` and the filter admits **all** comments (`verify_extract.py:218-219`) — deliberate over-inclusion, documented at `:220-221`, no security check skipped. |
| AP-56 | Issue URL → owner/repo/number | SAFE | `parse_issue_url` (`_github_verify.py:116-181`) requires an http(s) scheme, an `issues`/`pull`/`pulls` segment, and `int()`-parses a positive number; `issue_host` (`_github_verify.py:184-190`) yields the bare hostname, and multi-host batches are rejected (`verify.py:186-195`). Operator trust. Host-pinning of the API base is a NAV concern, already noted in the partition threat model. |
| — | Prototype pollution | NO-MATCH | Python partition; no recursive merge/`__proto__` surface exists. |

---

## Absent-input analysis (mandatory)

| Omitted input | Behavior | Verdict |
|---|---|---|
| `userContentEdits` empty (no edits) | `body_tampered = False` (`verify.py:528`); markers read from the live `issue.body` (`verify.py:574`). No security block is skipped — and per VULN-L1 the "present" branch is no stronger than this one. | Not a separate CVB; folded into VULN-L1. |
| `--no-post` / `--no-reopen` omitted | Posting and reopening both **enabled** by default (`verify.py:1122-1140`, `verify_post.py:190`). | Fail-closed. |
| `config.verify.repo_aliases` and `token_path_prefixes` both empty | `authorized_token_path_prefixes` returns `()` (`verify_resolve.py:113-122`); `_path_is_authorized` (`_url.py:63-77`) matches nothing; `inject_token` returns the URL unchanged (`_url.py:116-119`) — **no token attached at all**. | Fail-closed. This is why VULN-L2 is conditioned on configured aliases. |
| `config.verify.allowed_clone_hosts` empty | `allowed_hosts` collapses to `(host,)` (`verify.py:1015`); every off-host URL hint resolves to `None` (`verify_resolve.py:94-99`). | Fail-closed. |
| `publish.destination_repo` or reports token unset | `download_named_report` raises `RemoteReportError` (`issues_remote_report.py:186-201`) → `ResolveError` → exit 1 (`verify.py:321-333`). | Fail-closed. |
| `scan_token` unset | `--mode=verify` aborts with `_EXIT_AUTH_FAILURE` before any network call (`verify.py:176-182`). | Fail-closed. |
| `tls.ssl_cert_path` unset | `resolve_verify` returns `True` — full TLS validation (`auth.py:53-58`). There is no code path returning `False`. | Fail-closed. |
| Every supplied issue open | `GitHubVerifyError` raised (`verify.py:600-608`) → exit 1. | Fail-closed. |

No Conditional Validation Bypass found: no security-critical block in this
partition is gated on the presence of an attacker-omittable input.

## Race-condition sweep (negative result)

Checked all four patterns from the class file against the verify path:
- *Check-then-act / read-modify-write*: none. `_fetch_all_issues` (`verify.py:502-616`)
  is sequential by design (documented `:498-500`), `_process_clone_request`
  (`verify.py:986-1035`) mutates `_RunState` from a single coroutine, and
  `_post_dispositions` (`verify.py:1105-1161`) iterates serially. No shared
  mutable state across tasks; no `asyncio.gather`/thread pool on the verify path.
- *Fire-and-forget async*: none. Every `await` on a security-relevant operation
  (`post_comment`, `reopen_issue`) is awaited to completion before the result is
  recorded (`verify_post.py:150-210`).
- *TOCTOU*: `stage_report`'s `rmtree`-then-`copytree` (`verify_resolve.py:249-252`)
  and `shallow_clone`'s reuse-if-exists (`clone.py:83-88`) both operate under
  `run_dir`, an operator-owned scratch path named `<repo>-<scanid>-<UTC-seconds>`
  (`verify.py:766-779`). Two runs colliding requires same repo, same scan id, same
  second, and operator-local write access — not attacker-reachable.
- *Rate-limit/counter scope*: no counters or rate limits exist in this partition.

Noted but not raised (fails Gate 3): `_sanitize_clone_subdir` truncates to 80 chars
(`verify.py:1057`) and `_derive_repo_name` (`clone.py:44-53`) uses only the last
path segment, so two hints could in principle share a clone directory and
`shallow_clone` would silently reuse the first checkout (`clone.py:83-86`). Both
colliding hints must come from the same attacker-authored comment set and both
must pass the host allow-list, so the attacker substitutes their own content for
their own content — no new capability, and constructing a real collision also
requires equal final path segments, which GitHub's `owner/repo` shape makes
impractical. Recording as a code smell, not a finding.

## Completeness

All 35 assigned inputs have a disposition. Every store boundary was exhausted:
`ExtractedMarkers` (3 readers traced: `_enforce_homogeneity` `verify.py:620-641`,
`_make_run_id` `verify.py:766-779`, `stage_report`/`fixed_ids` `verify.py:322-340`),
`_FetchedRecord.original_body` (2 readers: `extract_markers` `verify.py:574`,
`post_disposition` archival `verify_post.py:167-170`), `_RunState.additional_repos`
and `.ignored_hints` (readers at `verify.py:340-360`, `verify_extract.py:305-324`),
and `vulnfix_key` (grepped repo-wide; zero verify-side readers).
