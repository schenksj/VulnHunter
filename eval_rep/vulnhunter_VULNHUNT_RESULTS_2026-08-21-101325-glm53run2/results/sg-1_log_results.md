# SG-1 LOG (Logic/Crypto) trace results — verify-mode remote intake

Class group: LOG — race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow, logic flaws.
Entry point: `python -m agent --mode=verify <issue_url>...` (production, no env gates). Attacker per threat model: any GitHub principal who can author/edit/comment on the referenced issues (#19–#24); #26 is 2nd-order (publish-destination repo content); #18 is local (operator CLI).

Files audited (partition scope): `vulnhunter-agent/agent/verify.py`, `_github_verify.py`, `_body_reconstruct.py`, `verify_extract.py`, `verify_refs.py`, `verify_resolve.py`, `issues_remote_report.py`, `clone.py`, `_url.py`; shared nodes read through: `config.py`, `token_client.py`, `auth.py`, `_github.py`, `_llm.py`, `audit.py`, `verify_runner.py`, `verify_post.py`, `__main__.py`.

---

## Per-input dispositions

### #18 — CLI positionals (issue URLs) → `IssueRef(owner, repo, number)`
**SAFE (#18, LOG).** Local-trust operator input (Gate 2a: not attacker-controlled). `parse_issue_url` (`_github_verify.py:123-182`) validates scheme/path-shape/positive-int and fails closed (exit 1/2). Homogeneity check (`verify.py:622-640`) fails closed on mixed (repo, results_dir) tuples. Unbounded URL count → bounded per-issue work only because the operator chose the count; no attacker-reachable resource sink. Race note: `_make_run_id` (`verify.py:767-779`) uses second-granularity timestamps — two operator-launched runs in the same second collide on `run_dir` (`mkdir(exist_ok=True)`, `verify.py:301`), but launching runs requires the local shell, which is already the trust boundary → not attacker-reachable.

### #19 — GitHub REST issue body (current) — `FetchedIssue.body`
**SAFE (#19, LOG).** Body → `extract_markers` (#23) and → `reconstruct_original` input. Processing is linear (marker regexes have no nested quantifiers; reconstruction returns the oldest edit snapshot, `_body_reconstruct.py:72-92`). No CWE-400 sink: no per-byte accumulation loop on the body, and it is not included in `comments.md` (only comments are). Diagnostic logging of the body (`verify.py:540-543,568-572`) uses `%r` and logs attacker-authored text to the local run log — not a credential disclosure (CWE-532 requires a secret; the token never flows into these lines).
**CROSS-CLASS (#19, `verify_post.py:168-170`, INJ — CWE-79):** reconstructed `original_body` reposted verbatim as the archival comment (also flagged by SG-4 NAV as A25).
**CROSS-CLASS (#19/#20 → `verify.py:576-579` markers, NAV — CWE-345):** markers unbound to the finding under review — SG-4 A22/A26 already carries this; see DESIGN-INTENT note below.

### #20 — GitHub GraphQL edit diffs — `UserContentEdit.diff`
**SAFE (#20, LOG — CWE-400 caps verified effective).** Caps enforced at `_github_verify.py:497-531`: per-diff truncation to `max_diff_bytes` (200 KB default, marker reserved, lines 509-521) and cumulative stop at `max_total_bytes` (5 MB, lines 522-531); node count capped by `userContentEdits(first: 100)` in the GraphQL query (lines 406-436). Caps come from operator config (`config.py:794-803`), not attacker input. `reconstruct_original` is O(n log n) sort + oldest-pick — no algorithmic blowup on capped input.

### #21 — GitHub issue comments — `IssueComment.body/author`
**SAFE (#21, direct LOG sinks — CWE-400 caps verified effective).** `list_comments` enforces page cap (20) and cumulative body budget (5 MB) with warnings (`_github_verify.py:268-330`, caps at 313-328). Comments flow into `comments.md` (bounded) and the pre-flight text. The single pre-flight LLM call over the concatenated text (`verify.py:883`, `verify_refs.py:145`) is one call with one transient retry (`_llm.py:107,328-334`); an oversized prompt fails and degrades to `[]` (`verify_refs.py:154-160`) — no unbounded cost loop.
**CANDIDATE (#21 → #24 → clone fan-out): VULN-001 below** — comment volume is capped, but the *number of distinct cloneable URLs extracted from it* is not.
**CROSS-CLASS (#21, `verify_refs.py:132-138` LLM user prompt, INJ — prompt injection):** boundary-marker neutralization present (`verify.py:960-971`); verdict-steering residual is documented VULN-008 (`verify_post.py:69-80`) and owned by SG-2/SG-4.

### #22 — GitHub issue events — `IssueEvent.*`
**CANDIDATE (#22, `verify_extract.py:181-219`, logic flaw — see VULN-003).** Event pagination is capped (20 pages, `_github_verify.py:333-381`); timestamps/actors are GitHub-generated (not attacker-forged); events are never rendered into `comments.md`. The one LOG-class sink is the narrative-selection logic driven by the *latest close* timestamp — VULN-003 (Low).

### #23 — Issue-body markers — `vulnfix_key`, `finding_id`, `results_dir`
**CANDIDATE (#23, `verify.py:1104`, logic flaw — see VULN-002).**
**SAFE (#23 → `verify_resolve.py:249-253` copytree/`issues_remote_report.py:245-263` rglob, LOG/INJ path concerns):** `results_dir` is regex-constrained to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_...` with explicit `..`/`/`/`\` rejection (`verify_extract.py:88-95,136-140`), re-guarded by `_contained_run_dir` (`verify.py:751-764`), and consumed by exact-basename `rglob` with no glob metacharacters possible (char class excludes `*[?`) plus a multi-match ambiguity error (`issues_remote_report.py:256-263`). Verified — no traversal/glob sink for LOG.
**CROSS-CLASS (#23 `vulnfix_key`, NAV — CWE-345):** required marker never verified against the report/finding in the verify path (grep confirms consumption only in `issues_dedup.py`); SG-4 A22/A26 candidate. VULN-002 below is a distinct downstream sink of the same root cause.

### #24 — LLM extractor output — `requested_sources[].repo_hint`
**CANDIDATE (#24, `verify.py:997` / `clone.py:118`, CWE-400 — see VULN-001).** The extractor is explicitly instructed *not* to deduplicate (`verify_refs.py:104-105`), and `_coerce_sources` keeps every well-shaped entry (`verify_refs.py:179-198`); `_process_clone_request` iterates all of them with no count cap.
**SAFE (#24 → `verify.py:1011` / `_sanitize_clone_subdir` `verify.py:1036-1063`, cache-key/path):** subdir name keyed on the *hint* with 1:1 char substitution + 80-char truncation + SHA-256 fallback; two-level keying (sanitized hint dir + `_derive_repo_name` of the URL, `clone.py:44-53,81`) means two distinct URLs land in distinct directories unless their sanitized hints are byte-identical — and a byte-identical sanitized hint forces near-identical URLs (only separator-class chars may differ, which breaks host/path parsing or the clone itself). No practical attacker-usable clone-cache collision found (analysis documented under "Negative results").
**CROSS-CLASS (#24/#25, `verify_resolve.py:89-99`, NAV — CWE-918 SSRF gate):** host allow-list (issue host + `allowed_clone_hosts`); unlisted hosts resolve to `None`.

### #25 — Resolved repo hint URL → git clone argv
**CANDIDATE (#25, `clone.py:118-123`, CWE-400 — the sink of VULN-001).**
**SAFE (#25, credential scope / confused deputy — CWE-441):** token attachment is fail-closed. `inject_token` (`_url.py:80-126`) requires scheme http(s), no existing userinfo, host == issue host (case-insensitive), and — for additional-repo clones — path under `allowed_token_path_prefixes` (`verify.py:910-912` → `verify_resolve.py:103-122`); an empty prefix set attaches no token at all. `_path_is_authorized` (`_url.py:63-77`) is `"/"`-delimiter-aware; its case-sensitivity fails *closed* (a `ACME/...` path simply gets no token), so case tricks cannot over-attach. SCP-style (`git@`) hints parse to no http scheme in `inject_token` → unchanged, no token. Post-clone the token is scrubbed from `.git/config` (`clone.py:145-164`). Verified against the sink.
**CROSS-CLASS (#25, `clone.py:118-119`, INJ — CWE-88 argv injection):** guards verified present — `_reject_option_like` (`clone.py:31-41`) plus `--` end-of-options separator in the argv (`clone.py:119`) and again for fetch (`clone.py:250-259`); `--commit` is hex-SHA-gated (`clone.py:28,205-208`). List-form subprocess, no shell.

### #26 — Published-report repo content — `DownloadedReport.path`
**SAFE (#26, LOG).** 2nd-order trust. Download is scoped by sparse-checkout to `<source_owner>/<source_name>/*` of the operator-configured `publish.destination_repo` (`issues_remote_report.py:209-236`), authenticated with the reports-role token (`issues_remote_report.py:198-213`) — planting oversized or malicious report content requires write access to the publish destination, i.e., privileges equal to or greater than the attack (Gate 2a/3 eliminate). Exact-basename match, README presence check, multi-match ambiguity error (`issues_remote_report.py:245-270`). Temp workdir is `mkdtemp`-unique and cleaned on both paths (`issues_remote_report.py:215,282-284`; `verify_resolve.py:247-255`). Disk cost is bounded by the published report size for the one named scan. Report *content* flowing into the skill session is SG-2's input surface (#31/#32) — CROSS-CLASS (INJ, prompt injection) noted there.

---

## Candidates

#### [VULN-001] Unbounded additional-repo clone fan-out — disk/time exhaustion of the verify host
- **Input**: #21 (issue comments, remote-unauth) → #24 (LLM-extracted `requested_sources`) → #25 (resolved URLs)
- **Class**: CWE-400: Uncontrolled Resource Consumption
- **Severity**: Medium (single planted comment; service-wide availability impact; shared-host disk saturation can take out concurrent runs — could argue High in multi-tenant deployments)
- **Location**: `vulnhunter-agent/agent/verify.py:997` (loop with no count cap) → `vulnhunter-agent/agent/clone.py:118-123` (git clone, no size bound)
- **Gate 0 (intended behavior?)**: No. Cloning *referenced cross-repo sources* is the designed feature, but nothing in the design intends an unbounded number of clones per run; a cap removes no legitimate capability (typical runs reference 0–3 repos).
- **Gate 1 (reachable?)**: Production. Single call chain: `run_verify` (verify.py:132) → `_preflight_clone_requests` (verify.py:352, 842) → `_process_clone_request` (verify.py:901 → 974). Grep confirms `_process_clone_request` has exactly one production caller; `--mode=verify` dispatch has no env gates.
- **Gate 2a (attacker-controlled?)**: Yes — `repo_hint` values derive from `requested_sources`, produced by the extractor LLM over attacker-authored comment text (remote-unauth per threat model; the code performs no authorship check). The extractor prompt explicitly maximizes entries ("Do not deduplicate — each distinct mention is one entry", `verify_refs.py:104-105`), and URL-shaped hints on the (default-allow-listed) issue host resolve as-is (`verify_resolve.py:89-99`).
- **Gate 2b (sanitization?)**: The existing CWE-400 defenses bound the wrong dimension. Comment *bytes* are capped (5 MB/issue, 20 pages — `_github_verify.py:313-328`) but 5 MB holds tens of thousands of distinct URLs. The host allow-list bounds *which* hosts, not *how many* clones. The clone timeout (default 300 s, `clone.py:121`) bounds each clone's duration, not the total. There is no `max_additional_repos` knob anywhere in `VerifyConfig` (`config.py:228-270`) and no per-clone or aggregate disk/size limit; `--depth 1` without `--filter` still materializes the full HEAD snapshot of any public repo (multi-GB for large monorepos). The only emergent bound is the extractor model's output-token limit — not a defense in the audited codebase, and even its low end (~100+ entries × multi-GB repos) sustains the attack.
- **Gate 3 (new capability?)**: The attacker's baseline is "cause arbitrary text to enter the verify data pipeline". Here they additionally drive (a) unbounded disk consumption under `scratch_base_dir` — which the config documents as *persistent* across runs ("Left in place after the run for forensics", `config.py:239-242`), so consumption accumulates across attacked runs and can starve the audit writer, report staging (`/tmp`), and concurrent runs on the same host; and (b) unbounded wall-clock (N × 300 s sequential blocking clones inside the event loop) — verification-service outage. Neither is achievable by posting text alone.
- **Entry Point**: `--mode=verify` over issues whose threads the attacker has commented on.
- **Data Flow**: attacker comment with N distinct allow-listed-host URLs (#21, fetched at `_github_verify.py:298-308`) → `_build_preflight_text` (`verify.py:921-952`) → `extract_cross_repo_references` (`verify_refs.py:109-161`, LLM emits N entries) → `_coerce_sources` keeps all (`verify_refs.py:179-198`) → `_process_clone_request` iterates without cap (`verify.py:996-1033`) → `clone_additional_repo` (`verify_resolve.py:125-159`) → `shallow_clone` spawns `git clone --depth 1` with no size/count bound (`clone.py:118-123`) → clones accumulate under `run_dir/additional_repos` and are handed to the skill (`verify.py:823`, `verify_runner.py:148-151`).
- **Root Cause**: The pre-flight clone dispatch applies no quantitative bound (entry count, clone count, or cumulative bytes) to an LLM-produced list derived from attacker-controlled comments, while every adjacent input (comments, edits, events) is byte-capped.
- **Exploitability**: Practical. One comment listing ~100 distinct large public repos on the issue host (github.com is allow-listed by construction — `allowed_hosts=(host, *config.verify.allowed_clone_hosts)`, `verify.py:909`) yields ~100 sequential multi-GB clones and up to ~8 hours of stall; repeated per run. Fix: cap `requested_sources` entries processed and/or cumulative clone size, and add a `verify.max_additional_repos` config bound.

#### [VULN-002] Duplicate `finding_id` markers collapse verdict dispatch — verdict/reopen posted to the wrong issue, real issue silently skipped
- **Input**: #23 (`vulnhunt-finding-id` marker, remote-unauth; forgeable by anyone who can open an issue on the target repo)
- **Class**: CWE-1050 (logic flaw; attacker-controlled cache-key collision in dispatch). Related root cause to SG-4's CWE-345 marker-forgery candidate (A22/A26) but a distinct sink and fix.
- **Severity**: Medium (verdict misdirection + suppression of reopen on the real fix-tracking issue; requires the operator's run to include the attacker's issue URL — the documented operational shape, `verify.py:495-502` "the user dumps every recently-touched issue URL")
- **Location**: `vulnhunter-agent/agent/verify.py:1104` (`by_finding = {r.markers.finding_id: r for r in records}`) and `verify.py:1069-1084` (`_verify_entry_count` set-compare tolerates duplicates)
- **Gate 0 (intended behavior?)**: No. The design is one verdict post per issue in the run (`_post_dispositions` exists to fan dispositions "back out to their issues", `verify.py:1087-1103`). Silently skipping an issue is not a feature.
- **Gate 1 (reachable?)**: Production — `_post_dispositions` called at `verify.py:404` on every successful verify run.
- **Gate 2a (attacker-controlled?)**: Yes. The marker comes from the issue body (`verify.py:576-579` → `verify_extract.py:80-82,143`), authored by any GitHub principal who can open an issue on the target repo (issue creation is open on public repos). The attacker copies the visible markers from the real issue (same `results_dir` to pass homogeneity, `verify.py:622-640`; any 16-hex `vulnfix-key` — it is never verified), and closes their issue so it survives the closed-only filter (`verify.py:508-517`).
- **Gate 2b (sanitization?)**: The `VULN-\d{3}` regex gates *shape*, not uniqueness. `_verify_entry_count` compares `set(fixed_ids)` to the disposition id set, so duplicated ids pass validation (verify.py:1076-1078). The dispatch dict keyed on `finding_id` keeps only the last record (verify.py:1104); every disposition for that id posts to that one issue (verify.py:1107-1165). No uniqueness check exists anywhere in the run.
- **Gate 3 (new capability?)**: Yes. Without the duplicate, every issue in the run receives its verdict comment and reopen. With it, the attacker controls *which* issue receives the single verdict: the real fix-tracking issue is silently skipped (no comment, no reopen, run still exits 0), while the attacker's throwaway issue receives the agent-attributed verdict comment. Concrete outcomes: (a) a `NOT_FIXED`/`PARTIAL`/`INCONCLUSIVE` verdict's reopen lands on the throwaway issue — the genuinely-unfixed finding's issue **stays closed**, corrupting the remediation tracker (audit trail manipulation of the tracker state, not just of local logs); (b) the agent posts an authoritative-looking verdict under the operator's GitHub identity to an issue of the attacker's choosing.
- **Entry Point**: `--mode=verify <real-issue-url> <attacker-issue-url>` (attacker's issue must simply be included in the operator's batch).
- **Data Flow**: attacker-authored issue body marker (#23) → `extract_markers` (`verify_extract.py:109-145`) → `records[].markers.finding_id` (`verify.py:591-601`) → `fixed_ids` list (`verify.py:340`) → `_verify_entry_count` set-compare passes on duplicates (`verify.py:1069-1084`) → `by_finding` dict collapses duplicate ids to the last record (`verify.py:1104`) → `post_disposition` posts verdict + reopen only to that record (`verify.py:1144-1154` → `verify_post.py:107-221`).
- **Root Cause**: The per-issue verdict dispatch is keyed on an attacker-forgeable, non-unique field, with validation that explicitly tolerates id duplicates (set semantics) and no cross-issue uniqueness enforcement in the run.
- **Exploitability**: Straightforward for anyone who can open+close an issue on the target repo, provided the operator's run ingests both URLs (the batch shape the module itself documents). Fix: reject runs whose records carry duplicate `finding_id`s (fail closed in `_enforce_homogeneity` or `_verify_entry_count`) or post per-record rather than per-id.

#### [VULN-003] Narrative evidence window re-anchored by attacker-driven re-close — skeptical pre-reopen comments excluded from verifier evidence
- **Input**: #22 (issue events — close/reopen timestamps) with #19 (`closed_at` fallback)
- **Class**: CWE-1050 (logic flaw — evidence curation under attacker control)
- **Severity**: Low (bounded by the skill's mandate to verify against code, not narrative; documented VULN-008 residual covers the same verdict-steering family)
- **Location**: `vulnhunter-agent/agent/verify_extract.py:181-191` (`_latest_close_timestamp`) and `verify_extract.py:215-219` (post-close comment filter)
- **Gate 0 (intended behavior?)**: The design intends the narrative to be "every comment at or after the most recent close event" (`verify_extract.py:200-209`). The exploitable consequence — an actor who can reopen+re-close the issue moving that window *forward* past comments they want hidden — is not an intended capability.
- **Gate 1 (reachable?)**: Production — `build_narrative` called for every record (`verify.py:336-339`).
- **Gate 2a (attacker-controlled?)**: Yes for the *window anchor*: any principal who can close the issue (its author, or anyone with write access — the same population trusted nowhere else in this pipeline) can reopen and re-close at a chosen time, making the latest close timestamp attacker-positioned. Timestamps themselves are GitHub-generated.
- **Gate 2b (sanitization?)**: None — the filter is purely `comment_ts >= latest_close_ts` (`verify_extract.py:218-219`); no minimum-window or all-comments fallback exists.
- **Gate 3 (new capability?)**: Marginal but real: the attacker deterministically removes specific reviewer comments from the verifier's evidence set (comments between the old and new close become "pre-close" and are dropped). The skill is instructed to treat the narrative as untrusted and rest verdicts on code evidence (`verify_extract.py:280-288`), which bounds impact — hence Low.
- **Entry Point**: `--mode=verify` on an issue whose closer reopens/re-closes around an unwanted comment.
- **Data Flow**: attacker re-close event (#22) → `list_events` (`_github_verify.py:333-381`) → `_latest_close_timestamp` takes `max(created_at)` of close events (`verify_extract.py:188-191`) → `build_narrative` drops comments with `comment_ts < close_ts` (`verify_extract.py:215-219`) → surviving sections only in `comments.md` → skill evidence set.
- **Root Cause**: The narrative window is anchored to a mutable, attacker-positionable event (latest close) with no floor (e.g., first close) or full-thread fallback.
- **Exploitability**: Trivial mechanics (reopen+close), low security yield given the skill's evidence rules.

---

## DESIGN-INTENT (documented accepted risks — not re-flagged as new candidates)

1. **(#23/#19) Marker authenticity binding absent (CWE-345).** `verify_resolve.py:218-232` documents that `results_dir` / `vulnfix_key` / `finding_id` are consumed without authenticity binding and that issue-authorship restriction is delegated to the wrapping layer. SG-4 NAV re-flagged it as candidate A22/A26 per capability-test-before-dismiss; I concur with that disposition and do not duplicate it here. VULN-002 above is a *distinct sink* of the same root cause (verdict dispatch, not report selection) and survives independently of how 2b rules A22/A26.
2. **(#25) Owner-scoped token path prefixes.** `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) authorizes the *owner* segment of each alias URL — broader than the alias repos themselves, and deliberately so per the docstring. The gate is fail-closed (`_url.py:116-119`); the residual (an attacker-steered clone of another private repo under an authorized owner puts that repo's content into the run locally) stays inside the operator's trust boundary.
3. **(shared) Pattern-based redaction.** `redact()` enumerates token formats; the residual is documented as VULN-012 at `_url.py:45-47`. Verified the enumerated patterns do cover the tokens this path actually handles (`x-access-token:<pat>@host` in argv/error rendering at `issues_remote_report.py:73-77` and `clone.py` error paths).

## CROSS-CLASS summary (inputs reaching other groups' sinks)

- #19 → `verify_post.py:168-170` — INJ (CWE-79, archival repost of raw body).
- #19/#20 → markers → `verify_resolve.py:236` report selection — NAV (CWE-345) [SG-4 A22/A26].
- #21 → `verify_refs.py:132-138` LLM prompt — INJ (prompt injection; boundary neutralization at `verify.py:966-971`).
- #23 `results_dir` → `verify_resolve.py:249-253` / `issues_remote_report.py:245-263` — INJ/NAV (CWE-22) — verified hardened (SAFE for that vector).
- #24/#25 → `verify_resolve.py:89-99` — NAV (CWE-918 SSRF gate — present and enforced).
- #25 → `clone.py:118-119` — INJ (CWE-88 argv) — guards verified present (`--` separator, option-reject, hex-SHA gate).
- #26 → skill session input — INJ (prompt injection) — SG-2 scope.

## Absent-input / CVB analysis

Every security-relevant gate fails **closed** when its input is missing — no Conditional Validation Bypass found:
- Empty/absent issue list → exit 2 (`verify.py:157-163`). Malformed URL → exit 1 (`verify.py:166-172`). Heterogeneous hosts → exit 1 (`verify.py:188-193`).
- Absent `scan_token` → exit 3 (`verify.py:174-180`). Absent `reports_token` → hard `RemoteReportError` (`issues_remote_report.py:198-202`).
- Absent markers → `MarkerExtractionError` → run aborts (`verify_extract.py:127-130`, `verify.py:203-205`).
- Absent comments → pre-flight skipped (`verify.py:869-874`) — the pre-flight is an optimization, not a security check; the skill-side R2 net still runs.
- Absent events → fallback to `issue.closed_at` (`verify_extract.py:191`).
- Absent edits → body used as-is (documented reconstruction semantics, `_body_reconstruct.py:72-74`).
- `body_tampered` false → archival comment simply omitted; verdict path identical (no conditional security skip).
- No rate-limit/attempt counters exist in this path → no CWE-307 counter-scope surface.
- Authentication branch enumeration: the only credential branches are *outbound* (`api_key` vs `bedrock_oauth`, `config.py:412-441`; `scan` vs `reports` roles). Role separation verified: the verify client, target clone, and additional-repo clones use the `scan` role (`verify.py:174,311,904`); only the publish-destination download uses `reports` (`issues_remote_report.py:198`). No inbound auth branch exists.

## Negative results (class checks performed, no finding)

- **Race conditions**: no attacker-reachable concurrency. All fetches are sequential (`verify.py:506`), clone dispatch is a blocking sequential loop (`verify.py:997`), scratch dirs are per-run, and the report workdir is `mkdtemp`-unique. `stage_report`'s `rmtree`-then-`copytree` (`verify_resolve.py:248-253`) is TOCTOU-shaped but operates on agent-owned, single-writer paths. The only race found (same-second `run_id` collision, `verify.py:767-779`) requires the local operator to launch two runs in one second — inside the local trust boundary.
- **Cache/State isolation**: the only "cache" is clone reuse at `clone.py:83-88`, keyed two-level (sanitized hint dir, `verify.py:1011` + `_sanitize_clone_subdir`; URL basename, `clone.py:44-53`). Because sanitized hints are 1:1 char maps, two *different* URLs collide only if their sanitized hints are byte-identical — which forces the URLs to differ only in separator-class characters, and every such variant either fails the host allow-list, parses to a different path, or fails to clone. `make_client` pins the token into headers at construction (`_github_verify.py:591-599`), contradicting the broker's no-cache contract (`token_client.py:23-27`) — but a rotated-away token only yields 401s (fail-closed availability), never unauthorized access.
- **Credential scope**: `inject_token` verified line-by-line — fail-closed on scheme/userinfo/host/path-prefix; case-sensitivity of `_path_is_authorized` fails closed; token attachment consistently keyed to the operator-chosen issue host; no cross-role token use.
- **Crypto**: TLS verification defaults ON with an optional CA-bundle path only (`auth.py:37-42`, `config.py:469-473`) — no `verify=False`/`NODE_TLS_REJECT_UNAUTHORIZED` equivalent anywhere in `agent/` (grep verified). ULID randomness uses `secrets.token_bytes` (`audit.py:80`). No MD5/SHA1/DES/RC4, no hardcoded secrets, no pickle/yaml.load/eval/exec in the audited scope (grep verified). `hashlib.sha256` is used only for fallback dir naming — appropriate.
- **Prototype pollution**: N/A (Python; no recursive merge of attacker data into object prototypes; `_coerce_sources` builds plain dicts consumed by value).
- **Integer overflow**: N/A (Python arbitrary-precision; byte/page caps are int comparisons; no allocation sizing or array indexing from user integers).
- **ReDoS**: all regexes in scope are linear (no nested quantifiers): marker regexes (`verify_extract.py:77-92`), `_URL_LIKE_RE`/`_TIMESTAMP_RE` (`verify_resolve.py:46`, `_github.py:17`), `_COMMIT_SHA_RE` (`clone.py:28`), redaction patterns (`_url.py:16-24`), `_VULN_ID_RE` (`audit.py:699`). `_extract_json_block`'s brace walker is a single linear pass (`_llm.py:203-246`).
- **Informational note (not a numbered candidate — not tied to an attacker-controlled inventory input)**: the GitHub token transits process argv (`x-access-token:<token>@host`, `clone.py:98-119`), readable via `ps`/`/proc` by any local principal; the threat model already places local shell at the trust boundary.

## Completeness check

All nine assigned inputs (#18–#26) carry a disposition above: #18 SAFE, #19 SAFE (+2 cross-class), #20 SAFE, #21 SAFE (+1 candidate via #24, +1 cross-class), #22 CANDIDATE VULN-003, #23 CANDIDATE VULN-002 (+SAFE path-vector, +cross-class), #24 CANDIDATE VULN-001 (+SAFE cache-key, +cross-class), #25 CANDIDATE VULN-001 sink (+SAFE credential scope, +cross-class), #26 SAFE (+cross-class note).

**LOG candidates: VULN-001 (CWE-400, Medium), VULN-002 (CWE-1050 verdict-dispatch collision, Medium), VULN-003 (CWE-1050 narrative-window curation, Low).**
