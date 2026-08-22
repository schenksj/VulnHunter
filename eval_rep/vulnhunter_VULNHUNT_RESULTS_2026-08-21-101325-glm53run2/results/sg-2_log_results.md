# SG-2 LOG trace results (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow)

Entry point group: `--mode=verify <issue-url>...` → `run_verify` (verify.py:132) → `run_verify_session` (verify_runner.py:240) → `post_dispositions` (verify.py:1087). Production-reachable (`__main__.py:1133` dispatches `run_verify`; no env gates).

Attacker model (per partition): inputs #31/#32 are 2nd-order (driven by scanned-repo content and issue comments authored by any GitHub principal — no authorship check); #23 is remote-unauth (issue-body markers). Documented baseline capability: attacker can cause arbitrary text to enter the verify pipeline and influence model output.

File scope traced: verify_runner.py, verify_post.py, build_settings.py, _stream_events.py (+ shared nodes config.py, auth.py, _github_verify.py, _llm.py; traced through verify.py, verify_extract.py, verify_resolve.py, verify_refs.py, clone.py, issues_remote_report.py, audit.py, _url.py, verify_disposition.schema.json as needed).

---

## Per-input dispositions

### #31 — SDK session stream (model output: assistant/tool/task messages)

Traced flows:
1. **verify_runner.py:297-315** `receive_response()` events → `_dispatch_event` (verify_runner.py:337-404) → shared `_log_*` helpers (_stream_events.py:229-429) → `logger` (stdout/structured log).
2. **verify_runner.py:300-302** file log (`agent.log`) — one line per event via `_event_summary` (verify_runner.py:407-427): class name / task_id / cost only, no message content.
3. **runner.py:1025-1192** (scan-mode twin) — same `_log_*` helpers via `_stream_events`.

**SAFE (#31, log-output sinks — CWE-532 defense verified).** Every string-bearing sink applies `_redact` (_url.py:28-48: basic-auth URL, `Authorization: Bearer/token`, `?access_token=`/`&token=`, raw `ghp_/gho_/ghu_/ghs_/ghr_/github_pat_/sk-ant-` prefixes): TextBlock prose per line at _stream_events.py:255; all previews/tool-briefs via `_truncate` → `_redact` (_stream_events.py:75-84); tool results at :291-313. The file log is content-free by construction (_event_summary). The realistic in-context secret (tokenized clone URL in `.git/config`, which the model can Read) is exactly the basic-auth form `redact()` masks. Residual risk for novel token formats is pre-documented in-code as VULN-012 (_url.py:45-47) — re-confirmed, not re-flagged.
**SAFE (#31, race conditions).** Single asyncio coroutine; no check-then-act on shared security state. `agent_names_by_tool_use_id`/`agent_names_by_task_id`/`last_turn_ts` (verify_runner.py:286-288) are append-only dicts mutated only by the single event loop — no concurrent readers. No read-modify-write on any counter that gates a security decision.
**SAFE (#31, resource exhaustion).** No #31-derived value reaches an allocation size, array index, or loop bound. `accumulate_result` (_stream_events.py:459-466) sums Python ints (unbounded precision — no CWE-190). Message count is a counter, not an allocation.
**Note (design intent):** runner.py:547-548 logs token prefix (8 chars) + suffix (4 chars) — DEBUG-gated only, with in-code rationale; masked partial disclosure, accepted. Not #31-driven (it precedes the session).

### #32 — LLM JSON outputs (findings / dedup decisions / dispositions / refs extraction)

Traced flows:
- **(a) Dispositions:** skill writes `verify_disposition.json` → `classify_output` (verify_runner.py:156-234) → jsonschema Draft202012 validation against `verify_disposition.schema.json` (verdict enum, `VULN-\d{3}` finding_id, `issue_comment` minLength 1, additionalProperties:false) → `_verify_entry_count` (verify.py:1069-1084) → `_post_dispositions` (verify.py:1087-1166) → `post_disposition` (verify_post.py:107-221) → `post_comment`/`reopen_issue` (_github_verify.py:546-585).
- **(b) Refs extraction:** `extract_cross_repo_references` (verify_refs.py:109-199, via `_llm.call_json` _llm.py:383-473) → `_process_clone_request` (verify.py:974-1033) → `clone_additional_repo`/`shallow_clone` (verify_resolve.py:125-159, clone.py:56-167) → `state.additional_repos` → `build_kickoff_prompt` (verify_runner.py:118-153).
- **(c) Audit:** disposition `rationale`/`verdict` → `_emit_verify_dispositions` (verify.py:661-727) → audit.py builders → JSONL.

Dispositions:
- **CANDIDATE (#32-flow-a, `verify_post.py:150-157` → `_github_verify.py:546-565`, CWE-532/CWE-200 credential disclosure via unredacted posted comment)** → [VULN-L1] below.
- **CANDID (#32-flow-a, `verify.py:1076`, CWE-670/logic — set-based entry-count check admits duplicate dispositions → duplicate posts under operator identity)** → [VULN-L3] below.
- **CANDIDATE (#32-flow-b, `verify.py:995-1033` clone fan-out, CWE-400 resource exhaustion — no count cap)** → [VULN-L2] below (SG-1 owns the dispatch trace; dedup at aggregation).
- **SAFE (#32-flow-c, audit sinks).** `rationale` → `evidence_text` is `_redact`-ed and truncated to 1000 chars (audit.py:567, 708-715); all strings walked through `_redact` recursively (audit.py:356-369); JSON serialization makes log/CRLF injection inert; `finding_id_for`/`_short_vuln` regex-coerce hostile ids (audit.py:138-155, 682-692); audit files created 0o600 (audit.py:327-347); ULID randomness uses `secrets.token_bytes` (audit.py:80 — secure RNG, CWE-338 negative).
- **SAFE (#32, serialization/parse).** `json.loads` + jsonschema validation before any consumption; malformed JSON → SCHEMA_INVALID → exit 1, no post (fail closed). `_extract_json_block` (_llm.py:203-246) is parse-only.
- **CROSS-CLASS (#32-flow-a, `verify_post.py:150-157`, INJ — CWE-79):** `issue_comment` posted verbatim below the attribution banner (no markup escaping). Already flagged by SG-4 (A33 cross-flag) — dedup.
- **CROSS-CLASS (#32-flow-a, `verify_post.py:190` → `_github_verify.py:578`, NAV — CWE-290):** attacker-steered verdict drives `reopen_issue`. Already flagged by SG-4 (A33) — dedup.
- **CROSS-CLASS (#32-flow-b, `clone.py:118-123` clone argv, INJ/NAV — CWE-88/918/441):** refs-driven clone dispatch is SG-1's assigned indirect-dispatch flow; guards verified in passing (`resolve_repo_hint` host allow-list verify_resolve.py:89-99; `_reject_option_like` + `--` clone.py:31-41,109,119; token path-prefix scoping _url.py:116-126).

### #23 — Issue-body markers (`vulnfix_key`, `finding_id`, `results_dir`)

Traced flows:
- `extract_markers` (verify_extract.py:109-145; regexes :77-95) → `_FetchedRecord.markers` (verify.py:591-600).
- `results_dir` → `_enforce_homogeneity` (verify.py:622-640) → `_make_run_id` (verify.py:767-779) → `_contained_run_dir` (verify.py:751-764) → `stage_report` (verify.py:323 → verify_resolve.py:201-255) → `download_named_report` (issues_remote_report.py:169-284).
- `finding_id` → `fixed_ids`/`by_finding` map (verify.py:340, 1104) → kickoff prompt, comment banner (verify_post.py:73-80), audit coercion.
- `vulnfix_key` → grep-verified **unused** downstream in the verify path (consumed only by the issues-stage dedup, issues_dedup.py — different partition).

Dispositions:
- **SAFE (#23 `results_dir`, LOG sinks).** Type/charset-constrained at extraction (`_RE_RESULTS_DIR` verify_extract.py:88-92; `..`/`/`/`\` rejected :95-140). Re-guarded sink-side: `_contained_run_dir` containment check (verify.py:758-764); `download_named_report` matches by exact `p.name == results_dir_name` after `rglob` — and the allowed charset `[A-Za-z0-9._-]` excludes all glob metacharacters (`*?[`), so the rglob cannot be steered (issues_remote_report.py:245-263). Download is a `--filter=blob:none --depth=1` sparse checkout of only `<owner>/<name>/*` — bounded (CWE-400 OK). No allocation/index/loop bound is derived from it.
- **SAFE (#23 `finding_id`, LOG sinks).** Regex-constrained `VULN-\d{3}` (verify_extract.py:80-82); used as dict key and rendered into the banner/audit after regex coercion (audit.py:149-155). No integer parsing (no CWE-190), no serialization sink.
- **NO-MATCH (#23 `vulnfix_key`) → no LOG-class sink.** Extracted, never consumed in the verify session/posting path. (The "extracted-but-never-verified authenticity" issue is NAV CWE-345 — SG-4 A22/A26, dedup.)
- **CROSS-CLASS (#23, `verify_resolve.py:236`/`verify.py:323`, NAV — CWE-345):** markers unbound to the finding under review (documented accepted-risk VULN-005/006). Already flagged by SG-4 (A22/A26) — dedup.
- **CROSS-CLASS (#23 `results_dir`, path traversal CWE-22, INJ/NAV):** hardened at three sites (verify_extract.py:88-95/136, verify.py:751-764, issues_remote_report.py:245-263); SG-1/SG-4 cover the class. Guards re-verified — no bypass found.

---

## Candidates

#### [VULN-L1] Verdict comment posted to GitHub without the redaction applied to every other model-output channel — credential-exfiltration path for the operator's scan_token
- **Input**: #32 — LLM disposition JSON `dispositions[].issue_comment` (2nd-order, attacker-steerable per documented baseline)
- **Class**: CWE-532 / CWE-200 (sensitive information exposure via unredacted outbound content)
- **Severity**: High (credential exposure across trust boundary; preconditions noted below)
- **Location**: vulnhunter-agent/agent/verify_post.py:150-157 (render + post); sink _github_verify.py:546-565
- **Gate 0 (intended behavior?)**: Posting the verdict narrative verbatim is the design — posting *secrets* is not. The codebase itself treats model-echoed credentials as a real threat: every other model-output channel applies `_redact` (logs: _stream_events.py:255, 75-84; audit: audit.py:356-369). The posting path omitting it is an inconsistency, not an intent.
- **Gate 1 (reachable?)**: Production path, the only posting flow: verify.py:1144 → verify_post.post_disposition → post_comment. Confirmed reachable (skipped only under `--no-post`).
- **Gate 2a (attacker-controlled?)**: `issue_comment` is model-authored; the partition threat model grants any GitHub principal commenting on the issue (or controlling scanned-repo content) influence over model output. The *secret value* is not attacker-controlled — it is the operator's `scan_token` — which is exactly what the attacker lacks and gains.
- **Gate 2b (sanitization?)**: None. `_render_verdict_comment` (verify_post.py:55-80) wraps with a banner only — no `redact()`, no escaping, no filtering. Contrast: audit.py:368 and _stream_events.py:255 both run `_redact` over the same class of content.
- **Gate 3 (new capability?)**: Attacker obtains the operator's `scan_token` (private-repo read credential) — a capability no existing path grants them. Concrete on-disk secret in model-readable scope: when `--commit` is supplied, `clone_target_repo` → `clone_at_commit` runs `git fetch --depth 1 -- <tokenized-url> <sha>` (verify.py:180-187 → clone.py:250-265, URL = `https://x-access-token:<scan_token>@<host>/...` via inject_token), and the token-scrub at clone.py:145-155 rewrites only `.git/config`'s origin — `.git/FETCH_HEAD` (written by `git fetch` with the URL used) retains the tokenized URL. The verify session grants the model Read/Glob/Grep over cwd (verify_runner.py:270-280; sandbox `allowRead: ["."]` build_settings.py:27; denyRead list at build_settings.py:24 does not cover the working tree — the skill cannot function otherwise). Verification caveat: read-only scan mode could not execute git to confirm FETCH_HEAD persistence; per Gate 2b methodology an unverified defense (git possibly redacting) is not credited. The redaction-gap finding stands independently of FETCH_HEAD: any secret entering model context rides this channel.
- **Entry Point**: `python -m agent --mode=verify <issue-url> [--commit SHA]`
- **Data Flow**: issue comment / repo content (attacker) → model steering → skill session reads `.git/FETCH_HEAD` (clone.py:250-265 residue, tokenized by inject_token _url.py:80-126) → `verify_disposition.json` `issue_comment` (model output, #32) → verify.py:1123 `entry.get("issue_comment")` → verify_post.py:150-157 (no redact) → _github_verify.py:546-565 POST to the issue (attacker-readable).
- **Root Cause**: The CWE-532 `redact()` defense exists for logs/audit but was never applied to the outbound GitHub comment — the one channel an *external* attacker can read. Combined with the unscrubbed tokenized fetch URL persisted in `.git/FETCH_HEAD` by `clone_at_commit`, this is a prompt-injection-to-credential-exfil chain.
- **Exploitability**: Requires (1) attacker comment/repo-content steering of the model (documented baseline), (2) model Reads `.git/FETCH_HEAD` and echoes it into `issue_comment`, (3) for the FETCH_HEAD vector specifically, operator use of `--commit`. No code-level defense exists at any step. Fix: apply `_url.redact` to `issue_comment_md` in `post_disposition` (verify_post.py:150) and scrub/avoid the tokenized URL in FETCH_HEAD (fetch via a configured remote or rewrite FETCH_HEAD post-fetch).

#### [VULN-L2] Unbounded additional-repo clone fan-out from LLM-extracted repo hints (CWE-400)
- **Input**: #32 — pre-flight refs extraction (`requested_sources[]`, verify_refs.py:109-199; system prompt explicitly says "Do not deduplicate — each distinct mention is one entry")
- **Class**: CWE-400 (unbounded resource consumption)
- **Severity**: Medium (DoS of the operator's verify runner: disk + network + wall-clock; requires only issue-comment access)
- **Location**: vulnhunter-agent/agent/verify.py:995-1033 (`_process_clone_request` loop); sink clone.py:118-123 (`git clone --depth 1`)
- **Gate 0**: Cloning referenced repos is the feature; the missing *cap on count* is the flaw. The codebase caps comment pages/bytes, event pages, and edit diffs for exactly this CWE-400 reason (config.py:264-270, _github_verify.py:34-42) — the clone fan-out was left uncapped.
- **Gate 1**: Production — called from `_preflight_clone_requests` (verify.py:901-913) on every verify run with comments.
- **Gate 2a**: Hints derive from attacker comments via the LLM extractor; comment volume per issue is capped at ~5 MB / 20 pages, which still admits hundreds-to-thousands of distinct resolvable hints (explicit URLs on the allowed host, or alias keys — the extractor is told to flag every explicit URL).
- **Gate 2b**: Host allow-list (`resolve_repo_hint`, verify_resolve.py:89-99), alias-exact-match, token path-prefix scoping (verify_resolve.py:103-122), and `_sanitize_clone_subdir` (verify.py:1036-1063) all constrain *where* clones go and *whether* the token attaches — none constrains *how many*. Dedup is only by resolved clone path (`local in state.additional_repos`, verify.py:1030) — distinct repos are distinct clones. Per-clone timeout (default 300 s) bounds each clone, not the count; clones run sequentially, so N hints ≈ N × (clone time + size) of work, and scratch dirs persist by design (config.py:238-241 "Left in place after the run for forensics").
- **Gate 3**: Attacker gains unbounded consumption of the runner's disk/network/time (e.g. hundreds of shallow clones of the largest repos on the allow-listed host) — not obtainable via any capped path. Not eliminable as self-only: it exhausts the *operator's* container.
- **Entry Point**: `--mode=verify` with any issue whose comments contain many distinct repo references.
- **Data Flow**: attacker comments (#21, SG-1) → `_build_preflight_text` (verify.py:921-952) → `extract_cross_repo_references` (verify_refs.py:145, LLM JSON output #32) → `_process_clone_request` (verify.py:997 `for entry in sources:` — no cap) → `clone_additional_repo` → `shallow_clone` subprocess per entry (clone.py:118-123) → disk under `run_dir/additional_repos/`.
- **Root Cause**: The verify path's CWE-400 hardening covered fetch pagination but not the derived clone count; the LLM extractor is instructed to enumerate every reference without a limit and the dispatcher clones every resolvable one.
- **Exploitability**: Practical: post comments containing N distinct allowed-host repo URLs; each becomes a clone. Severity bounded by what the allow-listed host exposes. Fix: cap `len(state.additional_repos)` (and `sources`) at a config-governed maximum, mirroring `max_comment_pages`.
- **Note**: SG-1 owns the dispatch flow (its input #24); recorded here because the fan-out is driven by an `_llm.call_json` output (#32) and is a LOG-class sink. Aggregation dedups.

#### [VULN-L3] Set-based disposition entry-count check admits duplicate entries → duplicate comments/reopens posted under operator identity (CWE-670)
- **Input**: #32 — `verify_disposition.json` `dispositions[]`
- **Class**: CWE-670 (incorrect enforcement of a one-entry-per-finding invariant — logic flaw)
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/verify.py:1069-1084 (`_verify_entry_count`); sink verify.py:1107-1165 / verify_post.py:150-157, 190
- **Gate 0**: The check's own docstring says "Ensure the disposition has exactly one entry per fixed ID" — duplicates violate the intended invariant, so this is a broken security/consistency check, not a feature.
- **Gate 1**: Production — runs on every successful verify session (verify.py:387).
- **Gate 2a**: `dispositions[]` is model output (#32), attacker-steerable; schema allows repeated `finding_id` (array has `minItems: 1` but no uniqueness constraint — verify_disposition.schema.json:61-66, 99-105).
- **Gate 2b**: `got_ids = {d.get("finding_id") for d in dispositions}` (verify.py:1076) is a *set* — a payload `[VULN-001, VULN-001, VULN-002]` against `fixed_ids=[VULN-001, VULN-002]` passes (`{VULN-001, VULN-002} == {VULN-001, VULN-002}`). No other guard rejects duplicates: `_post_dispositions` iterates the raw list (verify.py:1107) and `by_finding.get(finding_id)` returns the same record for each duplicate → N verdict comments, N archival comments, N reopens on one issue; duplicate audit events.
- **Gate 3**: Volume amplification only (comment spam under the operator's GitHub identity + duplicate audit trail rows); content is already steerable per baseline. Borderline — recorded as Low for Phase 2b triage; the invariant the check exists to enforce is demonstrably not enforced.
- **Entry Point / Data Flow**: disposition file → verify_runner.classify_output (schema passes) → `_verify_entry_count` (set equality passes) → `_post_dispositions` loop posts per array entry.
- **Root Cause**: Count-check compares id *sets* instead of list-vs-set cardinality; schema lacks `uniqueItems` semantics for `finding_id`.
- **Exploitability**: Requires model steering to emit a duplicated entry; trivially fixed (`len(dispositions) == len(fixed_ids)` plus set equality, or a uniqueness check in `_verify_entry_count`).

---

## Negative checks (class group, no findings)

- **CWE-295 (disabled TLS validation): negative.** `resolve_verify` (auth.py:37-42) returns only `True` or a CA-bundle path — never `False`; TLSConfig has no insecure flag (config.py:58-59, 469-471). Used by `make_client` (_github_verify.py:591-599) and OAuthTokenManager (auth.py:68, 82). `NODE_TLS_REJECT_UNAUTHORIZED` is *blanked* (build_settings.py:88) — clearing an inherited value, not disabling validation (Node disables only on `"0"`). No `verify=False`/`CERT_NONE` anywhere in the package.
- **Hardcoded secrets / weak algorithms / insecure RNG: negative.** No hardcoded credential literals (grep over agent/*.py); only sha256 used (verify.py:1061, issues_extract.py:121); randomness via `secrets` (audit.py:80, issues_dedup.py:147). `vulnfix_key` = sha256[:16] (64-bit) — adequate preimage resistance for a dedup marker (targeted forgery ≈ 2^64).
- **Cache/state isolation: negative.** No cached authorization decisions or session state shared across callers. OAuthTokenManager caches the Anthropic bearer in-process only (auth.py:70-78), single-tenant CLI. Clone reuse (`shallow_clone` target.exists → reuse, clone.py:83-87) is per-run under `run_dir`; report downloads use fresh `mkdtemp` per call.
- **Race conditions: negative.** `run_verify` is a single coroutine; clones/downloads are blocking subprocess/HTTP calls; audit writes are synchronous with an idempotency flag (`_audit_emitted_completed`, verify.py:236-249). No check-then-act, read-modify-write, fire-and-forget, or cross-API TOCTOU on security state. `_request_with_retry`'s 429/5xx handling is not a security counter (no CWE-307 surface — no attempt counter gates auth).
- **Integer overflow (CWE-190): negative.** Python arbitrary-precision ints throughout; no user-controlled value feeds an allocation size, array index, or native-length field. `int(body.get("expires_in", ...))` (auth.py:109) tolerates hostile values by refreshing early — availability nit only.
- **Prototype pollution: N/A** (no JS in production paths).
- **Rate-limit/counter scope bypass (CWE-307): N/A** — no rate limit or attempt counter exists in the verify path to scope-bypass.

## Absent-input analysis (CVB)

All fail closed — no Conditional Validation Bypass found:
- Markers absent/malformed → `MarkerExtractionError` → exit 1 before any staging/posting (verify_extract.py:127-130, verify.py:203-205).
- Disposition file absent → `OutputKind.EMPTY` → exit 1, no post (verify_runner.py:172-179, verify.py:374-383).
- Disposition schema-invalid → `SCHEMA_INVALID` → exit 1, no post (verify_runner.py:196-234).
- Empty `issue_comment` → `ValueError` → POST_FAILED → exit 1 (verify_post.py:139-142, verify.py:1155-1164).
- `vulnfix_key` absent alone → same fail-closed marker error (all three markers required together).

## Authentication branch enumeration

Outbound-only credential branches: `api_key` vs `bedrock_oauth` (config.py:412-441; auth.py:116-126) and `scan` vs `reports` GitHub token roles (verify.py:174, issues_remote_report.py:198). Both Anthropic branches cryptographically authenticated upstream (API key / OAuth client-credentials POST over TLS-verified transport, auth.py:82-92); neither asserts an inbound identity. No inbound auth exists to enumerate (Phase 1 threat model: all-NONE). No weaker-credential branch introduced by the verify session/posting path.

## Summary

| Input | Disposition |
|---|---|
| #31 (session stream) | SAFE — all log sinks `_redact`-ed or content-free; no race/allocation sinks; residual VULN-012 pre-documented |
| #32 (LLM JSON) | CANDIDATE ×3 — [VULN-L1] CWE-532/200 unredacted posted comment (High); [VULN-L2] CWE-400 unbounded clone fan-out (Medium, SG-1 dedup); [VULN-L3] CWE-670 duplicate-disposition check (Low). Audit sinks SAFE. CROSS-CLASS: CWE-290/CWE-79 → verify_post.py:150,190 (SG-4 A33, dedup); clone argv → SG-1 |
| #23 (markers) | SAFE for LOG (charset+containment+exact-name guards at verify_extract.py:88-95/136, verify.py:751-764, issues_remote_report.py:245-263); `vulnfix_key` NO-MATCH (unused in verify path); CROSS-CLASS: CWE-345 → verify_resolve.py:236 (SG-4 A22/A26, dedup); CWE-22 hardened |

- LOG CANDIDATEs: VULN-L1 (High), VULN-L2 (Medium), VULN-L3 (Low).
- SAFE: #31 (all sinks), #32 audit/parse sinks, #23 `results_dir`/`finding_id`.
- NO-MATCH: #23 `vulnfix_key`.
- CROSS-CLASS: #32 → INJ (CWE-79) + NAV (CWE-290) at verify_post.py:150-157/190; #23 → NAV (CWE-345) at verify_resolve.py:236; #32-flow-b → INJ/NAV clone argv (SG-1 scope).
