# SG-4 LOG Trace Results (verify mode)

Class group: Logic/Crypto — race conditions, cache isolation, credential scope, resource exhaustion (CWE-400), prototype pollution, crypto issues (CWE-295/327/532), integer overflow (CWE-190), deserialization, logic flaws.
Inputs: #2-4, #15-17, #21-25, #27-#31, #45. Entry point EP-B (`--mode=verify` → `run_verify`, dispatched at `vulnhunter-agent/agent/__main__.py:1133-1143`).

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Paths below are relative to `vulnhunter-agent/` unless noted.

## Summary

| Input | Disposition |
|---|---|
| #2 CLI `targets` (issue URLs) | SAFE (local operator trust; per-issue work capped) |
| #3 CLI `--config` | SAFE (local operator trust) |
| #4 CLI `--model` | SAFE (model-selection string; no LOG sink) |
| #15 CLI `--commit` (SHA) | SAFE (type-constrained hex SHA) |
| #16 CLI `--scratch-dir` | SAFE (containment-checked, local trust) |
| #17 CLI `--no-post`/`--no-reopen` | DESIGN-INTENT (documented dry-run switches; fail toward fewer effects) |
| #21 env `VULNHUNT_AGENT_CONFIG` | SAFE (local operator trust) |
| #22 env `VULNHUNT_<SECTION>_<KEY>` | SAFE (operator trust anchor; TLS cannot be disabled via config) |
| #23 env `ANTHROPIC_API_KEY` | SAFE (CWE-532 checked: never logged; passed only to child-process env) |
| #24 TOML config `raw` | SAFE (operator trust anchor; no hardcoded-secret defaults; tomllib is a safe parser) |
| #25 broker JSON token files | SAFE (local broker trust; stale/expired token fails closed at GitHub 401) |
| #26 OAuth `access_token`/`expires_in` | SAFE (Gate 3: malicious token endpoint gains no new capability) |
| #27 issue title/body/state/state_reason | SAFE for LOG/CWE-400/ReDoS (empirically linear regex; bounded flow) + DESIGN-INTENT note on markers + CROSS-CLASS (INJ) note |
| #28 issue comments (body, author) | **CANDIDATE LOG-1** (CWE-400 unbounded additional-repo clone fan-out) + **CANDIDATE LOG-3** (cache-key collision in clone staging) + direct-accumulation SAFE (caps cited) |
| #29 issue events (event, actor, commit_id) | SAFE (pagination capped; fields feed only close-timestamp selection) |
| #30 GraphQL userContentEdits diffs | SAFE (per-edit 200KB + cumulative 5MB caps; reconstruction bounded) + DESIGN-INTENT note folding into accepted marker risk |
| #31 `Link: rel="next"` pagination URLs | **CANDIDATE LOG-2** (CWE-441 credential-scope: token-bearing client follows unvalidated next URL) — same sink as NAV CANDIDATE 2; credential-scope half claimed here + CROSS-CLASS (NAV, SSRF) |
| #45 issue-body markers (issue_intake.py) | SAFE for LOG (SHA-256 idempotency marker by design; regexes linear) + CROSS-CLASS (NAV, CWE-22: unconstrained results-dir charset) |

Empirical evidence gathered: marker regexes benchmarked for catastrophic backtracking — worst case (200KB crafted body) = 2.6 ms for `_RE_RESULTS_DIR` (verify_extract.py:88-92), 5.3 ms for the intake variant (issue_intake.py:40-42). Linear behavior confirmed; CPython's literal-prefix search plus no nested quantifiers rule out ReDoS at any reachable body size.

---

## Local / config-trust inputs (#2-4, #15-17, #21-25)

Per the partition threat model, the local CLI user is full trust and the attacker does NOT control operator identity, tokens, config, or env. Gate 2a (attacker-controlled?) fails for every input in this group unless a remote-content channel re-enters — none does.

### Input #2 — CLI positional `targets` (issue URLs)
- **SAFE** (input #2). Operator argv. `parse_issue_url` (`_github_verify.py:123-182`) shape-validates and `issue_host` (:185-191) + the single-host check (`verify.py:188-194`) constrain all API traffic. For my class group: the issue COUNT drives sequential fetches, but each per-issue fetch is CWE-400-bounded (`max_comment_pages`/`max_timeline_bytes`/`max_event_pages`/`max_edit_diff_bytes`/`max_edit_total_bytes`, `_github_verify.py:38-42`), and `_enforce_homogeneity` (`verify.py:622-640`) further constrains a run to one repo + one scan. Operator chooses the workload; no remote attacker scales it.

### Input #3 — CLI `--config` path
- **SAFE** (input #3). Operator-authored path; missing file raises `FileNotFoundError` (`config.py:338-341`). Contents dispositioned as #24.

### Input #4 — CLI `--model`
- **SAFE** (input #4). Flows to `model_override` → `run_verify_session` model selection, autocompact pct (`build_settings.py:35-44`), and audit `model_version` (`verify.py:225`). No LOG-class sink. (Note: the preflight refs call at `verify_refs.py:145` uses `config.anthropic.model`, ignoring the override — cosmetic inconsistency, not security.)

### Input #15 — CLI `--commit` (SHA)
- **SAFE** (input #15). Type-constrained before any sink: `_COMMIT_SHA_RE` (`clone.py:28, 205-208`) admits only 7-40 hex chars — no integer-overflow surface (Python arithmetic), no crypto misuse, no argv injection (CWE-88 guard + `--` separators at `clone.py:250-259`).

### Input #16 — CLI `--scratch-dir`
- **SAFE** (input #16). Local path override; `_contained_run_dir` (`verify.py:751-764`) asserts containment of `run_dir` under the resolved scratch root before `mkdir`. Local operator trust.

### Input #17 — CLI `--no-post`, `--no-reopen`
- **DESIGN-INTENT** (input #17). Documented dry-run switches (`__main__.py:263-272`). They only *suppress* outbound effects (verdict-comment post, reopen) — they never skip a validation and never widen a trust decision; the fail direction is toward fewer effects. Not a conditional-validation-bypass shape.

### Input #21 — env `VULNHUNT_AGENT_CONFIG`
- **SAFE** (input #21). Local env var → config path resolution (`config.py:344-349`); missing file fails loudly. Operator trust.

### Input #22 — env `VULNHUNT_<SECTION>_<KEY>` overrides
- **SAFE** (input #22). Process environment, set by whoever launches the agent. Crypto-relevant check: the config schema has no TLS-disable knob — `TLSConfig` exposes only `ssl_cert_path` (`config.py:77-80, 498-502`) and `resolve_verify` (`auth.py:53-58`) returns either `True` or a CA-bundle path, never `False`. `NODE_TLS_REJECT_UNAUTHORIZED` is set to `""` in child settings (`build_settings.py:135`) — Node only disables validation on the literal `"0"`, so this cannot weaken TLS. CWE-295 not reachable via config.

### Input #23 — env `ANTHROPIC_API_KEY`
- **SAFE** (input #23). Resolved at `config.py:444-446`; flows solely into `build_claude_settings` → child-process env `ANTHROPIC_API_KEY` (`build_settings.py:181`) via the SDK options object. CWE-532 sweep: the settings JSON (which embeds the key) is never written to `log_path` — `verify_runner.py:290-293` writes only the prompt (paths) and terse one-line event summaries (`_event_summary`, :407-427); `_llm.py` logs model names, retry counts, and error text only; the clone path logs only `redact()`ed URLs (`clone.py:90, 128, 135`). No logging call adjacent to the key anywhere in the partition.

### Input #24 — TOML config file `raw`
- **SAFE** (input #24). Operator-owned trust anchor. No hardcoded secret defaults (all token/api-key defaults are empty strings — `config.py:611-612, 444-446`); `tomllib` is a safe parser (no deserialization of executable objects); required-field checks fail closed (`config.py:396-409`).

### Input #25 — broker JSON token files
- **SAFE** (input #25). Read at `token_client.py:96-112`; trust level "file (broker dir)" — an external local process the operator configures, explicitly outside attacker control per the threat model. Credential-scope observations, all fail-closed:
  - `expires_at` is never consulted — a stale token is used until GitHub rejects it with 401 → `GitHubVerifyError` → exit 3/1. No bypass, no escalation.
  - `get_github_token("scan", ...)` is called ONCE at `verify.py:174` and baked into client headers rather than using the per-request `BrokerTokenAuth` (`token_client.py:67-93`) — a long verify run may use a superseded token; impact is 401 failure (fail closed), not unauthorized access. Contract deviation, not a vulnerability.
  - Token-to-host scoping is enforced downstream by `inject_token` (`_url.py:80-126`): host match (case-insensitive) + path-prefix authorization with delimiter-safe comparison (`candidate == prefix or candidate.startswith(prefix + "/")`, `_url.py:75`) — no prefix-confusion ("acme" does not authorize "acme-evil/repo").

---

## Remote-content inputs (#26-#31, #45)

### Input #26 — OAuth `access_token`, `expires_in` (bedrock_oauth mode)
- **SAFE** (input #26). Trace: `auth.py:133-148` parses the token-endpoint response; `access_token` → `OAuthTokenManager` cache → `build_claude_settings` env `ANTHROPIC_AUTH_TOKEN` (`build_settings.py:146`); `expires_in` → `int()` → `self._token_expiry` with a 0.9 safety factor.
  - Race-condition check: `get_valid_token`/`_refresh` are fully synchronous with no await points; the manager is used from a single asyncio task per stage (`verify.py:343, 882`). No concurrent-refresh/double-fetch race exists.
  - Cache-isolation check: the cache holds one bearer per manager instance, per run; there is no cross-tenant or cross-identity cache. A huge `expires_in` extends the cache window, but the cache only serves the same caller that already held the token — no revocation boundary is crossed in-process (the issuer is the token endpoint itself).
  - `int(body.get("expires_in", ...))` raises `ValueError` on a non-numeric value — an unhandled crash (fail closed) from a hostile endpoint. Negative values produce immediate re-refresh churn only.
  - Gate 3: a malicious token endpoint already controls token issuance; steering `expires_in` grants no capability beyond refusing or corrupting service, which it already has. Eliminated.

### Input #27 — issue `title`, `body`, `state`, `state_reason`
- **SAFE** for LOG (input #27), with evidence:
  - CWE-400/ReDoS: the body's only processing sinks are the three marker regexes in `extract_markers` (`verify_extract.py:109-145`) and the archival-comment POST (`verify_post.py:168-170`). Benchmarked worst cases: 65,536-char crafted body = 0.8 ms; 200,027-char = 2.6 ms (linear — no nested quantifiers; the `<!--` literal prefix enables CPython's fast literal scan). The reconstructed body is additionally capped at `max_edit_diff_bytes` = 200 KB during accumulation (`_github_verify.py:509-521`). No amplification sink: the archival POST is size-symmetric to the input.
  - `state`/`state_reason`: only gate the skip-open branch (`verify.py:508-518`); missing/empty values classify as "not closed" → issue skipped → fail closed.
  - `title` is carried on `FetchedIssue` but unused by any verify-path sink.
- **DESIGN-INTENT note** (input #27, markers): body markers (`vulnfix-key`, `vulnhunt-finding-id`, `vulnhunt-results-dir`) steer which report and finding get verified with **no authenticity binding** to the finding under review. This is explicitly documented as accepted risk VULN-005/VULN-006 at `verify_resolve.py:218-233` (CWE-345), with the operator-side wrapper named as the enforcing layer. Folded into NAV CANDIDATE 1 (see `sg-4_nav_results.md`); not re-flagged here.
- **CROSS-CLASS** (input #27 → INJ): the reconstructed original body is posted verbatim as an agent-identity GitHub comment (`verify_post.py:168-170`), and the LLM-derived verdict markdown is posted under the same identity (:150-157). The attribution banner (:55-80) frames provenance but the markdown content itself lands under the bot identity — stored content-spoofing surface for the INJ group to evaluate.

### Input #28 — issue comments (`body`, `author`)
- Direct-accumulation sinks are **SAFE** (capped): `list_comments` stops at `max_pages=20` pages or `max_timeline_bytes=5 MB` cumulative body bytes (`_github_verify.py:283-330`, config `config.py:813-819`). The preflight text is assembled from those already-bounded bodies (`verify.py:921-952`), so the LLM input is bounded too.
- **CANDIDATE LOG-1** — see Candidates section: the comment-driven preflight reference extraction fans out into an **uncapped number of `git clone` subprocesses** of attacker-chosen allow-listed-host repos (CWE-400).
- **CANDIDATE LOG-3** — see Candidates section: cache-key collision in the additional-repo staging directory (two distinct sources can silently share one checkout).
- **CROSS-CLASS** (input #28 → INJ): comment bodies flow through `build_narrative`/`render_comments_file` (`verify_extract.py:194-326`) into `comments.md` and the LLM prompt, then into the verdict comment posted under the agent's GitHub identity — prompt-injection/markdown content surface for the INJ group (boundary neutralization at `verify.py:966-971` and `verify_extract.py:58-70` is marker-scoped only).

### Input #29 — issue events (`event`, `actor`, `commit_id`)
- **SAFE** (input #29). Pagination capped at `max_event_pages=20` (`_github_verify.py:352-381`). Fields feed only the close-timestamp selection (`_latest_close_timestamp`, `verify_extract.py:181-191`, a stable `max()` over ISO strings) and the comment-window filter. `commit_id` is parsed onto `IssueEvent` but consumed by no downstream sink in the partition. No LOG-class sink beyond the bounded fetch loop.

### Input #30 — GraphQL `userContentEdits` diffs
- **SAFE** (input #30). Bounded per CWE-400: `userContentEdits(first: 100)` caps node count; per-edit `diff` truncated to `max_diff_bytes=200 KB` with marker; accumulation stops at `max_total_bytes=5 MB` (`_github_verify.py:497-540`). `reconstruct_original` (`_body_reconstruct.py:43-92`) returns a single snapshot string — no unbounded allocation, no regex on diffs. The diagnostics logging at `verify.py:545-554` uses `%r` (single-line quoted literal) — no log-forging surface.
- **DESIGN-INTENT note** (input #30): the reconstruction returns the OLDEST edit snapshot, not the creation body. If the first edit *replaced* the markers with a different valid set, reconstruction yields the attacker's markers and marker extraction succeeds against them — a concrete instance of the documented VULN-005/VULN-006 accepted risk (no marker authenticity binding). The module docstring's fail-closed claim (`_body_reconstruct.py:23-28`) covers marker *removal* but not marker *replacement*; the impact is bounded by the same accepted-risk umbrella and NAV CANDIDATE 1. Recorded for Phase 2b awareness, not re-flagged as a separate LOG finding.

### Input #31 — `Link: rel="next"` pagination URLs
- **CANDIDATE LOG-2** — see Candidates section (credential scope: the scan-token-bearing httpx client requests the unvalidated `next_url`). This is the credential-scope half of the sink the NAV group recorded as its CANDIDATE 2 (CWE-441); both dispositions point at the same code (`_github_verify.py:329, :380`).
- **CROSS-CLASS** (input #31 → NAV): the `next_url` fetch itself is an unvalidated-URL request (SSRF-shaped; CWE-918) — NAV group's territory.
- Absent-input check: no `Link` header → `next_url is None` → pagination stops. Fails closed.

### Input #45 — issue-body markers via `vulnhunter-fix/scripts/issue_intake.py`
- **SAFE** for LOG (input #45):
  - Crypto: `compute_vulnfix_key` (`issue_intake.py:183-193`) is SHA-256 over public finding fields, used as a cross-scan idempotency/dedup marker — by design not a secret or authentication boundary (`references/idempotency-key-rule.md`; NAV results concur). No weak-algorithm or hardcoded-secret issue.
  - ReDoS: the intake regexes benchmark linear (200KB worst case: `_RE_RESULTS_DIR` intake variant = 5.3 ms).
- **CROSS-CLASS** (input #45 → NAV, CWE-22/glob): the intake `_RE_RESULTS_DIR` (`issue_intake.py:40-42`) captures `[^\s<>]+` — admitting `/`, `..`, and glob metacharacters — unlike the agent-side pattern which constrains the charset and rejects traversal tokens (`verify_extract.py:88-95, 136-140`). The unconstrained value reaches the in-place fix flow's report staging (`parse_issues.md:341` `RESULTS_DIR_NAME="$(jq -r .results_dir ...)"` → Step 4 report staging :328-439), a path-consumption sink. Suspected class: NAV (path traversal / glob injection in `rglob`-style lookups).
- Marker-trust itself is NAV CANDIDATE 3; not re-flagged here.

---

## Candidates

### [LOG-1] Unbounded additional-repo clone fan-out from attacker-controlled comments (CWE-400)
- **Input**: #28: issue comment bodies (any commenter on the target repo; also reachable via #45's fix-flow comments surface)
- **Class**: CWE-400 (Uncontrolled Resource Consumption) — unbounded allocation/work driven by user-controlled count
- **Severity**: Medium
- **Location**: `agent/verify.py:996-1033` (`_process_clone_request` loop — no count cap), fed by `agent/verify_refs.py:109-199` (extractor returns an uncapped list; system prompt instructs "Do not deduplicate — each distinct mention is one entry"), sink `agent/clone.py:118-123` (`git clone --depth 1 -- <url> <target>` per reference)
- **Gate 0 (intended behavior?)**: Pre-cloning cross-repo references is the designed feature, but the *unbounded count* is not: every other remote-content channel in this partition carries an explicit CWE-400 cap (`max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`, `max_edit_total_bytes` — `_github_verify.py:38-42`). The additional-repo channel got none. A cap-bounded version of the same feature would lose nothing intentional.
- **Gate 1 (reachable?)**: `run_verify` → `_preflight_clone_requests` (`verify.py:352`) → `_process_clone_request` (`verify.py:901`) — the production `--mode=verify` CLI path. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes. Comment bodies are remote-content ("any commenter" per the partition threat model). The extractor LLM's designed job is to faithfully echo explicit URLs from comments; the system prompt explicitly tells it not to deduplicate. Distinct mention *forms* (with/without `.git`, trailing slash, query strings, `git@` vs `https` shapes) each produce a distinct `repo_hint`, each of which stages its own clone.
- **Gate 2b (sanitization?)**: Host allow-listing exists (`resolve_repo_hint`, `verify_resolve.py:63-100`: URL-shaped hints must be on the issue host or `verify.allowed_clone_hosts`) and token attachment is path-prefix-scoped — but neither bounds the *number* or *aggregate size* of clones. No cap exists in `_coerce_sources`, `_process_clone_request`, `clone_additional_repo`, or `shallow_clone`. The 5 MB comment budget bounds the INPUT bytes, not the WORK: a ~50-byte URL mention supports ~10^5 references within budget; LLM output limits realistically admit hundreds per run.
- **Gate 3 (new capability?)**: A single comment can drive hundreds of sequential `git clone` subprocesses of attacker-chosen repos on the (always-allowed) issue host — each up to `clone_timeout_seconds` (default 300 s) of wall clock and attacker-repo-sized on disk (a GitHub repo can carry a multi-GB tree). No capped channel in the partition grants comparable disk/time consumption; the target-repo clone is one bounded operation. Resource exhaustion of the verify runner (disk fill → run failure; multi-hour stalls) from an unprivileged comment is a new capability.
- **Entry Point**: `--mode=verify <issue URLs>` (EP-B), pre-flight stage.
- **Data Flow**: commenter posts comment containing N distinct cross-repo URL mentions → `list_comments` (`_github_verify.py:268-330`, byte-capped but per-comment bodies pass through) → `_build_preflight_text` (`verify.py:921-952`) → `extract_cross_repo_references` (`verify_refs.py:109-161`, uncapped JSON list; "Do not deduplicate" instruction at :104-105) → `_coerce_sources` (`verify_refs.py:164-199`, no length cap) → `_process_clone_request` (`verify.py:996-1033`, loops over all entries; only dedupe is exact-hint/`ignored_hints`) → `clone_additional_repo` (`verify_resolve.py:125-159`) → `shallow_clone` (`clone.py:56-167`) → `git clone` subprocess per reference, disk write under `<run_dir>/additional_repos/`.
- **Root Cause**: The CWE-400 hardening applied to comments/events/edits was not extended to the reference-extraction channel that those comments feed; the clone fan-out degree is attacker-controlled and unbounded.
- **Exploitability**: High mechanism, bounded blast radius. Any commenter on an in-scope issue includes e.g. 300 lines each naming `https://github.com/<attacker>/<big-repo>?i=<n>` (or 300 distinct attacker repos). Each distinct hint string stages its own clone; the run stalls for hours or fills the disk. Failure of individual clones is non-fatal by design (`verify.py:1020-1029`), so the loop never aborts early.
- **Fix direction** (for Phase 2b): cap `len(sources)` in `_process_clone_request` (e.g. `verify.max_additional_repos`, default ~5-10), deduplicate by *resolved URL* rather than hint string, and add an aggregate clone-bytes/time budget mirroring `max_timeline_bytes`.

### [LOG-2] Scan-token-bearing client follows unvalidated `Link: rel="next"` URL (CWE-441 credential scope)
- **Input**: #31: `Link: rel="next"` pagination URLs (remote-content response header)
- **Class**: CWE-441 (Confused Deputy) / credential-scope; the URL-fetch half is SSRF-shaped (CWE-918, NAV group)
- **Severity**: Low (exploitation requires control of the API-server response — a compromised GitHub/GHE or equivalent; TLS is enforced, `verify_ssl` never false)
- **Location**: `agent/_github_verify.py:329` and `:380` (`url, params = next_url, None` → `_request_with_retry(client, "GET", url, ...)`), on the client built by `make_client` (:591-599) whose client-level headers include `Authorization: Bearer <scan_token>` (`_headers`, :115-120)
- **Gate 0**: Following pagination is the designed function; forwarding the credential to a *different origin than the one the operator pointed the run at* is not. A same-origin check would not remove any intended feature.
- **Gate 1 (reachable?)**: `list_comments`/`list_events` ← `_fetch_all_issues` (`verify.py:581-590`) ← `run_verify`. Production path. Reachable.
- **Gate 2a (attacker-controlled?)**: Per the partition threat model and trust-boundary table, response headers on the egress boundary are remote-content with "no content validation" (#31 explicitly listed under "Attacker controls"). In practice the emitter is the GitHub/GHE API server itself.
- **Gate 2b (sanitization?)**: None. `_next_link` (:384-395) extracts the URL between `<`/`>` and the caller requests it verbatim — no host allow-list, no origin pin against `api_base(host)`, no scheme check. Contrast: the sibling pagination in `issues_fetch.py` constructs `page` params against `api_base` and never follows Link headers (confirmed by NAV results; same finding on their side).
- **Gate 3 (new capability?)**: If the header is hostile, the full-scope GitHub scan token (Bearer) is transmitted to an attacker-chosen URL — credential disclosure across a trust boundary, plus the attacker chooses what JSON comes back (fed into the verify pipeline). Given the server-compromise prerequisite, tier Low per "findings requiring a compromised internal service as prerequisite".
- **Entry Point**: `--mode=verify` → issue/comments/events fetch.
- **Data Flow**: GitHub REST response `Link` header → `resp.headers.get("link")` (`_github_verify.py:311, :370`) → `_next_link` (:384-395) → `url = next_url` (:329/:380) → `client.request("GET", url)` on the token-bearing client (:291/:353) → Authorization header attached to the attacker-named origin.
- **Root Cause**: Application-level pagination reuses the authenticated client without re-asserting that the next URL stays on the API origin the run was scoped to.
- **Exploitability**: Low — requires the API server (or an equivalent header-injecting position) to emit a hostile Link header. Defense-in-depth gap, not an open remote exploit.
- **Fix direction**: validate `urlparse(next_url).hostname` equals the `api_base(host)` origin (and scheme https) before requesting; otherwise stop pagination.

### [LOG-3] Cache-key collision in additional-repo staging — distinct sources can share one checkout (cache isolation)
- **Input**: #28 (comment-derived `repo_hint` strings; same channel as LOG-1)
- **Class**: CWE-441-adjacent cache-isolation failure (class-file pattern: "cache key collision resistance — different field values producing the same key")
- **Severity**: Low
- **Location**: `agent/verify.py:1011` (`clone_root = additional_repos_dir / _sanitize_clone_subdir(hint)`) + `verify.py:1057` (`safe = safe[:80]` truncation) + `agent/clone.py:81` (`target = base / _derive_repo_name(repo_url)` — basename only) + `clone.py:83-87` (`if target.exists(): return target` — silent reuse) + `verify.py:1030` (`if local in state.additional_repos: continue` — path-keyed dedupe)
- **Gate 0**: Reusing an existing clone is an intended cache; two *different* sources aliasing to the same cache entry is not.
- **Gate 1 (reachable?)**: Same production pre-flight path as LOG-1. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes — the hint strings come from commenter-controlled prose via the extractor; the attacker chooses the URL forms they mention and the order (early comment → early extraction entry).
- **Gate 2b (sanitization?)**: The staging key is `(sanitized hint truncated to 80 chars, URL basename)`. Two hints whose sanitized forms agree on the first 80 characters, and whose URLs share the same final path segment, produce the SAME `target` directory; the second `shallow_clone` silently returns the first checkout, and `_process_clone_request`'s path-keyed dedupe (:1030) records it as resolved. No collision resistance exists between these two independently-derived key components. (On github.com this is hard to arrange — owner names are ≤39 chars so the owner segment stays inside the first 80 characters and sanitization is injective on GitHub's `[A-Za-z0-9-]` owner alphabet. It becomes constructible when `verify.allowed_clone_hosts` names a host with deep, attacker-writable path nesting — e.g., an internal GitLab with nested groups — where a hint can differ from the victim's reference only after character 80 while ending in the same basename.)
- **Gate 3 (new capability?)**: The verifier would read attacker-controlled code at a path it was told came from the developer's cross-repo reference — enabling a false FIXED verdict on a cross-repo claim. Not achievable absent the collision (normally each hint stages a distinct, host-allow-listed checkout).
- **Entry Point**: `--mode=verify` pre-flight (`_preflight_clone_requests`).
- **Data Flow**: attacker comment hint H2 and victim reference H1 → `_sanitize_clone_subdir(H1)[:80] == _sanitize_clone_subdir(H2)[:80]` (`verify.py:1036-1063`) → same `clone_root` → `_derive_repo_name(url1) == _derive_repo_name(url2)` (basename, `clone.py:44-53`) → same `target` → `target.exists()` → second clone returns FIRST repo's checkout (`clone.py:83-87`) → `state.additional_repos` contains one path for both references → skill reads it as the developer-cited source.
- **Root Cause**: The clone cache key is a truncated, sanitized hint plus URL basename — two lossy projections of attacker-influenced strings — with no uniqueness check against the resolved URL.
- **Exploitability**: Low (requires an allowed clone host with deep attacker-writable paths plus a >80-char shared prefix and matching basenames). Mechanism verified in source; exploit construction is environment-dependent.
- **Fix direction**: key the staging directory by a hash of the *resolved URL* (not the hint), or pass the resolved URL through `shallow_clone` with `re_clone`-style per-URL target names; reject a second distinct URL mapping to an existing target.

---

## Class-group sweeps (partition-wide)

- **Race conditions**: No check-then-act on shared security state reachable by a remote attacker. `OAuthTokenManager` refresh is synchronous with no await points and one coroutine per stage — no double-refresh. `_make_run_id` (`verify.py:767-779`) has second-resolution timestamps, so two concurrent operator-launched runs on the same repo/scan could share a `run_dir` — attacker is the trusted local operator (Gate 2a fails), impact is scratch corruption, fail-loud. TOCTOU between issue fetch and comment/reopen post yields a stale-snapshot verdict — point-in-time semantics are documented, no invariant violated (no double-spend/count-controlled resource).
- **Fire-and-forget async**: none — every mutation (`post_comment`, `reopen_issue`) is awaited sequentially and its failure surfaced via flags/exit codes (`verify_post.py:107-221`, `verify.py:404-477`).
- **Cache/state isolation**: the only cross-reference caches are the additional-repos staging (LOG-3) and the OAuth bearer cache (per-run instance, no isolation boundary). No authorization-decision caching exists in the partition.
- **Credential/policy scope**: `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) derives owner-level prefixes from trusted aliases; `_path_is_authorized` (`_url.py:63-77`) is delimiter-safe (no "acme"/"acme-evil" confusion). Default with no aliases/prefixes is deny-all token attachment on additional repos. The one credential-scope gap found is LOG-2 (pagination URL).
- **Resource exhaustion**: comments/events/edits capped (cited above); issue body linear-processed (benchmarked); POST fan-out bounded by `_verify_entry_count` (`verify.py:1069-1084`, dispositions must exactly equal the CLI-supplied finding set) — the one uncapped channel is LOG-1.
- **Prototype pollution**: N/A (Python; no recursive merge of user data into object prototypes).
- **Integer overflow (CWE-190)**: N/A — Python arbitrary-precision ints; no allocation-size or array-index arithmetic on user-controlled values (`ref.number` is positively-range-checked at `_github_verify.py:179-180`; byte-budget arithmetic uses `max(0, ...)` at :512).
- **Deserialization**: only `resp.json()`/`json.loads`/`tomllib.load` — data-only parsers, no object revival. No pickle/yaml/unserialize sinks.
- **Crypto**: SHA-256 used for idempotency keys and fallback dir names (appropriate); TLS validation never disabled (`resolve_verify` returns True or CA path — `auth.py:53-58`); no hardcoded secrets; no security-relevant RNG in the partition (run-id uses timestamps, non-security).
- **CWE-532 (secrets in logs)**: swept all logging calls in file scope — only host names, expiry durations, model names, and `redact()`ed URLs are logged; token-bearing URLs pass through `redact` (`clone.py:90,128,135`; `issues_remote_report.py:73-77`); the token is scrubbed from the clone's `.git/config` after clone (`clone.py:145-164`). Clean.

## Absent-input analysis (CVB check)

Every security-critical gate in the partition fails CLOSED when its input is absent:
- scan token missing → auth-failure exit 3 (`verify.py:174-180`); issue list empty → exit 2 (:157-163); malformed URL → exit 1 (:166-172); multi-host batch → exit 1 (:188-194); heterogeneous (repo, scan) → exit 1 (:214-217); missing/malformed markers → `MarkerExtractionError` abort (`verify_extract.py:127-130`); forbidden results-dir token → abort (:136-140); reconstruction failure → `DiffApplyError` abort (`verify.py:563-567`); broker file missing/malformed → raise (`token_client.py:96-102`); empty `issue_comment` → refuse to post (`verify_post.py:139-142`); disposition/fixed-ID set mismatch → abort (`verify.py:1079-1084`); unresolvable repo hint → ignored-hint annotation, no clone (`verify_resolve.py:94-99`); non-allow-listed hint host → no clone (SSRF guard); GraphQL errors → raise (`_github_verify.py:483-495`).
- The only over-inclusion-on-absence behaviors found are benign by documentation: missing timestamps include all comments in the narrative (`verify_extract.py:218-221`, "tolerates over-inclusion"), and missing close-timestamp falls back to `issue.closed_at` (:188-191). Neither gates a security decision.
- No `if credential { validate } else { allow }` shapes found. No CVB findings.

## Completeness

All 17 assigned inputs (#2-4, #15-17, #21-25, #27-#31, #45) carry a disposition in the summary table. Second-order flows were followed through their stores: comments → `comments.md` → LLM → disposition → GitHub posts; edits → reconstruction → markers → report staging; Link headers → subsequent fetches; hints → additional-repos checkouts → skill kickoff prompt.
