# Phase 2b — Adversarial Verification Output

Scan: `/Users/schenksj/tmp/x/hunting/vulnhunter` (capitalone/vulnhunter @ main 82153a0), read-only.
All 22 result files under `results/` were read in full; every CANDIDATE entry was re-verified against source with fresh Read/Grep calls.

## 1. Candidate Manifest (mandatory count)

Raw CANDIDATE entries across all 22 result files: **68**

| Source file | Candidates |
|---|---|
| sg-1_inj | 4 (SG1-INJ-001..004) |
| sg-1_log | 3 (VULN-001..003) |
| sg-1_nav | 5 (VULN-001..005) |
| sg-2_inj | 2 (VULN-001, VULN-002) |
| sg-2_log | 3 (VULN-L1, VULN-L2, VULN-L3) |
| sg-2_nav | 3 (SG2-01..03) |
| sg-3_inj | 1 (VULN-001) |
| sg-3_log | 2 (VULN-L4, VULN-L5) |
| sg-3_nav | 4 (VULN-001..004) |
| sg-4_inj | 5 (VULN-001..005) |
| sg-4_log | 1 (VULN-SG4-001) |
| sg-4_nav | 3 (VULN-001..003) |
| sg-5_inj | 3 (VULN-001..003) |
| sg-5_log | 6 (VULN-054-1..6) |
| sg-5_nav | 2 (VULN-001, VULN-002) |
| sg-6_inj | 2 (VULN-1, VULN-2) |
| sg-6_log | 2 (VULN-001, VULN-002) |
| sg-6_nav | 6 (VULN-001..006) |
| sg-7_inj | 1 (VULN-SG7-001) |
| sg-7_log | 1 (VULN-001) |
| sg-7_nav | 1 (VULN-SG7-NAV-001) |
| sink_driven | 8 (CANDIDATE-1..8) |

Cross-partition duplicates (literally identical findings — same route, same parameter, same attacker — independently found by overlapping partitions) were merged into single rows: 13 eliminations. **Verification table row count: 55 = 68 − 13.** No candidate was silently dropped; every manifest entry has exactly one row (merged entries are labeled with all their source IDs).

## 2. Consensus-Skip determination

No partition had all trace agents eliminate the same candidate on identical file:line evidence. Several candidates were independently CONFIRMED by multiple agents (kept, merged). All sink-driven candidates received full source verification per the phase rule. **Consensus-skipped entries: 0** — every row below is fully verified.

## 3. Global verification findings (affect multiple rows)

### 3a. CONFIRMED build-integrity defect: `vulnhunter-agent/agent/config.py:775-783`

Re-verified byte-for-byte: the `token_path_prefixes=tuple(` opened at line 775 is never closed (compare the structurally identical `allowed_clone_hosts=tuple(...)` at 766-774 which closes with `),` at 774). Line 783 begins `max_comment_pages=int(` directly. This is a hard `SyntaxError`: `agent/config.py` does not compile, `python -m agent` fails at import, and **every vulnhunter-agent entry point is dead in this snapshot**.

- Ruling: **Code Quality (CRITICAL), not a vulnerability** — no attacker-controlled input (fails Gate 2a per the no-input elimination rule). It is an availability/mechanism defect, apparently a botched merge that added the CWE-400 verify-path caps on top of the CWE-441 guard config.
- It does **not** invalidate the data-flow findings below (routes verified in source), but it does block dynamic/runtime verification of all SG-1..SG-4 findings until the missing `),` is restored. **Do not "fix" it by deleting the `token_path_prefixes` block** — it is the CWE-441 confused-deputy guard relied on by VULN rows 4-7 below.
- Recorded as its own verdict-table row (sink-driven CANDIDATE-1).

### 3b. Production reachability (Gate 1) — re-verified

- SG-1..SG-4: shipped in the `vulnhunter-agent` package; dispatch path source-verified (`__main__.py` → `run_verify` / `_run_scan_flow` → stage modules). No ENV/dev-only guards anywhere in the dispatch chains. Reachability is by execution, modulo the §3a syntax error.
- SG-5 (harness): `pip install -e harness` installable, documented entry points; no code-level env gate — production-reachable.
- SG-6/SG-7 (fix skill): invoked by `/vulnhunter-fix` via Bash; installed by `install.sh` — production-reachable.

### 3c. §9 Universal Auth Gap rollup — N/A

There are no inbound HTTP/service handlers anywhere in the codebase (Python CLI/agent toolchain; grep for web frameworks/redirect sinks returns only skill-prompt prose — see §7). Every entry point is self-service CLI initiation where the caller is the subject; the cross-principal exposure runs through *data* (GitHub issue/comment content, scanned-repo content) into operator-credentialed outbound mutations. That failure mode is captured by the specific CWE-345/CWE-290/CWE-441 rows below. Zero in-scope handlers → §9 does not fire; no VULN-PLATFORM-AUTHN/AUTHZ emitted.

### 3d. §8 Authorization Delegation ladder — N/A

No PoP token validator, mTLS client-cert check, `OAuth_ResourceOwnerUID` header, or gateway caller-app header exists anywhere in the audited code (verified by grep; SG-2/SG-3/SG-5/SG-7 authorization-helper audits all returned zero). The ladder is not applicable to a CLI with no inbound gateway.

## 4. Verification Table (55 rows)

Legend: FP = FALSE POSITIVE (dropped, routed to Code Quality). "CC" = call-site count verified.

| # | Finding (IDs) | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|---|
| 1 | Marker authenticity binding absent — CWE-345 (SG1-NAV-001 + SG2-01) | Yes | Yes — verify.py:323→verify_resolve.py:236; blocked only by §3a import break | No — `vulnfix_key` extracted at verify_extract.py:142 and **never consumed in verify path** (grep: only issues-stage consumers issues_dedup.py:113); manifest binding data unused | Yes — High | CC: stage_report/post_disposition chains verified; markers trio each dispositioned (results_dir → path-hardened SAFE; finding_id → row 10; vulnfix_key → unused) | **CONFIRMED (High)** |
| 2 | `setting_sources=["user","project","local"]` + `skills="all"` with cwd = untrusted clone — CWE-642 (SG3-LOG-L4) | Yes | Yes — runner.py:680-702 scan path; verify_runner.py:278-279 same options | No — tools= list scopes only the model's tool menu, not settings keys (hooks/env/permissions) resolved from the scanned repo's `.claude/`; hardened contrast at _llm.py:276-277 | Yes — High | CC: all 3 `ClaudeAgentOptions(` sites verified (runner.py:700 scan=cwd is the clone; verify_runner.py:278 cwd=scratch, weaker exposure noted; _llm.py:270 hardened) | **CONFIRMED (High)** |
| 3 | Harness scan subprocess: Bash+Write+Edit+acceptEdits unconditionally; `readonly` is prompt-only; parent-dir `--add-dir` — CWE-94 (sink CANDIDATE-3) | Yes | Yes — scan.py:206-224, defaults readonly=False (batch/run.py:161, benchmark/run.py:197) | No — readonly only appends prompt text (scan.py:197-201, verified); agent-side contrast strips Bash (runner.py:644-646, verified) | Yes — High (harness model); `--readonly` gives operators false assurance | CC: 3 call sites (scan.py:206, analyze_misses.py, judge.py) verified | **CONFIRMED (High)** |
| 4 | Token path-prefix authorization bypass via dot-segments + owner-granular prefixes — CWE-441/22 (SG1-INJ-002 + SG1-NAV-003) | Yes | Yes — verify.py:1012→clone.py:98→_url.py:116 | No — `_normalize_repo_path` (_url.py:51-60) strips slashes/`.git` only, no dot-segment resolution; `authorized_token_path_prefixes` (verify_resolve.py:115-121) grants whole-owner scope from one aliased repo | Yes — Medium (needs operator alias/prefix configured; fail-closed default verified: empty tuple attaches nothing) | CC: all 5 `inject_token` sites verified; attacker-steered site is verify additional-repo only | **CONFIRMED (Medium)** |
| 5 | ssh-form hints (`git@host:path`) clone with ambient operator credentials outside token guard — CWE-441 (SG1-INJ-003) | Yes | Yes — `_URL_LIKE_RE` admits `git@` (verify_resolve.py:46); host check passes for allow-listed host | No — inject_token no-ops on non-http(s) (_url.py:108-109, verified); clone.py:91-96 deliberately preserves GIT_ASKPASS/credential.helper (in-code comment matches code) | Yes — Medium (deployment-dependent: needs ssh key/agent in runtime) | CC: ssh route verified end-to-end; GIT_TERMINAL_PROMPT=0 fails closed in containers | **CONFIRMED (Medium)** |
| 6 | SSRF host-allow-list bypass via backslash userinfo parser differential — CWE-918 (SG1-INJ-001) | Yes | Yes — same chain as row 4 | Partial — Python urlparse splits userinfo at last `@` (`evil.example\@github.com` → hostname `github.com` → allow-listed); git/libcurl authority parsing may terminate host at `\` (curl ≥7.83 treats `\` like `/`). Differential is code-verifiable on the Python side; runtime PoC pending (no Bash this session) | Adjusted — Medium retained, flagged "runtime-verify before Phase 3 PoC" | CC: `_hint_host` is the sole host gate; verified | **CONFIRMED (Medium, PoC-dependent)** |
| 7 | Token attached to cleartext `http://` URLs — CWE-319 (sink CANDIDATE-2) | Yes | Yes — verify additional-repo chain (attacker-chosen scheme) | No — _url.py:108 accepts both `http` and `https` (verified); behavior pinned by tests/test_url.py:79-81 | Yes — Medium (needs MITM + configured alias/prefix) | CC: 5 inject_token sites; only the attacker-steered site matters — verified | **CONFIRMED (Medium)** |
| 8 | Verify posting path: attacker-influenced markdown posted verbatim under bot identity — CWE-79 (SG2-INJ-001) | Yes | Yes — verify.py:1144→verify_post.py:150-157/:167-175 | No — banner only (verify_post.py:55-80); `_sanitize_for_issue_body` exists (issues_render.py:104-118) but is NOT applied on this path; schema leaves `issue_comment` free-form | Yes — Medium | CC: post_comment sites = verify_post.py:150,170 only (grep verified); archival `original_body` co-parameter has rows 1/11 | **CONFIRMED (Medium)** |
| 9 | Posted comment skips the `_redact` applied to every other model-output channel; `.git/FETCH_HEAD` retains tokenized fetch URL — CWE-532 (SG2-LOG-L1) | Yes | Yes — same sink as row 8; FETCH_HEAD vector needs `--commit` (clone.py:250-265) | No — verify_post.py:150 applies no redact(); contrast audit.py:356-369 and _stream_events.py:255 | Adjusted — Medium standalone; escalates High when prompt injection succeeds (deterministic code gap, probabilistic weaponization) | CC: both posting sites verified; fetch URL write verified in source | **CONFIRMED (Medium; High in chain)** |
| 10 | Duplicate `finding_id` markers collapse verdict dispatch; real issue silently skipped — CWE-1050 (SG1-LOG-002) | Yes | Yes — verify.py:1104 `by_finding` dict; set-semantics count check at 1076 | No — `_verify_entry_count` compares sets (verified verify.py:1076-1078); no uniqueness enforcement anywhere | Yes — Medium | CC: `_post_dispositions` single production caller verified | **CONFIRMED (Medium)** |
| 11 | `reconstruct_original` trusts earliest *edit* snapshot as original; archival comment launders attacker text as "the original" — CWE-345 (SG1-NAV-004 + SG2-02) | Yes | Yes — _body_reconstruct.py:43-92 (verified: oldest edit returned); verify_post.py:44-52,167-175 | No — `UserContentEdit.editor` parsed but never checked; docstring's fail-closed claim covers only marker *removal* | Yes — Medium | CC: single caller chain verified; >100-edits pagination note folded in | **CONFIRMED (Medium)** |
| 12 | Attacker-steerable LLM verdict drives agent-identity reopen + verdict post — CWE-290 (SG1-NAV-005 + SG2-03) | Yes | Yes — verify_post.py:190-192 (verified: reopen executes on enum alone) | Partial — UNTRUSTED markers, boundary neutralization, attribution banner verified present; none binds the verdict/reopen to verified identity | Yes — Medium (documented residual, re-confirmed as real) | CC: reopen_issue single site verified | **CONFIRMED (Medium)** |
| 13 | Unbounded additional-repo clone fan-out — CWE-400 (SG1-LOG-001 + SG2-LOG-L2 + sink C4) | Yes | Yes — verify.py:997 loop (verified: no count cap) | No — byte caps bound comment volume, not derived clone count; extractor told to maximize entries (verify_refs.py:104-105) | Yes — Medium | CC: `_process_clone_request` single production caller verified | **CONFIRMED (Medium)** |
| 14 | Extract-stage prompt injection: scanned-repo README enters LLM prompt with no untrusted-data envelope — CWE-1427 (SG4-INJ-001) | Yes | Yes — issues_extract.py:200-219 (verified: literal forgeable BEGIN/END REPORT markers) | No — sibling dedup stage has nonce envelope + system-prompt hardening (issues_dedup.py:88-96,147-162); extract stage has neither | Yes — High (finding suppression + false clean-scan attestation under operator identity; 2nd-order but defenseless) | CC: extract_findings callers = issues.py:886, __main__.py:1022 — both production | **CONFIRMED (High)** |
| 15 | `VULN_ID` / `RESULTS_DIR_NAME` unsanitized into HTML-comment markers in posted issue body — CWE-79 (SG3-INJ-001 + SG4-INJ-002) | Yes | Yes — issues_render.py:159-160 (verified: NOT passed through `_sanitize_for_issue_body`); issues_extract.py:151 (verified: no format validation on `id`) | No — 12 prose fields sanitized, these two exempted on a machine-format assumption nothing enforces; `-->` breaks out of the comment | Yes — Medium (LLM-steerable; GitHub platform sanitization bounds to markdown-level injection) | CC: render_body single chain; co-parameters (11 sanitized fields → row 28 residual) dispositioned | **CONFIRMED (Medium)** |
| 16 | Forged `vulnfix-key` marker in attacker-authored open issue suppresses finding issues — CWE-290/349 (SG4-INJ-004 + SG4-NAV-001) | Yes | Yes — issues_dedup.py:99-115 (verified: `_KEY_RE` over any labeled pool body, no author filter); issues.py:943 skip | No — key is published in every posted issue (templates/issue_body.md:40) and computable from public fields (issues_extract.py:115-121) | Yes — Medium (pool placement needs label rights; deterministic once placed) | CC: `_key_pass` sole consumer of by_key — verified | **CONFIRMED (Medium)** |
| 17 | Semantic dedup steered by attacker-authored pool issue bodies — CWE-290 (SG4-INJ-005 + SG4-NAV-003) | Yes | Yes — issues_dedup.py:226-336→issues.py:943 | Partial — nonce envelope + chunk allow-list verified effective (issues_dedup.py:147-162, 315-332); semantic duplication by plain content copy is unpreventable and suffices | Yes — Medium (distinct mechanism/fix from row 16 — kept separate) | CC: dedup callers verified | **CONFIRMED (Medium)** |
| 18 | Unbounded findings collection → issue-posting/LLM-spend/audit fan-out — CWE-400 (SG4-LOG-SG4-001) | Yes | Yes — issues_extract.py:281-288 (no cap), issues.py:942 loop | No — sibling axis capped (`max_open_issues`, issues_fetch.py:112-117); findings axis unbounded (grep: no cap knob) | Yes — Medium | CC: both entry modes verified | **CONFIRMED (Medium)** |
| 19 | Planted `*_VULNHUNT_RESULTS_*` dir trusted as genuine scan output (scan-skip + judge/report spoofing) — CWE-345 (SG5-NAV-001) | Yes | Yes — scan.py:52-70 (verified: name-substring + README>100 bytes are the only signals) | No — no harness-written producer marker exists; planted dir passes both checks before the cleanup loop | Yes — Medium | CC: has_valid_results sites = benchmark/run.py:162, batch/run.py:78, scan.py:262 — all verified | **CONFIRMED (Medium)** |
| 20 | Judge output consumed without validation; tally/history truthiness split; omitted findings vanish — CWE-20 (SG5-LOG-054-5 + SG5-NAV-002) | Yes | Yes — judge.py:131-151 → benchmark/run.py:286-299 (verified: no schema/membership check) | No — bracket-slice parse trusts the list wholesale; tally.py strict `is True` vs finding_history.py:54 truthy divergence verified | Yes — Medium (integrity of benchmark verdicts, `--skip-stable` steering) | CC: judge_findings_batch single production caller | **CONFIRMED (Medium)** |
| 21 | Ground-truth corpus `repo_url`/`commit_hash` reach git argv with no hex-SHA gate, no `--` — CWE-88→78 (SG5-INJ-003) | Yes | Yes — clone.py:69-77, 95-106 (verified: no guards) | No — harness lacks every agent-side guard (`_COMMIT_SHA_RE`, `_reject_option_like`, `--`); corpus is a documented third-party exchange format | Yes — Medium (High if corpus treated as fully untrusted; local-file prerequisite noted) | CC: all 4 harness git argv sites verified | **CONFIRMED (Medium)** |
| 22 | Publish-host allowlist `github.*` prefix wildcard accepts attacker-registered hosts — CWE-346 (SG6-NAV-001) | Yes | Yes — parse_issues.md:386-393 (verified: case arm `github.*`), sink git clone at :407-409 | No — `github.evil.example` matches the glob; no other check between URL and clone | Yes — Medium (label-rights prerequisite = the code's own stated threat model) | CC: single clone sink on that path | **CONFIRMED (Medium)** |
| 23 | `vulnfix-key` PR-dedup forgery: skill updates attacker's PR instead of creating the fix PR — CWE-290 (SG6-NAV-002) | Yes | Yes — deliver.md:343-354 `gh pr list --search "$VULNFIX_KEY in:body"` | No — bare 16-hex search match, no author/branch/provenance verification on the matched artifact | Yes — Medium | CC: deliver.md Step 3 + check-idempotency.py:32 (own-body check only) verified | **CONFIRMED (Medium)** |
| 24 | Fork-privacy control fails open; output hardcodes `"visibility": "private"` — CWE-754/200 (SG6-LOG-002 + SG6-NAV-003) | Yes | Yes — clone_repo.sh:55 `|| true`, :99 hardcoded claim (both verified in source) | No — failure swallowed, state never re-read; downstream pushes exploit demos believing fork is private | Yes — Medium (conditional on gh edit failure; silent public disclosure of exploit material) | CC: both fork/non-fork branches read | **CONFIRMED (Medium)** |
| 25 | Narrative evidence window re-anchored by attacker re-close — CWE-1050 (SG1-LOG-003) | Yes | Yes — verify_extract.py:181-219 | No — filter is purely `comment_ts >= latest_close_ts`; no floor | Yes — Low | CC: build_narrative verified | **CONFIRMED (Low)** |
| 26 | Duplicate disposition entries post duplicate comments/reopens — CWE-670 (SG2-LOG-L3) | Yes | Yes — verify.py:1076 set-semantics (verified) | No — schema lacks uniqueItems; loop posts per array entry | Yes — Low | CC: single chain | **CONFIRMED (Low)** |
| 27 | Unresolved repo hints rendered unsanitized into trusted annotation region of comments.md (SG2-INJ-002) | Yes | Yes — verify_extract.py:305-324 (verified: no `_neutralize_markers` on hints) | Partial — skill-side phase0 count heuristics are prose rules, not code defenses | Yes — Low | CC: render_comments_file verified | **CONFIRMED (Low)** |
| 28 | Sanitizer residual: newlines + bare-URL autolinks survive `_sanitize_for_issue_body` (SG4-INJ-003) | Yes | Yes — issues_render.py:101-118 (verified: only `\ ` [ ] escaped + html.escape) | Partial by design — structure injection and autolinks not covered | Yes — Low | CC: all sanitized-field consumers verified | **CONFIRMED (Low)** |
| 29 | Symlink-following report staging copies outside report tree — CWE-59 (SG1-INJ-004) | Yes | Yes — verify_resolve.py:252 `shutil.copytree` default `symlinks=False` (verified) | No — no containment/symlink rejection; contrast `_contained_run_dir` | Yes — Low (2nd-order: needs publish-repo write access) | CC: stage_report + download paths verified | **CONFIRMED (Low)** |
| 30 | Clean-scan receipt comment posted to attacker-selected issue — CWE-639 (SG4-NAV-002) | Yes | Yes — issues.py:704 `min(opens)` (verified: no authorship check) → :726-734 POST | No — comment body is tool-rendered (bounds impact), target selection is not | Yes — Low | CC: append path verified | **CONFIRMED (Low)** |
| 31 | Clone/scratch-dir TOCTOU, no locking — CWE-362/367 (SG3-LOG-L5 + sink C6) | Yes | Yes (concurrent invocation shape) | No — grep for lock/fcntl: none; exists-check and action non-atomic | Yes — Low (local/operational trust position) | CC: shallow_clone + run-dir mkdir sites verified | **CONFIRMED (Low)** |
| 32 | Credential-bearing URLs in subprocess argv; publish `.git/config` never scrubbed — CWE-312/532 (sink C7) | Yes | Yes — publish.py:253/289 (verified: no post-clone scrub, unlike clone.py:145-164) | Partial — logs/audit redacted; argv not; mkdtemp 0700 bounds disk exposure | Yes — Low-Medium on multi-user hosts | CC: 3 argv sites verified (clone.py, publish.py, issues_remote_report.py) | **CONFIRMED (Low)** |
| 33 | Concurrent scan workers race on one clone dir (same basename) — CWE-362 (SG5-LOG-054-1) | Yes | Yes | No — no dedup of folders | Yes — Low | CC: cmd_scan loop verified | **CONFIRMED (Low)** |
| 34 | Clone cache keyed on repo basename only — wrong-repo scan — CWE-653 (SG5-LOG-054-2) | Yes | Yes | No — isdir check only, no origin verification | Yes — Low | CC: shallow_clone reuse path verified | **CONFIRMED (Low)** |
| 35 | Benchmark target key truncated to 8 hex chars — commit-prefix collisions — CWE-653 (SG5-LOG-054-3) | Yes | Yes | No — `startswith(commit_hash[:8])` prefix match verified | Yes — Low (crafted corpus) | CC: dedup + reuse sites verified | **CONFIRMED (Low)** |
| 36 | `scan_status` reads entire JSONL log for one line — CWE-400 (SG5-LOG-054-4) | Yes | Yes — utils.py:130-131 `f.readlines()` | No — `_tail_lines` helper exists but unused here | Yes — Low | CC: status command verified | **CONFIRMED (Low)** |
| 37 | Unbounded README passed as single argv element to judge CLI — CWE-400 (SG5-LOG-054-6) | Yes | Yes | No — no size check between read and exec | Yes — Low (probabilistic precondition) | CC: judge path verified | **CONFIRMED (Low)** |
| 38 | Citation path traversal / absolute-path acceptance in PR-body verification gate — CWE-22 (SG6-INJ-1 + SG7-INJ-SG7-001) | Yes | Yes — validate-verification.py:99-107 (verified: `worktree / file`, no resolve/containment) | No — regex excludes only `: ( )`; absolute path overrides the join | Yes — Low (honesty-gate bypass + existence oracle; no content disclosure) | CC: `_check_citation_exists` sole consumer — verified | **CONFIRMED (Low)** |
| 39 | Triage-sidecar lookup via unconstrained `vuln_id` — CWE-22 (SG6-INJ-2) | Yes | Yes — sweep-root-causes.py:146 (verified); result-schema.json leaves vuln_id pattern-free | No — sibling schemas enforce `^VULN-\d+$`, this one doesn't | Yes — Low (blind `.json` read) | CC: `_load_triage_sidecar` single consumer | **CONFIRMED (Low)** |
| 40 | Per-finding full-repo rescan in root-cause sweep — O(F×R) — CWE-400 (SG6-LOG-001) | Yes | Yes — sweep-root-causes.py:276/300 | Partial — 1 MB per-file cap only; no F/total/wall-clock bound | Yes — Low | CC: pass2_pattern single caller | **CONFIRMED (Low)** |
| 41 | run-gates.py defaults result fields to weakest gate set — CWE-306 fail-open (SG6-NAV-004) | Yes | Yes — run-gates.py:60-62 `or "FULL"` / `or "VERIFIED"` (verified) | No — validate-result.py runs as a *later* separate step, not in the gate path | Yes — Low | CC: gate2 invocation builder verified | **CONFIRMED (Low)** |
| 42 | Hardcoded `github.com` clone URLs vs GH_HOST-honoring `gh` — GHE host confusion — CWE-441 (SG6-NAV-005) | Yes | Yes — clone_repo.sh:96/108 (verified hardcoded host) | No — no host validation on the clone URL | Yes — Low (GHE deployments only) | CC: both fork/non-fork clone sites verified | **CONFIRMED (Low)** |
| 43 | Injected `## Residual Risk` heading satisfies Gate 2 first-match scan — CWE-807 (SG6-NAV-006) | Yes | Yes — check-body-completeness.py:88-89 (verified: first `re.search` match wins; fences masked, prose not) | Partial — fence masking defeated by unfenced interpolated finding prose | Yes — Low | CC: `_find_section_content` verified | **CONFIRMED (Low)** |
| 44 | Quadratic per-match rescan in severity-mask gate — CWE-407 (SG7-LOG-001) | Yes | Yes — check-severity-mask.py:64-94 (verified: full-text `lower()` + 5 `find` scans per match) | No — no memoization/caps | Yes — Low | CC: gate1 routing verified | **CONFIRMED (Low)** |
| 45 | Anti-merge delivery gate fail-open; strict path structurally dead — CWE-306 (SG7-NAV-001) | Yes | Yes — anti-merge-check.py:87-89 advisory default (verified); run-gates.py:108-110 no-op without sidecar `anti_merge`; grep confirms **nothing in production writes `anti_merge`** (tests only) and Gate 5 is excluded from REQUIRED_GATES (run-gates.py:208-215) | No — both fail-opens verified in source; triage-schema `additionalProperties:false` forbids the block | Yes — Low (delivery-process integrity) | CC: all Gate-5 invocation paths verified | **CONFIRMED (Low)** |
| 46 | `--issues-target-repo` steers scan_token posting to arbitrary repo — CWE-441 (SG3-NAV-001) | Yes | Yes | N/A | Over-stated — input #7 is local CLI trust: the argv-controlling attacker profile can equally point `--config` at attacker config or invoke `gh` with the readable operator token; no remote principal sets this flag | 5 call sites verified (issues.py:932-941 etc.) | **FALSE POSITIVE → Code Quality** (hardening: restrict to allowlist; becomes real if a wrapper ever exposes the flag remotely) |
| 47 | Scan-mode clone attaches token with no path scoping — CWE-441 (SG3-NAV-002) | Yes | Yes | Partial (host + userinfo guards verified at _url.py:108-115) | Over-stated — input #1 is local CLI trust (operator scanning their own chosen repo with their own token); attacker-steered variant already covered by rows 4/5/7 on the verify path | All shallow_clone callers verified (__main__.py:902 local; verify paths → rows 4-7) | **FALSE POSITIVE → Code Quality** (mirror verify-mode prefixes as defense-in-depth) |
| 48 | `--repo-property` overwrites audit-record fields — CWE-915 (SG3-NAV-003) | Yes | Yes | No (merge loop verified at audit.py:792-795) | Over-stated — both key and value are local CLI flags; the operator can edit the JSONL directly; keys from the GitHub-properties path are operator-config (repo_properties.py:216-219, verified) | 3 terminal call sites verified | **FALSE POSITIVE → Code Quality** (reserved-key deny-list) |
| 49 | `--audit-actor`/`--app-id` spoof audit identity — CWE-290 (SG3-NAV-004) | Yes | Yes | No | Over-stated — local-trust flag; no cross-trust-boundary write path | All audit builders verified | **FALSE POSITIVE → Code Quality** |
| 50 | REPO_LIST.txt lines reach git argv unguarded — CWE-88 (SG5-INJ-001) | Yes | Yes | No (verified: no `--`, no dash rejection) | Over-stated — operator-curated local file in the harness tree; a writer of that file has same-tree code-write privilege; the genuinely third-party corpus path is row 21 | 4 argv sites verified | **FALSE POSITIVE → Code Quality** (port agent-side argv hardening) |
| 51 | URL-derived repo name `..` → rmtree of checkout / log write outside base — CWE-22 (SG5-INJ-002) | Yes | Yes | No | Over-stated — local-file prerequisite; one-level bound; local executor deletes directly | run.py/clone.py/scan.py sinks verified | **FALSE POSITIVE → Code Quality** (mirror `_derive_repo_name` + containment assert) |
| 52 | `_derive_repo_name` admits `..`/`.` → parent-dir reuse/rmtree — CWE-22/73 (sink CANDIDATE-5) | Yes | Yes (verify reuse variant) | No | Over-stated — reuse variant returns `additional_repos` root, which contains only attacker-chosen clones anyway (no scope expansion); rmtree variant requires local `--re-clone` | All shallow_clone callers verified (grep: __main__.py:902, verify_resolve.py:148/188/180) | **FALSE POSITIVE → Code Quality** (reject dot-only segments) |
| 53 | config.py:775-783 unclosed `tuple(` (sink CANDIDATE-1) | N/A (no attacker input — Gate 2a fail) | Import-blocking (verified §3a) | N/A | N/A | Read twice; byte-exact | **FALSE POSITIVE → Code Quality (CRITICAL build break — fix before any runtime verification; do not delete the guard block)** |
| 54 | Verify client snapshots token in headers, no per-request re-resolution (sink CANDIDATE-8) | Yes | Yes | Deviation from broker no-cache contract (verified vs token_client.py:90-93) | Over-stated — availability-only impact (stale bearer → 401s); no confidentiality/authorization effect | make_client sites verified | **FALSE POSITIVE → Code Quality** |
| 55 | Verify entry point performs cross-principal mutations with no inbound caller auth — CWE-306 (SG1-NAV-002) | Yes | Yes | No inbound auth exists (verified) | Mis-framed — the entry point is a self-service CLI whose caller (local operator) authenticates by possession of shell+config; remote principals never invoke it, they influence *data*, which is exactly rows 1 (CWE-345) and 12 (CWE-290) — both carry their own rows, so nothing is silently subsumed | run_verify chain verified | **FALSE POSITIVE (re-framed; covered by rows 1 and 12)** |

## 5. Comment-skepticism audit (mandatory)

Docstrings/comments that would have satisfied gates if credited — all were re-verified empirically and **not credited**:

| Prose pattern | Location | Treatment |
|---|---|---|
| "accepted risk … responsibility of the party wrapping this container" | verify_resolve.py:218-233 | NOT credited — row 1 stands on the unused `vulnfix_key` |
| "an attacker can still steer the LLM verdict enum" (VULN-008 residual) | verify_post.py:69-72 | NOT credited as full defense — row 12 stands |
| "agent-derived / machine-parseable fields — NOT sanitized" | issues_render.py:153-154 | Assumption disproven (no enforcement on `f.id`) — row 15 stands |
| "We never trust markers extracted from a tampered body" | verify_extract.py:8-10 | False for replacement edits — row 11 stands |
| "We deliberately leave GIT_ASKPASS … alone" | clone.py:91-96 | Comment matches actual code behavior — supports row 5 |
| run-gates.py:262-265 "made missing --result fail closed" | run-gates.py | True for the file, but field-level defaults recreate the weakest set — row 41 stands |
| anti-merge "mechanical enforcement" claims | remediation-rigor.md:127 | Contradicted by dead Gate 5 — row 45 stands |
| "Github.* allowlist matches GHE" | parse_issues.md:368-373 | Glob accepts attacker-registered hosts — row 22 stands |

## 6. SAFE spot-checks (re-verified with fresh reads)

- `results_dir` marker: charset `[A-Za-z0-9._-]+…` excludes `/ \ * ? [` plus explicit `..`/`/``\`` rejection (verify_extract.py:88-95, 133-140) and sink-side exact-basename rglob + `_contained_run_dir` — traversal SAFE, confirmed.
- `inject_token` host/userinfo/empty-token guards (_url.py:104-115) — fail-closed, confirmed; only the path/scheme dimensions are vulnerable (rows 4, 7).
- `--commit` hex-SHA gate (clone.py:28, 205-208) — SAFE, confirmed.
- Verify skill tool envelope `_VERIFY_ALLOWED_TOOLS` (verify_runner.py:75-82, read-only, no Bash/network) — confirmed, contrast row 3.
- `agent-side` Bash stripping (runner.py:644-646) — confirmed present, which is what makes the harness's unconditional Bash (row 3) a deviation, not a codebase-wide posture.

## 7. Sink-coverage gap check

- Redirect sinks: grep for `sendRedirect|res.redirect|window.location|Location header` across production code — **zero code hits** (only skill-prompt prose). No web framework exists; no open-redirect surface. No gaps.
- Authentication-sensitive operations (login/credential issuance/account enumeration): none exist inbound; outbound credential paths (auth.py OAuth, token_client broker) were dispositioned SAFE by SG-2/SG-3 LOG with verified fail-closed behavior — re-checked, no gaps.
- Multi-source sinks: `post_comment` (rows 8, 9, 12 — verdict comment, archival comment, each independently traced), `git clone` argv (rows 4-7, 21, 22 — each source→sink path traced independently), `_key_pass`/dedup (rows 16, 17 — separate mechanisms). Each source→sink path has its own disposition.

## 8. Co-parameter gap check (key endpoints)

- Verify posting endpoint (`post_disposition`): `issue_comment` (row 8), `original_body` (rows 8/11), `verdict` (row 12), `finding_id` (rows 1/10) — each has its own disposition.
- Verify intake (markers): `results_dir` (SAFE path-shape + row 1 binding), `finding_id` (rows 1/10), `vulnfix_key` (row 1 — parsed and discarded, the core defect).
- Issue posting (`render_body`): 11 sanitized prose fields (row 28 residual), `VULN_ID`/`RESULTS_DIR_NAME` (row 15), title (GitHub renders titles as plain text — SAFE), anchors (charset-bounded — SAFE).
- Additional-repo clone dispatch: `repo_hint` URL scheme (row 7), host (row 6), path (row 4), ssh form (row 5), count (row 13) — each dispositioned.

## 9. Downgrade-discipline evidence

Every downgraded (FP) row cites the specific non-attacker origin or same-privilege baseline: rows 46-49, 51-52 (local CLI/file trust — Phase 1 inventory #1-#12/#34 local; the argv-controlling attacker's baseline includes direct `gh`/file access), row 50 (same-tree code-write privilege), row 53 (no attacker input), row 54 (availability-only), row 55 (re-framed, covered by rows 1/12 which keep their own rows). All call sites of every shared sink were grepped and read: `inject_token` (5 sites), `shallow_clone`/`clone_at_commit` (4 caller chains), `post_comment`/`reopen_issue` (3 sites), `ClaudeAgentOptions` (3 sites), `_key_pass` (1), `has_valid_results` (3), gate builders (7). No finding was cleared on a partial call-site check.

## 10. Result

**45 CONFIRMED findings proceed to Phase 3** (3 High, 21 Medium, 21 Low), **10 candidates dropped** as false positives and routed to Code Quality (including the CRITICAL import-breaking syntax error at `vulnhunter-agent/agent/config.py:775-783`, which must be fixed before any runtime PoC can execute).

Severity summary of confirmed findings:

- **High (3):** marker authenticity binding absent (verify markers, CWE-345); untrusted scanned-repo controls the scan session's own settings/skills (CWE-642); harness scan subprocess with unconditional Bash and a non-enforcing `--readonly` (CWE-94).
- **Medium (21):** rows 4-24 as listed.
- **Low (21):** rows 25-45 as listed.

Code Quality recommendations (from dropped rows, for Phase 3 non-vuln section): restore the missing `),` in config.py:782-783; reject dot-only segments in `_derive_repo_name` (agent + harness); port agent-side argv hardening into `harness/local_harness/clone.py`; reserved-key deny-list for `--repo-property`; operator-configurable `--issues-target-repo` allowlist; re-resolve the verify-client token per request; scope `--add-dir` in harness scan.py to the scanned folder only.
