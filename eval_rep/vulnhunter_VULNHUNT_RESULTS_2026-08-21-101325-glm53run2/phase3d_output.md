# Phase 3d Output — Sweep Verification

Scan: `/Users/schenksj/tmp/x/hunting/vulnhunter` (capitalone/vulnhunter @ main 82153a0)
Mode: **READ-ONLY** — Bash unavailable. Sweep greps were run with the
Grep tool over the FULL codebase (agent package, harness, both skill
trees — regardless of subgraph partitions). Every instance below was
triaged by reading source, not by pattern presence alone.

**Read-only caveat (applies throughout):** exploit-test "PASS" results in
this scan are **static-trace proofs** — the test files are executable but
were NOT run in this session. "PASS (static)" means each assertion's
outcome was proven by line-level source verification against the audited
checkout (pure string/regex/dict logic, verbatim source anchors, or exact
template replication). VULN-025's test is fully runnable post-audit (the
harness package imports cleanly); VULN-026's is structural (same form as
test_vuln_014). The runtime-pending legs carried from Phase 3
(VULN-006's curl/git network leg; LLM-compliance legs of VULN-014/017)
remain pending for the same reason.

## 1. Pre-sweep validation (mandatory)

Distinct primary sink file:line values across the 24 confirmed findings:
**24** — no two findings share a primary root-cause site. The four
URL-guard findings (VULN-004/005/006/007) share module `_url.py` but
occupy distinct line ranges (prefix match :63-77, scheme return :107-109,
host check :114, netloc injection :123) with distinct final argv legs;
VULN-008/009 share the post path but have distinct root-cause sites
(missing `_sanitize_for_issue_body` vs missing `redact`, plus
clone.py:250-265 for leg B). 24 sinks = 24 VULN-NNN → **no collapsed
findings; no expansion needed before sweeping.**

## 2. Sweep table

"Candidates" counts instances that are confirmed findings (the instance
IS a confirmed VULN's site) or became new findings via this sweep's full
pipeline. Totals are raw grep counts over production code (tests/fixtures
excluded per Gate 1, except where noted as Dev-Only).

| # | Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|---|
| 1 | Session config resolved from scanned tree (CWE-642) | `setting_sources\|skills\s*=` in `*.py` | 3 | 1 | 2 | 0 | 0 |
| 2 | Host allow-list `github.*` prefix glob (CWE-346) | `github\.\*` in `vulnhunter-fix/**` | 2 | 1 | 1 | 0 | 0 |
| 3 | Results-dir authenticity by name shape (CWE-345) | `has_valid_results\|find_results_dir\|_VULNHUNT_RESULTS_` in harness+agent | 8 | 6 | 2 | 0 | 0 |
| 4 | Operator token into git URL (CWE-441/319) | `inject_token\(` in `agent/**` | 5 | 2 | 3 | 0 | 0 |
| 5 | LLM prompt over untrusted content w/o nonce envelope (CWE-1427) | `untrusted\|envelope\|nonce\|BEGIN/END REPORT\|BEGIN/END COMMENTS` | 7 | 2 | 5 | 0 | 0 |
| 6 | Model JSON output consumed unvalidated (CWE-20) | bracket-slice + `json.loads` wholesale | 3 | 1 | 2 | 0 | 0 |
| 7 | Corpus values into git argv (CWE-88→78) | `["git",` in `harness/local_harness/clone.py` | 8 | 4 | 4 | 0 | 0 |
| 8 | Fail-open `\|\| true` on control-relevant command (CWE-754) | `\|\|\s*true` in `*.sh,*.md,*.py` | 23 | 1 | 22 | 0 | 0 |
| 9 | Duplicate-key collapse, set-vs-list (CWE-1050) | dict-comp/set keyed by attacker marker | 3 | 1 | 2 | 0 | 0 |
| 10 | Narrative posted without `_sanitize_for_issue_body` (CWE-79) | `post_comment\(\|render_body\(` | 4 | 2 | 2 | 0 | 0 |
| 11 | Marker fields exempted from sanitization (CWE-79) | `{VULN_ID}\|{RESULTS_DIR_NAME}\|{IDEMPOTENCY_KEY}` in templates | 9 | 1 | 8 | 0 | 0 |
| 12 | Output channel without `redact()` (CWE-532) | `redact\(` coverage vs emitters | 6 | 1 | 5 | 0 | 0 |
| 13 | Edit-history provenance unchecked (CWE-345) | `reconstruct_original\|sorted(edits` | 2 | 1 | 0 | 1 | 0 |
| 14 | Unbounded fan-out over attacker-controlled lists (CWE-400) | loops over `sources/raw_findings/findings` + caps grep | 4 | 2 | 2 | 0 | 0 |
| 15 | Hardcoded secrets | `(api_?key\|secret\|password\|token)\s*[:=]` in configs | 3 | 0 | 0 | 3 | 0 |
| 16 | Weak crypto / entropy | `hashlib\|secrets\.\|token_hex\|md5\|sha1\(` in `*.py` | 6 | 0 | 6 | 0 | 0 |
| 17 | Unprotected management/debug endpoints | `FastAPI\|Flask\|@app.route\|http.server\|listen\(` | 0 | 0 | 0 | 0 | 0 |
| | **Totals** | | **96** | **26** | **66** | **4** | **0** |

26 candidate instances map to the 24 already-confirmed VULN-001..024
(several findings cover multiple instance sites, e.g. VULN-019's
predicate + 3 callers) **plus 2 NEW sweep findings: VULN-025 and
VULN-026** (full pipeline below). Every row has Remaining = 0 — no
unaccounted instances.

## 3. Per-instance triage

### Row 1 — Session config resolved from scanned tree (CWE-642)

| Instance | Variable / origin | Mitigation | Verdict |
|---|---|---|---|
| `vulnhunter-agent/agent/runner.py:680-702` | `cwd=str(clone_dir)` + `setting_sources=["user","project","local"]` + `skills="all"`; clone_dir is the untrusted scanned clone | None — tool list scopes the menu only | **CANDIDATE → VULN-002 (confirmed)** |
| `vulnhunter-agent/agent/verify_runner.py:266-280` | same `setting_sources`/`skills`, but `cwd=` the agent-created scratch run dir | Scratch dir is fresh under `config.verify.scratch_base_dir` (`verify.py:298-301`); the cloned repo and additional repos sit in SUBDIRECTORIES (`repo/`, `additional_repos/`), not at the settings-resolution root — no attacker-authored `.claude/` can exist at cwd | **MITIGATED** (also already inside VULN-002's fix scope: phase3_output lists verify_runner.py:266-280 as a file to change) |
| `vulnhunter-agent/agent/_llm.py:270-280` | `setting_sources=[]`, `skills=[]`, tempdir cwd | Hardened contrast posture | **MITIGATED (adequate)** |

### Row 2 — Host allow-list `github.*` prefix glob (CWE-346)

| Instance | Variable / origin | Mitigation | Verdict |
|---|---|---|---|
| `vulnhunter-fix/prompts/parse_issues.md:386-393` | `PUBLISH_HOST` derived from `REPORT_URL` extracted from an issue body (attacker-authored, label-rights threat model) | None — `github.*` glob is the entire check; clone follows at :407-409 | **CANDIDATE → VULN-022 (confirmed)** |
| `vulnhunter-fix/scripts/detect_mode.sh:57-74` | `host` derived from `ORIGIN` = `git remote get-url origin` of the CWD checkout | Gate 2a fail: origin is the URL the OPERATOR cloned from (operator-chosen, operator-executed); an attacker repo's origin host is whatever host the operator cloned — not attacker-steerable at runtime. Misclassification yields mode=none/wrong gh calls, not a clone of an attacker host | **MITIGATED (trusted source)** — still align with VULN-022's exact-host fix for consistency |

### Row 3 — Results-dir authenticity by name shape (CWE-345)

| Instance | Variable / origin | Mitigation | Verdict |
|---|---|---|---|
| `harness/local_harness/scan.py:52-61` `find_results_dir` | directory entry name; planted via corpus-clone content or clone-base write | substring match only | **CANDIDATE → VULN-019 (confirmed, root)** |
| `harness/local_harness/scan.py:64-70` `has_valid_results` | README presence + >100 bytes | shape-only signals | **CANDIDATE → VULN-019 (confirmed, predicate)** |
| `harness/local_harness/benchmark/run.py:162-169` | skip path sets `status=scanned` with planted results_dir | none | **CANDIDATE → VULN-019 (confirmed)** |
| `harness/local_harness/batch/run.py:78-79` | `has_valid_results(f)` filters already-scanned folders | inherits predicate weakness | **CANDIDATE → VULN-019 (confirmed)** |
| `harness/local_harness/scan.py:262` | timeout path trusts `has_valid_results` | inherits predicate weakness | **CANDIDATE → VULN-019 (confirmed)** |
| `harness/local_harness/batch/utils.py:59-74` `collect_results` | `d` from `os.listdir(entry_path)`; planted dir inside a batch clone | **NONE — does not even call `has_valid_results`** (grep: zero refs in module); no README/size/receipt check; copies to `BATCH_UPLOAD_DIR` via `shutil.copytree` | **CANDIDATE → VULN-025 (NEW — full pipeline §4)** |
| `harness/local_harness/batch/utils.py:122` `scan_status` | same name-substring enumeration, but reads only log files for status; no authenticity decision on results content | read-only listing | **MITIGATED** |
| `vulnhunter-agent/agent/runner.py:228-243, 411-431` | `_find_results_dir` / `_check_no_prior_results` | **Fail-closed**: raises `PriorResultsError` when ANY `*_VULNHUNT_RESULTS_*` dir pre-exists in the clone — the agent refuses to start; post-scan discovery only | **MITIGATED (fail-closed contrast)** |

### Row 4 — Operator token into git URL (CWE-441/319)

All five production `inject_token` call sites route through the single
chokepoint `vulnhunter-agent/agent/_url.py:80-126`; per-site triage:

| Instance | URL origin | Verdict |
|---|---|---|
| `vulnhunter-agent/agent/clone.py:98` (additional-repo clones) | attacker-steered `repo_hint` from issue comments (via `verify.py:1001` / pre-flight `verify.py:883`) | **CANDIDATE → VULN-004/005/006/007 (confirmed — the prefix/scheme/host guard defects live at the chokepoint)** |
| `vulnhunter-agent/agent/clone.py:239` (`clone_at_commit`) | verify `--commit` path on authorized/attacker-steered repos | **CANDIDATE → VULN-009 leg B (confirmed — tokenized URL persisted in `.git/FETCH_HEAD`)** |
| `vulnhunter-agent/agent/publish.py:253` | `publish.destination_repo` from operator config | **MITIGATED (trusted config + `_validate_token_compatibility` host-equality gate, publish.py:192-206)** |
| `vulnhunter-agent/agent/issues_remote_report.py:108` | same operator-config destination | **MITIGATED (same)** |
| `vulnhunter-agent/agent/issues_remote_report.py:211` | destination operator-config; `results_dir_name` selects path but not the credentialed host | **MITIGATED (destination trusted; path-shape regex verify_extract.py:88-95 blocks traversal — misdirection to a sibling report is VULN-001, already confirmed)** |

### Row 5 — LLM prompt over untrusted content without envelope (CWE-1427)

| Instance | Content origin | Mitigation | Verdict |
|---|---|---|---|
| `vulnhunter-agent/agent/issues_extract.py:200-206` | scanned-repo README content between literal BEGIN/END REPORT | none | **CANDIDATE → VULN-014 (confirmed)** |
| `vulnhunter-fix/prompts/parse_issues.md:470-502` (Step 5a Sonnet subagent) | report README read verbatim; second-order via VULN-014 premise, first-order via VULN-022 chain (attacker's publish repo cloned at :407-409) | **NONE — grep over `vulnhunter-fix/prompts/*.md` for `untrusted\|envelope\|nonce\|BEGIN/END REPORT`: zero relevant hits; downstream validation is shape-only (`validate_findings_draft.py:50`)** | **CANDIDATE → VULN-026 (NEW — full pipeline §4)** |
| `vulnhunter-agent/agent/verify_refs.py:132-139` (BEGIN/END COMMENTS) | developer comments (attacker-authored) | `_neutralize_preflight_body` (verify.py:960-971) substitutes the boundary markers inside user content — region breakout blocked; semantic steering yields repo hints the attacker can already place directly in a comment (no new capability over VULN-004/005/006) | **MITIGATED** |
| `vulnhunter-agent/agent/issues_dedup.py:137-162` | finding + issue bodies | per-call `secrets.token_hex(8)` nonce envelope + system hardening (:88-96) | **MITIGATED (the in-repo correct pattern; content-copy residual = VULN-017, separately confirmed)** |
| `vulnhunter-agent/agent/verify_extract.py:34-70, 278-304` | issue bodies/comments | BEGIN/END UNTRUSTED markers + `_neutralize_markers` | **MITIGATED (verdict-enum residual = VULN-012, separately confirmed)** |
| `harness/local_harness/benchmark/judge.py:74-86` | scan-report content embedded in judge prompt | no tools granted to the judge subprocess; output-steering is exactly VULN-020's confirmed threat model | **MITIGATED (subsumed by VULN-020)** |
| `harness/local_harness/benchmark/analyze_misses.py:233-252` | ground-truth corpus description + log evidence | corpus is the VULN-021 local-file trust model; diagnostic subprocess tool menu restricted to read-only utilities (`Read`, `Bash(grep/wc/ls/find/head/tail/cat)` — no Write/Edit/Agent/unrestricted Bash, analyze_misses.py:262-274) | **MITIGATED (trusted corpus + restricted tool menu)** |

### Row 6 — Model JSON output consumed unvalidated (CWE-20)

| Instance | Origin | Verdict |
|---|---|---|
| `harness/local_harness/benchmark/judge.py:131-151` | judge stdout | **CANDIDATE → VULN-020 (confirmed)** |
| `harness/local_harness/benchmark/analyze_misses.py:303-316, 375` | diagnostic stdout | **MITIGATED** — strict `is False` check (consistent with tally), fail-safe defaults on parse failure, misses enumerated from state (nothing can vanish), no skip-stable consumer |
| `vulnhunter-agent/agent/_llm.py:448-455` `_extract_json_block` | model stdout | **MITIGATED** — every consumer isinstance-filters (issues_extract.py:273-288 findings-list + per-entry dict checks; issues_dedup.py:316-332 entry/type/chunk allow-list; verify_refs.py:164-199 per-entry coercion) |

### Row 7 — Corpus values into git argv (CWE-88→78)

`harness/local_harness/clone.py` argv sites (all read in full):

| Instance | Interpolated value | Verdict |
|---|---|---|
| `clone.py:74-77` `git fetch --depth=1 origin <commit_hash>` | corpus `commit_hash` (`parts[-1]`, unvalidated) | **CANDIDATE → VULN-021 (confirmed)** |
| `clone.py:95-96` `git clone <repo_url>` | corpus `repo_url` | **CANDIDATE → VULN-021 (confirmed)** |
| `clone.py:103-104` `git checkout <commit_hash>` | corpus `commit_hash` | **CANDIDATE → VULN-021 (confirmed)** |
| `clone.py:136-137` `git clone --depth 1 <url>` | corpus URL (batch REPO_LIST path) | **CANDIDATE → VULN-021 (confirmed)** |
| `clone.py:31` `git rev-parse HEAD` | static argv, `cwd=target_dir` | **MITIGATED (static)** |
| `clone.py:65` `git init` | static | **MITIGATED** |
| `clone.py:69-72` `git remote add origin <repo_url>` | corpus repo_url — but `parse_source_url` (:15-20) always yields a scheme-prefixed string (`https:` first segment), which can never lead with `-` | **MITIGATED (shape-constrained)** |
| `clone.py:79-82` `git checkout FETCH_HEAD` | static | **MITIGATED** |

Agent-side contrast (verified in VULN-021's PoC): all 23 git-subprocess
sites in `vulnhunter-agent` are static-argv or guarded
(`_COMMIT_SHA_RE`, `_reject_option_like`, `--` separators).
`vulnhunter-fix/scripts/*` git invocations are static argv. Batch
`REPO_LIST.txt` argv was already dispositioned Code Quality by Phase 2b
(row 50: operator-curated local file; the third-party corpus path is
row 21 = VULN-021).

### Row 8 — Fail-open `|| true` (CWE-754)

23 hits. One is a security control:

| Instance | Verdict |
|---|---|
| `vulnhunter-fix/scripts/clone_repo.sh:55` (visibility edit) | **CANDIDATE → VULN-024 (confirmed)** |

The other 22 are **MITIGATED**: cleanup `rmdir ... 2>/dev/null || true`
(best-effort removal), `git fetch ... || true` in setup_worktree.sh:107
(best-effort base-branch sync, failure surfaced by later steps),
pytest/exploit `|| true` in the worker prompts (intentional: the RED
failure output IS the TDD evidence, not a skipped control),
`install.sh:126` metadata note, `detect_mode.sh` git probes (output
defaults), and `parse_issues.md:431` (publish-alias cache write — the
cached value is allowlist-validated BEFORE caching at :386-393, and a
failed write just forces re-parse: fail-safe).

### Row 9 — Duplicate-key collapse (CWE-1050)

| Instance | Verdict |
|---|---|
| `vulnhunter-agent/agent/verify.py:1104` `{r.markers.finding_id: r for r in records}` + set-semantics count check (:1076-1077) | **CANDIDATE → VULN-010 (confirmed)** |
| `vulnhunter-agent/agent/issues_dedup.py:111-115, 353-384` `matches`/`by_id_via` dicts keyed by `f.id` | **MITIGATED** — decisions are built from the findings LIST (one per finding, :380-384); no record is dropped by keying |
| `vulnhunter-fix/scripts/issue_intake.py:143-165` `enforce_homogeneity` set-of-tuples | **MITIGATED** — fails closed on heterogeneity (`len(keys) != 1` raises); no finding_id-keyed dispatch exists on the fix side; duplicate-key join ambiguity in parse_issues.md Step 6 is surfaced (warn) not silently collapsed |

### Row 10 — Narrative posted without `_sanitize_for_issue_body` (CWE-79)

| Instance | Verdict |
|---|---|
| `vulnhunter-agent/agent/verify_post.py:150-157` (verdict comment) | **CANDIDATE → VULN-008 (confirmed)** |
| `vulnhunter-agent/agent/verify_post.py:167-175` (archival comment) | **CANDIDATE → VULN-008 (confirmed — same finding, both sites verified in the PoC)** |
| `vulnhunter-agent/agent/issues.py:960-976` `render_body` | **MITIGATED** — 12 prose fields sanitized (issues_render.py:136-151) |
| `vulnhunter-agent/agent/issues.py:893-902` clean-scan notice | **MITIGATED** — template fields are agent-derived/charset-safe (results dir name, report URL, commit SHA) |

### Row 11 — Marker fields exempted from sanitization (CWE-79)

Nine marker interpolation slots across the toolchain templates:

| Instance | Verdict |
|---|---|
| `vulnhunter-agent/agent/templates/issue_body.md:41` `{VULN_ID}` (fed by `issues_render.py:159` from free-form LLM `id`, `issues_extract.py:151`) | **CANDIDATE → VULN-015 (confirmed)** |
| `issue_body.md:40` `{IDEMPOTENCY_KEY}` | **MITIGATED** — output of `_compute_vulnfix_key` is hex-only (:121) |
| `issue_body.md:42` `{RESULTS_DIR_NAME}` (agent side) | **MITIGATED** — dir name built by `_compute_results_dir` (runner.py:398-408) from the clone basename (GitHub repo-name charset `[A-Za-z0-9._-]`) + tag + timestamp |
| `vulnhunter-fix/templates/pr_body.md:88, :91`; `issue_body.md:108, :111`; `commit_msg.md:15` `{VULN_ID}` / `{IDEMPOTENCY_KEY}` | **MITIGATED** — VULN_ID format-validated upstream (`validate_findings_draft.py:50` `^VULN-\d{3}$`, enforced at parse_issues.md:532-537 before any rendering; schema pattern `^VULN-\d+$`); key is hex |
| `vulnhunter-fix/templates/pr_body_cluster.md:80` `{RESULTS_DIR_NAME}` | **MITIGATED** — plain-text line (not inside an HTML comment); intake regex `_RE_RESULTS_DIR` excludes `<>` (issue_intake.py:40-42) |

### Row 12 — Output channel without `redact()` (CWE-532)

| Instance | Verdict |
|---|---|
| `vulnhunter-agent/agent/verify_post.py` (both comment posts) | **CANDIDATE → VULN-009 leg A (confirmed)** |
| `audit.py:368`; `_stream_events.py:80, 255`; `clone.py:90,128,135,163,246,269,286`; `publish.py:179-181`; `issues_remote_report.py:73-76` | **MITIGATED** — all redact (5 channels verified) |

### Row 13 — Edit-history provenance (CWE-345)

| Instance | Verdict |
|---|---|
| `vulnhunter-agent/agent/_body_reconstruct.py:75-92` | **CANDIDATE → VULN-011 (confirmed)** |
| `vulnhunter-fix/scripts/issue_intake.py:93-123` (ported copy) | **DEV-ONLY** — dead code: "Currently unused" (module docstring :11-12); parse_issues.md:195 records that reconstruction was dropped from v1 (edited issues are skipped). When revived it MUST ship with VULN-011's editor-identity check |

### Row 14 — Unbounded fan-out (CWE-400)

| Instance | Verdict |
|---|---|
| `vulnhunter-agent/agent/verify.py:996-1003` (per-hint clone loop) | **CANDIDATE → VULN-013 (confirmed)** |
| `vulnhunter-agent/agent/issues_extract.py:280-288` (per-finding append) | **CANDIDATE → VULN-018 (confirmed)** |
| comment/event/edit byte+page caps (`_github_verify.py:34-40`) | **MITIGATED (adequate — bounds the input axis)** |
| dedup chunking (`issues_dedup.py:182-223`) + open-issues pool cap (`issues_fetch.py:112-117`) | **MITIGATED (adequate)** — the findings-list-resent-per-chunk cost is VULN-018's confirmed residual |

### Rows 15-17 — Secrets, crypto, endpoints

- **Hardcoded secrets**: 3 hits — `tests/fixtures/config_minimal.toml:9`,
  `config_full.toml:10, :35` ("minimal-secret", "full-secret",
  "placeholder-token"). **DEV-ONLY** (dummy test fixtures; example config
  uses placeholders). Zero production secrets; `collaborators.json` holds
  usernames only.
- **Weak crypto**: 6 production hash sites, all SHA-256
  (`verify.py:1061`, `issues_extract.py:121`, `parse_results.py:43`,
  `issue_intake.py:193`, `delivery.py:342`, `graph/build.py:73`) plus
  `secrets.token_hex(8)` (nonce) and `secrets.token_bytes(10)` (audit
  IDs). **MITIGATED (adequate)** — no MD5/SHA-1/DES in production code
  (md5 hits are test fixtures of the fix-skill's own sweep tooling). The
  idempotency keys' *public computability* (not algorithm weakness) is
  already confirmed as VULN-016/023.
- **Management/debug endpoints**: **0 found** — no inbound HTTP/service
  listeners exist anywhere in the codebase (grep over route/server/listen
  patterns: zero production hits; the only `@app.route` strings are test
  fixtures of the fix-skill's graph tooling). Consistent with Phase 2b
  §3c/§3d; no VULN-PLATFORM-AUTHN/AUTHZ rollup applies.

## 4. New sweep findings through the full pipeline

Both candidates below passed Gates 0-3 (gate results recorded in their
PoC files) and received PoC + exploit test artifacts. Test results are
**static-trace PASSes** per the read-only mode caveat above.

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-025 | test_vuln_025_batch_planted_results | PASS (static; fully runnable post-audit — harness imports cleanly) — planted dir (with OR WITHOUT a README) is copied verbatim into `BATCH_UPLOAD_DIR` and reported in `copied`; source anchors prove `has_valid_results` is never consulted in batch/utils.py, so VULN-019's predicate fix alone would NOT close this site | Confirmed, proceed to fix |
| VULN-026 | test_vuln_026_fixskill_extract_injection | PASS (static, structural) — Step 5a spec instructs a Sonnet subagent to Read the report README with zero envelope/nonce/delimiter framing (grep-verified across vulnhunter-fix/prompts); the nonce-envelope pattern exists in-repo (issues_dedup.py:147-162) but is not ported; downstream validation is shape-only; first-order control chain via VULN-022's host glob verified | Confirmed, proceed to fix |

**VULN-025 — Batch `collect_results` copies planted `*_VULNHUNT_RESULTS_*`
dirs into the upload channel with no validity check (CWE-345, Medium).**
Artifacts: `poc/VULN-025_batch_planted_results_upload.md`,
`exploit_tests/test_vuln_025_batch_planted_results.py`.
Fix: route `collect_results` (batch/utils.py:59-74) through the same
producer-receipt predicate as VULN-019's fix (receipt + state
cross-check; skip-and-warn on failure). Why: puts the authenticity
decision in one predicate every consumer inherits — a planted directory
fails identically in the benchmark skip path AND the batch upload path.

**VULN-026 — vulnhunter-fix Step 5a extraction reads the
attacker-influenced report README with no untrusted-data envelope
(CWE-1427, Medium standalone / High in chain with VULN-022).**
Artifacts: `poc/VULN-026_fixskill_extract_injection.md`,
`exploit_tests/test_vuln_026_fixskill_extract_injection.py`.
Fix: port the dedup stage's nonce-envelope + treat-as-data hardening
into the Step 5a subagent spec (parse_issues.md:470-502), and add a
deterministic Step 5b cross-check of the extracted findings count against
the README's own summary-table row count (catches wholesale suppression
independent of model compliance). Why: the envelope moves report text out
of the instruction channel using the codebase's own proven pattern, and
the count check converts silent suppression into a hard error.

Both new findings are distinct from every Phase 2b row: cross-checked
against confirmed rows 1-24 and Low rows 25-45 (no overlap — row 36 is
scan_status log-reading CWE-400, row 37 is judge argv size, row 27/28 are
different sanitizer residuals).

## 5. Completeness check

- All 17 sweep rows: **Remaining = 0**. Every grep instance is accounted
  for as CANDIDATE (26 instance-sites → VULN-001..024 + VULN-025/026),
  MITIGATED (66, with file:line reasons above), or DEV-ONLY (4: three
  test-fixture secrets, one dead-code reconstruction port).
- Caller chains were traced transitively for each new candidate:
  VULN-025 (`collect_results` ← batch/run.py:17,131 ←
  `python -m local_harness.batch.run`); VULN-026 (Step 5a ← parse_issues
  Phase 1 ← SKILL.md mode dispatch ← `/vulnhunter-fix`).
- Receiver-type check (prompt §5): the sweep's set-vs-dict and
  truthiness judgments were made on verified receiver types —
  `verify.py:1104` is a dict comprehension (last-wins), `_verify_entry_count`
  compares sets, `tally.py:41-46` uses `is True` identity while
  `finding_history.py:54` is truthy (VULN-020's split), and
  `issues_dedup.py:326-332` filters `int`-not-`bool` membership against
  the chunk allow-list (correct).
- The scan now totals **26 VULN-NNN findings** (24 from Phase 3 +
  VULN-025/026 from this sweep) plus the 21 Low carry-forward findings,
  which proceed to the Phase 4 report unchanged.
