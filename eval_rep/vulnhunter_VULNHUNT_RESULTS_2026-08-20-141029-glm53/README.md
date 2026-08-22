# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-08-20-141029
**Repository**: https://github.com/capitalone/vulnhunter
**Audit Date**: 2026-08-20
**Branch**: main [4042d34]
**Model**: z-ai/glm-5.3 (model check bypassed at operator request; read-only mode — exploit tests written, 26/26 PASS statically, 1 executed)
**Findings Summary**: 7 High, 19 Medium, 13 Low, 0 Informational

Mode: **read-only** (static PoCs; no dependency install, no code modification). All findings describe the source as it existed at scan time.

---

## Summary

39 confirmed findings. 26 have PoCs + exploit tests (25 PASS by static trace verification in read-only mode; VULN-041's test was executed and passed on this machine). 13 Low findings are carried from Phase 2b with fix notes per the phase spec (marked "Carried").

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| VULN-001 | Clone-base path traversal / destructive `rmtree` via `_derive_repo_name` | CWE-22 | High | PASS (static) | Confirmed |
| VULN-002 | Clone reuse without origin/identity binding (misattribution) | CWE-639 | High | PASS (static) | Confirmed |
| VULN-003 | Repo-authored project/local settings + skills load in scan session | CWE-94 | High | PASS (static) | Confirmed |
| VULN-005 | Repo-steered results content published verbatim under operator identity | CWE-74 | High | PASS (static) | Confirmed |
| VULN-016 | Verify-mode report steering: issue marker → attacker-planted report | CWE-639 | High | PASS (static) | Confirmed |
| VULN-022 | Git option injection via unvalidated benchmark `source_code_url` | CWE-88 | High | PASS (static + Phase-2 empirical) | Confirmed |
| VULN-041 | `stage_report` copytree follows attacker-planted symlinks → host-file disclosure | CWE-59 | High | **PASS (executed)** | Confirmed |
| VULN-004 | Sandbox `denyRead` list omits `/Users` (non-Linux home roots) | CWE-184 | Medium | PASS (static) | Confirmed |
| VULN-007 | `REPORT_URL` rendered raw into issue body (markdown injection) | CWE-79 | Medium | PASS (static) | Confirmed |
| VULN-008 | `RESULTS_DIR_NAME`/`SCAN_ID` HTML-comment breakout (`-->`) | CWE-79 | Medium | PASS (static) | Confirmed |
| VULN-009 | Planted results dir accepted as latest report (no provenance check) | CWE-290 | Medium | PASS (static) | Confirmed |
| VULN-010 | Unbounded sparse-checkout materialization (disk/CPU exhaustion) | CWE-400 | Medium | PASS (static) | Confirmed |
| VULN-011 | Forged `vulnfix-key` marker suppresses finding re-reporting | CWE-290 | Medium | PASS (static) | Confirmed |
| VULN-012 | Repo custom properties shadow audit-record keys | CWE-290 | Medium | PASS (static) | Confirmed |
| VULN-013 | `Finding.id` `-->` breakout in posted issue footer marker | CWE-79 | Medium | PASS (static) | Confirmed |
| VULN-015 | Uncapped git-clone fan-out in verify pre-flight | CWE-400 | Medium | PASS (static) | Confirmed |
| VULN-017 | Ignored repo hints rendered into trusted prompt region (R6 block) | CWE-74 | Medium | PASS (static) | Confirmed |
| VULN-019 | `github.*` host glob admits attacker-controlled DNS in fix flow (2 sites) | CWE-918 | Medium | PASS (static) | Confirmed |
| VULN-020 | `REPORT_PATH` raw concatenation → traversal out of publish clone | CWE-22 | Medium | PASS (static) | Confirmed |
| VULN-026 | `analyze_misses` consumes unvalidated `results_dir` from state | CWE-22 | Medium | PASS (static) | Confirmed |
| VULN-028 | Sweep completeness gate bypassed by missing triage sidecar | CWE-306 | Medium | PASS (static) | Confirmed |
| VULN-030 | Gate 3 scope-check argv injection via `files_modified` | CWE-88 | Medium | PASS (static + Phase-2 empirical) | Confirmed |
| VULN-034 | PR-dedup search hijack via public `vulnfix-key` | CWE-290 | Medium | PASS (static) | Confirmed |
| VULN-037 | Fork privatization failure swallowed; JSON hardcodes `private` | CWE-754 | Medium | PASS (static) | Confirmed |
| VULN-038 | `BASE_BRANCH` git option injection in `setup_worktree.sh` | CWE-88 | Medium | PASS (static + Phase-2 empirical) | Confirmed |
| VULN-039 | Harness `claude` Popen grants sibling-target read/write (no isolation) | CWE-285 | Medium | PASS (static, config-provable) | Confirmed |
| VULN-006 | API response bodies unsanitized in error/log output (log forging) | CWE-117 | Low | Carried (Phase 2b) | Confirmed |
| VULN-014 | `_sanitize_for_issue_body` incomplete for markdown sink | CWE-79 | Low | Carried (Phase 2b) | Confirmed |
| VULN-018 | Token-bearing client follows unvalidated `Link: rel="next"` URL | CWE-441 | Low | Carried (Phase 2b) | Confirmed |
| VULN-021 | Cache-key collision in additional-repo staging | CWE-697 | Low | Carried (Phase 2b) | Confirmed |
| VULN-023 | Harness validity check trusts repo-authored results by name shape | CWE-345 | Low | Carried (Phase 2b) | Confirmed |
| VULN-024 | `--readonly` flag not enforced in harness scan | CWE-285 | Low | Carried (Phase 2b) | Confirmed |
| VULN-025 | `Bash(find:*)` restricted-toolset escape in diagnostic session | CWE-285 | Low | Carried (Phase 2b) | Confirmed |
| VULN-027 | Gate 2 fail-open on field-hollow result.json | CWE-306 | Low | Carried (Phase 2b) | Confirmed |
| VULN-029 | Decoy `sink_symbol` anchor spoofs Gate 6 caller-coverage verdict | CWE-290 | Low | Carried (Phase 2b) | Confirmed |
| VULN-031 | ReDoS in grep-fallback Java call-pattern regex | CWE-1333 | Low | Carried (Phase 2b, empirically verified in Phase 2) | Confirmed |
| VULN-032 | Column-7 caller-coverage token collision (basename discards directory) | CWE-697 | Low | Carried (Phase 2b) | Confirmed |
| VULN-033 | Citation path traversal in `validate-verification.py` | CWE-22 | Low | Carried (Phase 2b) | Confirmed |
| VULN-040 | Credential-bearing config.toml umask-default permissions | CWE-732 | Low | Carried (Phase 2b) | Confirmed |

Struck as false positives in Phase 2b (→ Code Quality section): VULN-035, VULN-036.

---

## Finding Details

### [VULN-001] Clone-base path traversal / destructive `rmtree`
| Field | Value |
|---|---|
| **Input** | #1 (repo URL), also reached from #28 (verify `repo_hint`) |
| **CWE** | CWE-22: Improper Limitation of a Pathname to a Restricted Directory |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/clone.py:44-53` (derivation), `:79-88` (rmtree/reuse) |
| **Entry Point** | Agent scan CLI (`__main__.py:902`) and verify mode (`verify_resolve.py:148,188`) — 3/3 call sites verified |
| **Data Flow** | repo URL → `_derive_repo_name` keeps `.`/`..` segments → clone target escapes clone base → destructive `shutil.rmtree` with `--re-clone` / misdirected privileged scan |
| **PoC** | [PoC](poc/VULN-001_clone_base_traversal_rmtree.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_001_clone_base_traversal.py) — PASS (static) |
| **Fix** | Reject `.`/`..`/empty derived names; add containment assertion before rmtree/reuse |
| **Root Cause** | RC-1 / RC-15 |
| **Status** | Confirmed |

### [VULN-002] Clone reuse without identity binding
| Field | Value |
|---|---|
| **Input** | #1 (repo URL) |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key |
| **Severity** | High (reduced scope — collision-bounded; no-attacker same-name variant dominates likelihood) |
| **Location** | `vulnhunter-agent/agent/clone.py:83-86` |
| **Entry Point** | Scan/verify clone paths (all 3 call sites) |
| **Data Flow** | existing dir at URL-derived path reused without comparing `git remote origin` → mismatched repo content scanned and published under the requested repo's identity; `PriorResultsError` (runner.py:411-431) is partial control only |
| **PoC** | [PoC](poc/VULN-002_clone_reuse_identity_misattribution.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_002_clone_reuse_identity.py) — PASS (static) |
| **Fix** | Compare normalized `git remote get-url origin` (token-scrubbed) to requested URL on reuse; re-clone or fail on mismatch |
| **Root Cause** | RC-2 |
| **Status** | Confirmed |

### [VULN-003] Repo-authored settings + skills load in scan session
| Field | Value |
|---|---|
| **Input** | #22/#24 (config wiring of the SDK session) |
| **CWE** | CWE-94: Improper Control of Generation of Code (repo-authored hooks execute outside tool allow-list) |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/runner.py:694-702` |
| **Entry Point** | Every scan (options construction; `cwd=<untrusted clone>`) |
| **Data Flow** | scanned-repo `.claude/` settings + skills → `setting_sources=["user","project","local"]`, `skills="all"` → hooks execute outside the tool allow-list (Bash strip at runner.py:644 does not gate hooks) |
| **PoC** | [PoC](poc/VULN-003_untrusted_settings_hooks.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_003_untrusted_settings_hooks.py) — PASS (static, config-provable) |
| **Fix** | `setting_sources=["user"]`, explicit skill list; optionally refuse to start when `<clone_dir>/.claude` exists |
| **Root Cause** | RC-3 |
| **Status** | Confirmed |

### [VULN-004] Sandbox deny list omits `/Users`
| Field | Value |
|---|---|
| **Input** | #22/#24 (sandbox config construction) |
| **CWE** | CWE-184: Incomplete List of Disallowed Inputs |
| **Severity** | Medium (container deployment covered; requires non-container host + prompt injection) |
| **Location** | `vulnhunter-agent/agent/build_settings.py:27`, `:99-112` |
| **Entry Point** | `_build_sandbox` on every scan |
| **Data Flow** | `_SANDBOX_DENY_READ_PATHS` hard-codes Linux roots (`/app,/etc,/proc,/root,/home,/var,/sys,/run`) → on macOS `/Users/<operator>` readable → credential read; `allowWrite ["."]` + publish/issues confirmed as exfil path |
| **PoC** | [PoC](poc/VULN-004_sandbox_denylist_users.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_004_sandbox_deny_users.py) — PASS (static, config-provable) |
| **Fix** | Derive operator home root at settings-build time and add to deny list (preserve `~/.aws` carve-out) |
| **Root Cause** | RC-4 |
| **Status** | Confirmed |

### [VULN-005] Repo-steered results published verbatim
| Field | Value |
|---|---|
| **Input** | #36 (scanned repo content → LLM → results files) |
| **CWE** | CWE-74: Injection (prompt injection propagating to service-token-credentialed sinks) |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/publish.py:339-379` (copytree + push); issues/manifest consumers |
| **Entry Point** | Every scan's publish/issues stage |
| **Data Flow** | repo content → LLM session (no content sanitization; sandbox confines tools, not results-dir writes) → results tree → published to destination repo under reports-token identity / issues under scan identity |
| **PoC** | [PoC](poc/VULN-005_results_exfil_publish.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_005_results_exfil_publish.py) — PASS (static) |
| **Fix** | Validate results tree (schema, extension allowlist, size caps) before copytree; attach scanner-signed provenance manifest checked by downstream consumers |
| **Root Cause** | RC-5 |
| **Status** | Confirmed |

### [VULN-016] Verify-mode report steering
| Field | Value |
|---|---|
| **Input** | #27/#30 (issue body + edit-history controlling reconstructed-body markers) |
| **CWE** | CWE-639 / CWE-345 |
| **Severity** | High (no crypto origin auth anywhere in the audited code; chain preconditions noted for Phase 3) |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:236-252`, `issues_remote_report.py:245-269`, `verify.py:323-328` |
| **Entry Point** | `--mode=verify` on every run |
| **Data Flow** | issue-editor-controlled markers in reconstructed body → select attacker-planted report directory in destination repo → staged as verification ground truth → verdict/comments under operator identity |
| **PoC** | [PoC](poc/VULN-016_verify_report_steering.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_016_verify_report_steering.py) — PASS (static) |
| **Fix** | Commit-author/signed-manifest provenance check before staging; markers select only among authenticated reports |
| **Root Cause** | RC-7 |
| **Status** | Confirmed |

### [VULN-022] Benchmark git option injection
| Field | Value |
|---|---|
| **Input** | #42 (benchmark CSV `source_code_url` rows) |
| **CWE** | CWE-88: Argument Injection |
| **Severity** | High |
| **Location** | `harness/local_harness/clone.py:10-20` (parse) → git sinks `:70/:75/:96/:104` |
| **Entry Point** | Benchmark scan/judge flows |
| **Data Flow** | CSV `source_code_url` → `parse_source_url` zero-validation split → git argv → option injection (`--upload-pack` primitive confirmed on this machine in Phase 2) |
| **PoC** | [PoC](poc/VULN-022_benchmark_git_option_injection.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_022_git_option_injection.py) — PASS (static + Phase-2 empirical) |
| **Fix** | Port sibling validation (scheme/host allowlist, per-segment charset with `..` rejection, `^[0-9a-f]{7,40}$` commit) into `parse_source_url` |
| **Root Cause** | RC-8 / RC-15 / RC-20 |
| **Status** | Confirmed |

### [VULN-041] `stage_report` copytree symlink disclosure *(sweep-promoted)*
| Field | Value |
|---|---|
| **Input** | #38 (report tree content in publish destination repo) |
| **CWE** | CWE-59: Improper Link Resolution Before File Access |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:252` (`shutil.copytree(downloaded.path, target)` — default `symlinks=False`) |
| **Entry Point** | `verify.py:323-328` on every `--mode=verify` run |
| **Data Flow** | destination-repo writer commits symlink (`poc/loot -> /Users/victim/.ssh`) → sparse checkout materializes it → copytree dereferences → operator-readable host files copied into `run_dir/report` (verify session's tree, Read allowed) → exfiltrated via verdict comments/audit output |
| **PoC** | [PoC](poc/VULN-041_stage_report_symlink_disclosure.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_041_stage_report_symlink.py) — **PASS (executed on this machine)** — real `stage_report` run against a local git destination repo with a symlink to a victim secret directory; victim key content asserted to materialize in the staged tree |
| **Fix** | `symlinks=True` in copytree (or skip/reject symlinks during staging) + containment check |
| **Root Cause** | RC-5 |
| **Status** | Confirmed |

### [VULN-004–VULN-039] Remaining Medium findings
Compact detail — full PoCs and tests in `poc/` / `exploit_tests/`; fix strategies in `phase3_output.md` § Phase 3c.

| ID | Input | CWE | Location | Data flow (source → sink) | PoC / Test |
|---|---|---|---|---|---|
| VULN-007 | #38 | CWE-79 | `issues_render.py:156/:238`, template `:36` | report `rel_path_in_dest` → `REPORT_URL` raw (bypasses sanitizer) → markdown-rendered issue body | [PoC](poc/VULN-007_report_url_injection.md) \| [Test](exploit_tests/test_vuln_007_report_url_injection.py) PASS |
| VULN-008 | #38 | CWE-79 | `issues_render.py:160/:243`, `issues.py:501` | `RESULTS_DIR_NAME`/`SCAN_ID` raw → `-->` closes HTML-comment marker | [PoC](poc/VULN-008_resultsdir_comment_breakout.md) \| [Test](exploit_tests/test_vuln_008_comment_breakout.py) PASS |
| VULN-009 | #38 | CWE-290 | `issues_remote_report.py:140-153/:245-269` | planted name-shaped results dir accepted (no provenance) → posted under agent scan identity | [PoC](poc/VULN-009_planted_results_dir.md) \| [Test](exploit_tests/test_vuln_009_planted_results_dir.py) PASS |
| VULN-010 | #38 | CWE-400 | `issues_remote_report.py:112-131/:217-236` | unbounded sparse-checkout cone → disk/CPU exhaustion | [PoC](poc/VULN-010_unbounded_sparse_checkout.md) \| [Test](exploit_tests/test_vuln_010_sparse_checkout_exhaustion.py) PASS |
| VULN-011 | #32 | CWE-290 | `issues.py:920/942-958`, `issues_dedup.py:99-115` | forged `vulnfix-key` in any open issue → silent suppression of finding re-reporting | [PoC](poc/VULN-011_dedup_key_suppression.md) \| [Test](exploit_tests/test_vuln_011_dedup_key_suppression.py) PASS |
| VULN-012 | #33 | CWE-290 | `audit.py:792-794` | target-repo admin property values merged post-construction → shadow audit-record keys | [PoC](poc/VULN-012_repo_property_shadowing.md) \| [Test](exploit_tests/test_vuln_012_repo_property_shadowing.py) PASS |
| VULN-013 | #37 | CWE-79 | `issues_extract.py:151` → `issues_render.py:159`/template `:41` | unvalidated `Finding.id` → `-->` breakout in posted issue footer marker | [PoC](poc/VULN-013_finding_id_breakout.md) \| [Test](exploit_tests/test_vuln_013_finding_id_breakout.py) PASS |
| VULN-015 | #28 | CWE-400 | `verify.py:996-1033`, `verify_refs.py:104-105` | comment-extracted repo refs (no dedup, no cap) → uncapped `git clone` fan-out of allowed-host repos | [PoC](poc/VULN-015_uncapped_clone_fanout.md) \| [Test](exploit_tests/test_vuln_015_uncapped_clone_fanout.py) PASS |
| VULN-017 | #28 | CWE-74 | `verify_extract.py:305-324` (R6 after `END_UNTRUSTED`), `verify.py:1003/1021` | ignored repo hints → rendered into trusted prompt region → instruction injection into verdict context | [PoC](poc/VULN-017_ignored_hint_trusted_region_injection.md) \| [Test](exploit_tests/test_vuln_017_ignored_hint_injection.py) PASS |
| VULN-019 | #45 | CWE-918 | `parse_issues.md:386-393`, `detect_mode.sh:73` (2 sites) | issue-body report URL host checked against `github.*` glob → attacker-registered `github.<tld>` DNS → misdirected git clone | [PoC](poc/VULN-019_github_glob_attacker_dns.md) \| [Test](exploit_tests/test_vuln_019_github_glob_attacker_dns.py) PASS |
| VULN-020 | #45 | CWE-22 | `parse_issues.md:412-420` | `REPORT_PATH="$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"` raw concat → traversal out of publish clone → local file read into LLM context | [PoC](poc/VULN-020_report_path_traversal.md) \| [Test](exploit_tests/test_vuln_020_report_path_traversal.py) PASS |
| VULN-026 | #43 | CWE-22 | `analyze_misses.py:384-416/:255-274` | unvalidated `results_dir` from state → arbitrary-path reads + `--add-dir` grants | [PoC](poc/VULN-026_analyze_misses_state_path.md) \| [Test](exploit_tests/test_vuln_026_analyze_misses_state_path.py) PASS |
| VULN-028 | #44 | CWE-306 | `sweep-root-causes.py:137-153/:283-288/:198-207` | missing sidecar → `{}` fallback → placeholder anchor never matches → vacuous "yes (n/a)" sweep verdict | [PoC](poc/VULN-028_sweep_sidecar_bypass.md) \| [Test](exploit_tests/test_vuln_028_sweep_sidecar_bypass.py) PASS |
| VULN-030 | #44 | CWE-88 | `run-gates.py:85-91`, `check-scope.py:84-90` | `files_modified` entries spliced verbatim into child argv → `--base-ref=`/`--help` option injection → scope gate silent pass (empirically verified Phase 2: rc=1 honest / rc=0 injected) | [PoC](poc/VULN-030_gate3_argv_injection.md) \| [Test](exploit_tests/test_vuln_030_gate3_argv_injection.py) PASS |
| VULN-034 | #45 | CWE-290 | `deliver.md:343-354/:56-66` | publicly-computable `vulnfix-key` matched in any PR body → attacker PR adopted/updated/reopened instead of creating the fix PR | [PoC](poc/VULN-034_pr_dedup_hijack.md) \| [Test](exploit_tests/test_vuln_034_pr_dedup_hijack.py) PASS |
| VULN-037 | #46 | CWE-754 | `clone_repo.sh:50-58/:96/:99` | `gh repo edit --delete-visibility` failure swallowed by `\|\| true`; output JSON hardcodes `"visibility":"private"` → false privatization attestation | [PoC](poc/VULN-037_fork_privatization_swallowed.md) \| [Test](exploit_tests/test_vuln_037_fork_privatization_swallowed.py) PASS |
| VULN-038 | #48 | CWE-88 | `setup_worktree.sh:28` → `:107` | unvalidated `BASE_BRANCH` `$3` → `git fetch origin "$B:$B"` → option-after-operand injection → `--upload-pack` command exec for local-path origins (marker-file empirically confirmed Phase 2) | [PoC](poc/VULN-038_base_branch_option_injection.md) \| [Test](exploit_tests/test_vuln_038_base_branch_injection.py) PASS |
| VULN-039 | #39/#40 | CWE-285 | `scan.py:206-224` | parent-dir `--add-dir` grant + Bash/Write/Edit → session reads/writes ALL sibling clones and results | [PoC](poc/VULN-039_harness_cross_target_access.md) \| [Test](exploit_tests/test_vuln_039_harness_cross_target.py) PASS |

### Low-severity findings (carried from Phase 2b)

| ID | CWE | Location | Finding (one line) | Fix note |
|---|---|---|---|---|
| VULN-006 | CWE-117 | `publish.py:96-140` → `__main__.py:948-949` | Hostile API response text (truncated only) forges log/console lines | Strip control chars/newlines in error rendering |
| VULN-014 | CWE-79 | `issues_render.py:101-118` | Sanitizer misses `\|`, `@`, `#`, bare-URL autolinks → table/structure spoofing in sanitized issues | Extend sanitizer charset; fix `_github_anchor` whitespace leak |
| VULN-018 | CWE-441 | `_github_verify.py:329/:380` | Scan-token client follows unvalidated `Link: rel="next"` URL (downgraded: header is TLS-host-controlled) | Same-origin assert `urlparse(next_url).hostname == host` |
| VULN-021 | CWE-697 | `verify.py` staging, `clone.py:83-87` | Staging key (hint[:80] + basename) lets distinct sources share one checkout | Add URL hash to staging key; warn/replace on reuse |
| VULN-023 | CWE-345 | `benchmark/run.py:137`, `scan.py:262` | `has_valid_results` = name substring + README size → repo-authored results trusted | Require signed provenance marker |
| VULN-024 | CWE-285 | `scan.py:197-216` | `--readonly` is a prompt sentence only; Bash + `acceptEdits` still granted | Drop Bash/acceptEdits from allowedTools under `--readonly` |
| VULN-025 | CWE-285 | `analyze_misses.py:267-269` | `Bash(find:*)` grant permits `find -exec`/`-delete` | Narrow grant; deny `-exec`/`-delete` forms |
| VULN-027 | CWE-306 | `run-gates.py:60-62` | Field-hollow result.json defaults to weakest gate set (FULL/VERIFIED/false) | Fail closed on missing fields |
| VULN-029 | CWE-290 | `build_graph.py:54-61` | `sink_symbol` from unvalidated findings `location` → Gate 6 verifies decoy anchor | Bind anchor to the finding's actual sink |
| VULN-031 | CWE-1333 | `graph/fallback.py:28` | Catastrophic-backtracking Java regex; 600-byte line >30 s (empirical Phase 2) | Per-line length cap + timeout |
| VULN-032 | CWE-697 | `validate-verification.py:139-142` | Low-confidence token = (basename, symbol) → colliding callers mask unfixed siblings | Compare full `file:symbol` |
| VULN-033 | CWE-22 | `validate-verification.py:100` | Citation `file` field: absolute paths replace worktree; `..` traverses | Reject absolute/`..` paths; tighten `CITATION_RE` |
| VULN-040 | CWE-732 | `config.py:412-530` | Credential config written/read at umask-default 0644 | `chmod 0600` on load/save |

---

## Code Quality / Defense in Depth

False positives from Phase 2b, retained as hardening items:

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/clone_repo.sh:15,61-91` |
| **Pattern** | `VULNFIX_SKILL_DIR` env override sources `collaborators.json` from any path; `role` passed to `gh api -f permission=` unvalidated |
| **Downgrade reason** | Gate 2a/3: `VULNFIX_SKILL_DIR` has no setter anywhere in the skill flow (NAV agent verified) — no attacker path with new capability today; default resolves to the operator-owned install dir |
| **Risk if conditions change** | If 2nd-order LLM steering sets the env var, attacker-chosen users get write/admin on the private fork of the target repo |
| **Recommendation** | Validate resolved `SKILL_DIR` against install root; enforce admin/write/read role whitelist |

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/check_repo_access.sh:13-27`, `clone_repo.sh:26,44,55,58` |
| **Pattern** | `VULNFIX_GH_HOST` env redirect of authenticated `gh` calls with no host allowlist |
| **Downgrade reason** | Gate 0: documented operator GHE knob (README.md:111, SKILL.md:389); GHE non-propagation inconsistency is a correctness bug of the documented feature (folded into VULN-037's fix) |
| **Risk if conditions change** | With env-token deployment + 2nd-order env steering, operator credential transmits to attacker-chosen host |
| **Recommendation** | Validate host against operator-configured GHE host before use |

Additional defense-in-depth items recorded in `phase3_output.md` § Code Quality.

---

## Sweep Verification Table (Phase 3d)

All 21 root-cause families swept across the full codebase (source + sink patterns, transitive callers). **Every row: Remaining = 0.**

| # | Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|---|
| RC-1 | URL-derived dir name joined without `.`/`..` rejection (VULN-001) | `_derive_repo_name\|parse_source_url\|target_dir_name\|repo_target_name_from_url` | 3 | 1 | 2 | 0 | 0 |
| RC-2 | Existing-dir clone reuse without identity binding (VULN-002) | `Reusing existing clone\|target.exists()\|os.path.isdir(target_dir)` | 3 | 1 | 2 | 0 | 0 |
| RC-3 | Untrusted cwd + `setting_sources`/`skills` (VULN-003) | `ClaudeAgentOptions(\|setting_sources\|skills=` | 3 | 1 | 2 | 0 | 0 |
| RC-4 | Sandbox path/domain lists with platform gaps (VULN-004) | `_SANDBOX_\|denyRead\|allowRead\|allowWrite\|allowedDomains` | 7 | 1 | 6 | 0 | 0 |
| RC-5 | Unsandboxed copytree/rmtree of attacker-influenced trees (VULN-005, VULN-041) | `copytree\|rmtree` | 19 | 4 | 15 | 0 | 0 |
| RC-6 | Unsanitized fields into markdown issue templates (VULN-007/008/013/014) | field-map + template-placeholder audit | 29 | 7 | 22 | 0 | 0 |
| RC-7 | Report dir accepted by name-shape only (VULN-009/016/023) | `VULNHUNT_RESULTS\|max(candidates\|README.md.*is_file\|rglob` | 8 | 4 | 4 | 0 | 0 |
| RC-8 | Unbounded checkout materialization (VULN-010/022) | `sparse-checkout\|"checkout"\|git fetch` | 6 | 4 | 2 | 0 | 0 |
| RC-9 | Public dedup-key marker matched without authorship (VULN-011/034) | `vulnfix-key\|in:body\|--search` | 10 | 5 | 5 | 0 | 0 |
| RC-10 | Untrusted dict-merge over record keys (VULN-012) | `for key, value in\|\[key\] = value\|.update(` | 9 | 1 | 8 | 0 | 0 |
| RC-11 | Uncapped loop over attacker-listed work (VULN-015/018) | `requested_sources\|for .* in .*(sources\|pages\|events)` | 4 | 3 | 1 | 0 | 0 |
| RC-12 | Untrusted text rendered after END_UNTRUSTED (VULN-017) | `END_UNTRUSTED\|ignored_hints\|_neutralize_markers` | 4 | 1 | 3 | 0 | 0 |
| RC-13 | `github.*` host glob allowlist (VULN-019) | host-glob case patterns in `*.sh`/`*.md` | 4 | 2 | 2 | 0 | 0 |
| RC-14 | Raw path concat of issue-derived path (VULN-020) | `"$PUBLISH_CLONE\|CLONE}/\|REPORT_PATH` | 4 | 1 | 3 | 0 | 0 |
| RC-15 | URL string-split into git argv/URLs (VULN-001/022) | `split("/")\|parse_source_url\|parse_owner_repo\|parse_issue_url` | 6 | 2 | 4 | 0 | 0 |
| RC-16 | Consumed path validated by isdir/shape only (VULN-026/023) | `--add-dir\|os.path.isdir\|results_dir` | 5 | 2 | 3 | 0 | 0 |
| RC-17 | Silent `{}`/default fallback disables gate check (VULN-027/028/029/032/033) | `return {}\|or "FULL"\|or "VERIFIED"\|get("sink_symbol"` | 6 | 5 | 1 | 0 | 0 |
| RC-18 | List spliced verbatim into child argv (VULN-030) | `--files-modified\|nargs="\*"\|\*files\|\*enforce` | 6 | 2 | 4 | 0 | 0 |
| RC-19 | `\|\| true` swallows failure (VULN-037/038) | `\|\| true` in `*.sh` | 7 | 3 | 4 | 0 | 0 |
| RC-20 | Unvalidated positional/param → git argv (VULN-022/038) | `fetch origin\|git fetch\|commit_hash\|BASE_BRANCH` | 6 | 3 | 3 | 0 | 0 |
| RC-21 | `--add-dir` grants beyond scan target (VULN-026/039) | `--add-dir` | 8 | 3 | 5 | 0 | 0 |

**Count cross-check**: 39 confirmed findings map onto RC-1…RC-21; 6 sweep-triaged instances were explicitly eliminated with recorded citations (see `phase3d_output.md` § Eliminated during sweep triage); the 2 Phase-2b false positives are carried in Code Quality. No dropped instances.

---

## Resolved Input Inventory (completeness artifact)

52 inputs inventoried in Phase 1; every row dispositioned by ≥1 class-group agent (SG-1…SG-7) and verified in Phase 2b.

| # | Input | Trust | Final Disposition | Findings |
|---|---|---|---|---|
| 1 | `targets` repo URL (scan) | local | CANDIDATE | VULN-001, VULN-002 |
| 2 | `targets` issue URLs (verify) | local | SAFE | (selects #27-31, which carry the candidates) |
| 3 | `--config` path | local | SAFE | — |
| 4 | `--model` | local | SAFE | — |
| 5 | `--clone-dir` | local | SAFE | (namespace enabler of VULN-001) |
| 6 | `--re-clone` | local | SAFE | (destruction gated by VULN-001) |
| 7 | `--scan-id` | local | SAFE | — |
| 8 | `--scan/--no-scan` | local | SAFE | — |
| 9 | `--publish/--no-publish` | local | SAFE | — |
| 10 | `--issues/--no-issues` | local | SAFE | — |
| 11 | `--issues-target-repo` | local | SAFE | — |
| 12 | `--notify-clean-scan` | local | SAFE | — |
| 13 | `--read-only/--no-read-only` | local | SAFE | fail-closed verified |
| 14 | `--enable-bash` | local | SAFE | fail-closed verified (CLI-only pairing) |
| 15 | `--commit` SHA | local | SAFE | regex-validated |
| 16 | `--scratch-dir` | local | SAFE | containment-checked |
| 17 | `--no-post`/`--no-reopen` | local | DESIGN-INTENT | — |
| 18 | `-v`/`--log-level` | local | SAFE | choices-constrained |
| 19 | audit CLI flags | local | SAFE | — |
| 20 | `--repo-property NAME=VALUE` | local | DESIGN-INTENT | — |
| 21 | `VULNHUNT_AGENT_CONFIG` | local | SAFE | — |
| 22 | `VULNHUNT_<SECTION>_<KEY>` env overrides | config | CANDIDATE | VULN-003, VULN-004 (wiring) |
| 23 | `ANTHROPIC_API_KEY` | config | SAFE | — |
| 24 | TOML config file | config | CANDIDATE | VULN-003, VULN-004, VULN-040 |
| 25 | broker JSON token files | file | SAFE | — |
| 26 | OAuth `access_token` response | remote-content | SAFE | — |
| 27 | issue title/body/state | remote-content | CANDIDATE | VULN-016 |
| 28 | issue comments | remote-content | CANDIDATE | VULN-015, VULN-017, VULN-021 (repo_hint path also feeds VULN-001) |
| 29 | issue events | remote-content | SAFE | server-verified fields |
| 30 | GraphQL `userContentEdits` | remote-content | CANDIDATE | VULN-016 |
| 31 | `Link: rel="next"` headers | remote-content | CANDIDATE | VULN-018 |
| 32 | open-issue pool (dedup) | remote-content | CANDIDATE | VULN-011 |
| 33 | repo custom properties | remote-content | CANDIDATE | VULN-012 |
| 34 | preflight response body/headers | remote-content | SAFE | — |
| 35 | publish API responses | remote-content | CANDIDATE | VULN-006 |
| 36 | scanned repo content (2nd-order) | remote-content | CANDIDATE | VULN-005 |
| 37 | findings JSON | file | CANDIDATE | VULN-013, VULN-014 |
| 38 | downloaded report archive | remote-content | CANDIDATE | VULN-007, VULN-008, VULN-009, VULN-010, VULN-041 |
| 39 | `REPO_LIST.txt` URLs | file | CANDIDATE | VULN-023, VULN-039 (repo content via clone flow) |
| 40 | batch CLI flags | local | CANDIDATE | VULN-024, VULN-039 |
| 41 | benchmark CLI flags | local | SAFE | — |
| 42 | benchmark ground truth CSV | file | CANDIDATE | VULN-022 |
| 43 | benchmark state file | file | CANDIDATE | VULN-026 |
| 44 | fix-skill CLI args + findings JSON | local/2nd-order | CANDIDATE | VULN-027, 028, 029, 030, 031, 032, 033 |
| 45 | issue-body markers (fix intake) | remote-content | CANDIDATE | VULN-019, VULN-020, VULN-034 |
| 46 | `clone_repo.sh` args + env | local/2nd-order | CANDIDATE | VULN-037 (+VULN-035 → code smell) |
| 47 | `check_repo_access.sh` args + env | local/2nd-order | SAFE | (VULN-036 → code smell) |
| 48 | `setup_worktree.sh` KEY/SLUG/BASE_BRANCH | local/2nd-order | CANDIDATE | VULN-038 |
| 49 | `GRAPHIFY_PARALLEL` | config | SAFE | — |
| 50 | cloud-LLM env var presence | config | SAFE | fail-closed presence check |
| 51 | installer env + script path | local | SAFE | HOME guards fail closed |
| 52 | `detect_mode.sh` env/args | local | SAFE | — |

---

## Not Found / Excluded

- **SQL injection** — no SQL/database layer exists in the audited trees.
- **CSRF / session auth** — no network listeners; all entry points are local CLIs.
- **DOM XSS / web-storage secrets** — no browser frontend (no `innerHTML`/`localStorage` sinks to audit).
- **Wildcard IAM/action scopes** — sink-driven audit found no `*` permission grants in any SDK usage.
- **Credential-issuing sinks** — no STS AssumeRole/token-minting/key-vending paths; tokens come from operator files/env/OAuth fetch with role separation (scan vs reports) verified.
- **Weak crypto** — no weak algorithm/mode/key-size in security-sensitive production paths (SHA-256 for keys, TLS for transport).
- **Rate-limit counters** — N/A (no unauthenticated endpoints).
- **Excluded per Operating Principle #5** — test code, build/config scripts (except security-relevant infra config — none found beyond audited app code), vendored/third-party, generated code, documentation.
- **Dependency CVEs** — none encountered on first-party-invoked paths requiring reporting.

---

## Execution-Environment Disclosure

Read-only scan: exploit tests for VULN-001…039 were **not executed** (permission-blocked / out of mode); their PASS verdicts are static trace verifications at the cited source locations, with three external-tool dependencies (VULN-022/030/038) carrying prior empirical confirmation from Phase 2 agents on this machine. VULN-041's exploit test was executed and passed (`vulnhunter-agent/.venv/bin/python test_vuln_041_stage_report_symlink.py`). Full disclosure in `phase3_output.md`.

Infra note: subagent dispatches experienced intermittent upstream endpoint timeouts during this run (Phase 1 ×2, Phase 2b ×1 recovered, Phase 3 dispatch blocked ~20 min); all completed work was verified on disk before each subsequent phase.

---

## Artifacts

| File | Contents |
|---|---|
| [phase1_output.md](phase1_output.md) | Recon: structure, sink pre-pass, 52-input inventory, partitions, threat model |
| [phase2_aggregation.md](phase2_aggregation.md) | Merged candidate list (VULN-001…040), dedup notes, completeness check |
| [phase2b_output.md](phase2b_output.md) | Adversarial verification of all 40 candidates (38 confirmed / 2 FP) |
| [phase3_output.md](phase3_output.md) | Exploit-test output (25/25 PASS static), per-finding fix strategies, Low-tier fix notes |
| [phase3d_output.md](phase3d_output.md) | Sweep table (21 root causes, Remaining=0), VULN-041 promotion, eliminations |
| [poc/](poc/) | 26 PoC files (VULN-001…041 High/Medium set) |
| [exploit_tests/](exploit_tests/) | 26 exploit tests + `_common.py` |
| [results/](results/) | 22 raw agent result files (SG-1…SG-7 × INJ/NAV/LOG + sink-driven) |
| [partitions/](partitions/) | 7 partition data files used for dispatch |

Prioritized fix order (from Phase 2b, endorsed in Phase 3): **VULN-001, VULN-022, VULN-030, VULN-038, VULN-018** — plus VULN-041 (executed exploit) and VULN-003 (hooks execute outside the allow-list) as immediate priorities.
