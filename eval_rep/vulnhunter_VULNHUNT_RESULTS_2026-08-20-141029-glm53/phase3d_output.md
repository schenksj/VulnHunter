# Phase 3d: Sweep Verification — Output

Scan: `vulnhunter_VULNHUNT_RESULTS_2026-08-20-141029` · Target: capitalone/vulnhunter @ main (4042d34)
Scope: FULL codebase — `vulnhunter-agent/`, `vulnhunter-fix/` (scripts + prompts + templates), `harness/`, skill prompt docs, install scripts — NOT limited to any subgraph. Prior scan artifacts (`eval_rep/`, `vulnhunter_VULNHUNT_RESULTS_*` dirs, `.venv`, `__pycache__`, tests) are excluded from totals.

## Pre-sweep validation

24 confirmed findings (from `poc/`) → **24 distinct** primary sink `file:line` values (each finding's primary sink listed in phase3_output.md's assignment table; no two share a sink line — VULN-001 vs VULN-002 both touch `agent/clone.py:83-88` but at distinct lines with distinct mechanisms: `rmtree` vs reuse-return). Distinct sink count = 24 = VULN-NNN count → **no collapsed findings; no expansion needed.**

## Sweep table

| # | Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|---|
| RC-1 | URL-derived dir name joined into path without `.`/`..` rejection (VULN-001) | `_derive_repo_name\|parse_source_url\|target_dir_name\|repo_target_name_from_url` in `*.py` | 3 | 1 (VULN-001) | 2 | 0 | 0 |
| RC-2 | Existing-dir clone reuse without identity binding (VULN-002) | `Reusing existing clone\|target.exists()\|os.path.isdir(target_dir)` | 3 | 1 (VULN-002) | 2 | 0 | 0 |
| RC-3 | Untrusted cwd + `setting_sources=[…project,local]` + `skills="all"` (VULN-003) | `ClaudeAgentOptions(\|setting_sources\|skills=` in `*.py` | 3 | 1 (VULN-003) | 2 | 0 | 0 |
| RC-4 | Sandbox path/domain lists with platform gaps (VULN-004) | `_SANDBOX_\|denyRead\|allowRead\|allowWrite\|allowedDomains` in `agent/*.py` | 7 | 1 (VULN-004) | 6 | 0 | 0 |
| RC-5 | Unsandboxed copytree/rmtree of attacker-influenced trees (VULN-005) | `copytree\|rmtree` in production `*.py` | 19 | 4 site-lines (2 instances: VULN-005, **VULN-041 new**) | 15 | 0 | 0 |
| RC-6 | Unsanitized fields into markdown issue templates (VULN-007/008/013/014) | field-map + template-placeholder audit (`issues_render.py`, `templates/*.md`) | 29 | 7 | 22 | 0 | 0 |
| RC-7 | Report dir accepted by name-shape only (VULN-009/016/023) | `VULNHUNT_RESULTS\|max(candidates\|README.md.*is_file\|rglob` in `*.py` | 8 | 4 | 4 | 0 | 0 |
| RC-8 | Unbounded checkout materialization (VULN-010/022) | `sparse-checkout\|"checkout"\|git fetch` in `*.py` | 6 | 4 | 2 | 0 | 0 |
| RC-9 | Public dedup-key marker matched without authorship (VULN-011/034) | `vulnfix-key\|in:body\|--search` across repo | 10 | 5 | 5 | 0 | 0 |
| RC-10 | Untrusted dict-merge over record keys (VULN-012) | `for key, value in\|\[key\] = value\|.update(` in production `*.py` | 9 | 1 (VULN-012) | 8 | 0 | 0 |
| RC-11 | Uncapped loop over attacker-listed work (VULN-015/018) | `requested_sources\|for .* in .*(sources\|pages\|events)` in `agent/verify*.py`, `_github_verify.py` | 4 | 3 | 1 | 0 | 0 |
| RC-12 | Untrusted text rendered after END_UNTRUSTED (VULN-017) | `END_UNTRUSTED\|ignored_hints\|_neutralize_markers` in `verify_extract.py` | 4 | 1 (VULN-017) | 3 | 0 | 0 |
| RC-13 | `github.*` host glob allowlist (VULN-019) | `github.com\|*.github.com\|github.*` case patterns in `*.sh`/`*.md` + agent host allowlists | 4 | 2 (VULN-019 ×2 sites) | 2 | 0 | 0 |
| RC-14 | Raw path concat of issue-derived path (VULN-020) | `"$PUBLISH_CLONE\|CLONE}/\|REPORT_PATH` in fix prompts `*.md` | 4 | 1 (VULN-020) | 3 | 0 | 0 |
| RC-15 | URL string-split into git argv/URLs without validation (VULN-001/022) | `split("/")\|parse_source_url\|parse_owner_repo\|parse_issue_url` | 6 | 2 (VULN-001, VULN-022) | 4 | 0 | 0 |
| RC-16 | Consumed path validated by isdir/shape only → LLM input (VULN-026/023) | `--add-dir\|os.path.isdir\|results_dir` in `harness/` + `agent/` | 5 | 2 | 3 | 0 | 0 |
| RC-17 | Silent `{}`/default fallback disables gate check (VULN-027/028/029/032/033) | `return {}\|or "FULL"\|or "VERIFIED"\|get("sink_symbol"` in `vulnhunter-fix/scripts/*.py` | 6 | 5 | 1 | 0 | 0 |
| RC-18 | List spliced verbatim into child argv (VULN-030) | `--files-modified\|nargs="\*"\|\*files\|\*enforce` in `vulnhunter-fix/scripts/*.py` | 6 | 2 (VULN-030 pair) | 4 | 0 | 0 |
| RC-19 | `\|\| true` swallows failure (VULN-037/038) | `\|\| true` in `*.sh` | 7 | 3 | 4 | 0 | 0 |
| RC-20 | Unvalidated positional/param → git argv (VULN-022/038) | `fetch origin "$\|git fetch\|commit_hash\|BASE_BRANCH` in scripts + harness | 6 | 3 | 3 | 0 | 0 |
| RC-21 | `--add-dir` grants beyond the scan target (VULN-026/039) | `--add-dir` in `*.py` | 8 | 3 | 5 | 0 | 0 |
| RP-1 | Hardcoded secrets (related-pattern sweep) | `apikey\|api_key\|secret\|password\|private_key\|credential` in source+config | 101 | 0 | 101 (names/placeholders/redaction logic; zero literal values — verified by value-assignment grep) | 0 | 0 |
| RP-2 | Weak crypto (related-pattern sweep) | `hashlib\.\|md5\|sha1\|random\.\|urandom` in production `*.py` | 6 | 0 | 6 (all SHA-256) | 0 | 0 |
| RP-3 | Unprotected listeners (related-pattern sweep) | `socket\|listen(\|bind(\|uvicorn\|flask\|FastAPI\|HTTPServer` in `*.py` | 0 | 0 | 0 | 0 | 0 |

**Every row has Remaining = 0** — no unaccounted instances. One new finding (**VULN-041**) was promoted through the full pipeline (see § Sweep candidate pipeline results).

## Per-instance triage

### RC-1 — URL-derived directory name into path join (VULN-001 family)

| Instance | Interpolated value | Origin trace | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/clone.py:81` `base / _derive_repo_name(repo_url)` | last URL path segment, `[^A-Za-z0-9._-]→_` keeps `.`/`..` | repo URL (CLI positional / verify issue refs) — operator-supplied string naming an attacker-influenced repo | none | **CANDIDATE → VULN-001 (CONFIRMED)** |
| `harness/local_harness/clone.py:23-25` `target_dir_name` via `benchmark/run.py:77,84` | `parts[4]` of `source_code_url` (ground-truth JSON, contributor-controlled) | unvalidated split (VULN-022 source) | name is `f"{repo_name}_{commit_hash[:8]}"` — the mandatory `_hash` suffix makes a pure `..`/`.` final component impossible; no `/` survives the split | MITIGATED (traversal impossible by construction; the option-injection aspect of the same parser is VULN-022) |
| `harness/local_harness/batch/run.py:73-76,113` `repo_target_name_from_url` | owner/repo from REPO_LIST.txt | operator input file | `_repo_parts_from_url:32-64` — scheme/host allowlist, exactly-2-segment check, explicit `{"", ".", ".."}` rejection + `[A-Za-z0-9._-]+` fullmatch | MITIGATED |

### RC-2 — existing-dir reuse without identity binding (VULN-002 family)

| Instance | Reuse condition | Identity check | Verdict |
|---|---|---|---|
| `agent/clone.py:83-86` | `target.exists()` + not re_clone | none — never compares `git remote origin` to requested URL | **CANDIDATE → VULN-002 (CONFIRMED)** |
| `harness/local_harness/clone.py:51-54` (benchmark) | `os.path.isdir(target_dir)` | `is_at_commit` (:28-38) — `git rev-parse HEAD` must prefix-match the expected commit | MITIGATED (commit-bound) |
| `harness/local_harness/clone.py:125-130` (batch) | `os.path.isdir(target_dir)` | target name is validated `owner__repo` from a host-allowlisted github.com URL — same name ⇒ same repo | MITIGATED (identity by construction; staging-key collision aspect is VULN-021, Low CONFIRMED) |

### RC-3 — untrusted project-root settings/skills load (VULN-003 family)

| Instance | cwd | Untrusted tree location | Verdict |
|---|---|---|---|
| `agent/runner.py:680-702` | `clone_dir` — **the untrusted repo IS the project root** | cwd itself (`.claude/settings.json`, skills) | **CANDIDATE → VULN-003 (CONFIRMED)** |
| `agent/verify_runner.py:266-280` | `run_dir` (scratch; `verify.py:300,834`) | staged as **subdirectories** `run_dir/repo`, `run_dir/report`, `run_dir/additional_repos/` — `.claude` resolution is cwd-relative, so repo-shipped settings/skills are not discovery roots | MITIGATED (identical wiring, safe data flow: untrusted tree is a child, not the project root; scratch containment enforced at `verify.py:751-764`) |
| `agent/_llm.py:270-279` | internal | `setting_sources=[]`, `skills=[]` | MITIGATED (sources disabled) |

### RC-4 — sandbox list construction (VULN-004 family)

| Instance | Content | Verdict |
|---|---|---|
| `agent/build_settings.py:27` `_SANDBOX_DENY_READ_PATHS` | Linux-only home roots; omits `/Users` (macOS), Windows roots, and `/private/*` (macOS resolved-path aliases of denied `/etc`,`/var`) | **CANDIDATE → VULN-004 (CONFIRMED)** — aggravators fold into the same fix |
| `build_settings.py:28-30` denyWrite/allowRead/allowWrite lists | `["."]` results-dir exfil channel (VULN-004's impact path) | part of VULN-004 |
| `build_settings.py:61-75` `_sandbox_allow_read_paths` sigv4 `~/.aws` carve-out | documented, read-only, more-specific-than-deny | MITIGATED (intentional; noted for VULN-004's fix) |
| `build_settings.py:78-96` `_sandbox_allowed_domains` | inference/STS hosts from config only | MITIGATED (config-derived) |
| `build_settings.py:99-112` `_build_sandbox` (sole sink; consumed by runner.py **and** verify_runner.py:263 via `build_claude_settings`) | single root-cause sink — same finding covers both session types | part of VULN-004 |

### RC-5 — unsandboxed copytree/rmtree of attacker-influenced trees (VULN-005 family)

| Instance | Source tree | Writer of source | Verdict |
|---|---|---|---|
| `agent/publish.py:341-343` `rmtree`+`copytree(results_dir, target)` → git push | scan session's results dir | scanned-repo session (VULN-005 threat model) | **CANDIDATE → VULN-005 (CONFIRMED)**. Symlink-dereference variant: session cannot create symlinks in results (Bash stripped at `runner.py:644`; Write tool creates regular files); reading repo-shipped symlinks is the VULN-004 sandbox-gap path — subsumed |
| `agent/verify_resolve.py:247-253` `copytree(downloaded.path, target)` (default `symlinks=False`) | report tree sparse-checked-out from the publish destination repo | **destination-repo writer** (VULN-009/016 actor) — git stores symlinks; checkout materializes them; copytree FOLLOWS them with operator privileges | **CANDIDATE → VULN-041 (NEW, CONFIRMED — see § Sweep candidate pipeline results)** |
| `harness/local_harness/batch/utils.py:68-74` `copytree(src, dst)` collect/upload | results dirs inside clones | batch scan session — which runs with Bash allowed, no sandbox, parent-dir write grants (VULN-039/024 documented baseline) and can already read any operator-readable file and write its content into results directly | MITIGATED (Gate 3 subsumption — same outcome already achievable by the session itself; harden alongside VULN-041's fix) |
| 15 remaining sites (`agent/clone.py:88,126,133`; `harness/clone.py:57,91,130`; `publish.py:391`; `scan.py:88,108`; `issues_remote_report.py:56,165,283`; `preflight.py:233` — rmtree cleanup; plus the `batch/utils.py:72` rmtree half of the subsumed pair) | agent-owned temp/clone/workdir paths, or `os.listdir` entries (names cannot contain `/`) | operator/harness-owned | MITIGATED (contained targets; no attacker-controlled path component reaches these — the one that does is VULN-001's own `rmtree`) |

### RC-6 — unsanitized render fields into issue templates (VULN-007/008/013/014 family; sanitizer-misuse sweep)

Field-level audit of `issues_render.py` field maps × `templates/issue_body.md`, `clean_scan_body.md`, `clean_scan_comment.md`:

| Field | Sink context | Origin | Verdict |
|---|---|---|---|
| REPORT_URL (issue_body.md:36; REPORT_URL_LINE :239 clean-scan link) | raw line / link URL | `build_report_url_for_remote_report` over attacker-influenced `rel_path_in_dest` | **VULN-007 (CONFIRMED)** |
| RESULTS_DIR_NAME (issue_body.md:42 comment marker) | HTML comment | `results_dir.name` (issues.py:1069) | **VULN-008 (CONFIRMED)** |
| SCAN_ID (clean_scan_body.md:11 code span; clean_scan_comment.md:5) | table cell code span | `results_dir.name` (issues.py:501) | **VULN-008 (CONFIRMED)** |
| VULN_ID (issue_body.md:41 comment marker) | HTML comment | `issues_extract.py:151` `.strip()` only | **VULN-013 (CONFIRMED)** |
| TITLE/CWE/CWE_NAME/SEVERITY/LOCATION/ROOT_CAUSE/DATA_FLOW/EXPLOIT_DESCRIPTION/EXPLOIT_IMPACT/FIX_STRATEGY/SEVERITY_RATIONALE (11 fields) | table cells + prose | LLM-extracted from attacker-steerable report | `_sanitize_for_issue_body` applied — MITIGATED for link/image/tag payloads; **residual (newline table-breakout, `\|`, `@`, `#`, bare-URL autolink) = VULN-014 (Low, CONFIRMED in Phase 2b)** |
| render_title (:92-95) cwe+title unsanitized | GitHub issue **title** (plain-text rendering; no markdown/HTML) | same extractor fields | MITIGATED (platform renders titles as text; mention-notification residual equals VULN-014's documented Low residual — route through the same sanitizer when fixing VULN-014) |
| SCAN_DATE (:155) | footer line | `_scan_date_from_dir` regex `(\d{4}-\d{2}-\d{2})-\d{6}` — digits/hyphens only | MITIGATED (shape-constrained) |
| IDEMPOTENCY_KEY (:158) | comment marker | `hashlib.sha256(...)[:16]` — hex only | MITIGATED (shape-constrained) |
| COMMIT_SHA (clean templates) | code span | `git rev-parse` / `[:7]` | MITIGATED (hex) |
| SCAN_STARTED_AT/SCAN_COMPLETED_AT | table cell / comment heading | `strptime` re-format / `datetime.now()` (issues.py:460-467, 634-636) | MITIGATED (shape-constrained / clock) |
| REPO_SLUG, APP_ID, MODEL_VERSION, SKILL_VERSION | table cells / link text | CLI repo URL, config, installed skill metadata (issues.py:499-510) | MITIGATED (operator-side trusted) |
| DURATION, REPORT_ACCESS_MESSAGE | table cell / blockquote | int / static constant | MITIGATED |

### RC-7 — report-dir acceptance by name-shape (VULN-009/016/023 family)

| Instance | Acceptance rule | Verdict |
|---|---|---|
| `issues_remote_report.py:140-153` | `*VULNHUNT_RESULTS*` + README.md + `max(name)` | **VULN-009 (CONFIRMED)** |
| `issues_remote_report.py:245-269` | name-equality + README.md | **VULN-016 (CONFIRMED)** |
| `verify_extract.py:78-145` marker regexes (incl. forbidden-path check :138) | issue-body markers name the report | **VULN-016 chain (CONFIRMED)** |
| `harness/scan.py:52-70` `find_results_dir`/`has_valid_results` | name substring + README >100 bytes; consumers `benchmark/run.py:156-169`, `batch/run.py:137`, `scan.py:262` | **VULN-023 (Low, CONFIRMED in Phase 2b)** |
| `agent/runner.py:228-244,714` `_find_results_dir` (mtime max, post-session) | picks among dirs the session itself authored during the run; pre-existing dirs blocked by `PriorResultsError` (:411-431) | MITIGATED (no cross-trust-boundary decision beyond VULN-005's documented session-output trust) |
| `issues_extract.py:195-198` README check; `audit.py:130` report_id basename | read-the-report design; identifier use | MITIGATED (design intent) |

### RC-8 — checkout materialization / git fetch-clone argv (VULN-010/022 family)

| Instance | Bound | Verdict |
|---|---|---|
| `issues_remote_report.py:112-131` (latest) and `:217-236` (named) — clone+sparse+checkout | no count/size cap | **VULN-010 (CONFIRMED; both call sites in PoC scope)** |
| `harness/local_harness/clone.py:74-77, 95-106` git fetch/clone/checkout over `parse_source_url` output | zero validation of `repo_url`/`commit_hash` | **VULN-022 (CONFIRMED; 4 sinks :70,:75,:96,:104)** |
| `agent/clone.py:118-123` clone; `:250-265` fetch | `_reject_option_like` (:109,:249) + `--` separator; commit SHA regex (:205-208) | MITIGATED (CWE-88 guards present) |
| `harness/clone.py:120-138` batch shallow_clone | URL pre-validated by `batch/run.py:32-64` (scheme/host/segment allowlist) | MITIGATED |

### RC-9 — public dedup-key matched without authorship (VULN-011/034 family)

| Instance | Match rule | Verdict |
|---|---|---|
| `agent/issues_dedup.py:40, 99-115` `_KEY_RE`/`_key_pass` over every open labeled issue | hex-shape only, no author check | **VULN-011 (CONFIRMED)** |
| `vulnhunter-fix/prompts/deliver.md:347` `gh pr list --search "$VULNFIX_KEY in:body"` (in-place) | any PR body containing the key | **VULN-034 (CONFIRMED)** |
| `deliver.md:58-59` fork-mode issue/PR search by `VULN-NNN` | same decision table (:62-66) | part of **VULN-034** (fork-mode leg in PoC scope) |
| `agent/verify_extract.py:78-126` verify-side marker extraction | markers name report/finding | **VULN-016 chain (CONFIRMED)** |
| `vulnhunter-fix/scripts/issue_intake.py:35-73, 183-193` fix-side marker extraction + key recompute | public convention | **VULN-034 chain (CONFIRMED)** |
| `check-idempotency.py:20` KEY_RE | presence check on the worker's own artifact | MITIGATED |
| `issues_extract.py:115-121` key computation; `templates/issue_body.md:40-42` marker emission | SHA-256 hex / publication side | MITIGATED (the publication side is VULN-011's documented source) |

### RC-10 — untrusted dict-merge over record keys (VULN-012 family)

| Instance | Merged source | Verdict |
|---|---|---|
| `agent/audit.py:792-794` post-construction `record[key] = value` | target-repo GitHub custom properties (repo admins) | **VULN-012 (CONFIRMED)** |
| `agent/repo_properties.py:73-80` resolve() CLI-over-GitHub overlay | CLI side operator-trusted; GitHub side is VULN-012's source flowing to the same sink | MITIGATED (same finding's flow) |
| `vulnhunter-fix/scripts/parse_results.py:337-339` `finding.update(detail)` | detail parsed from the same worker-authored README/`result.json` the pipeline treats as authority | MITIGATED (Gate 0 design intent — worker already controls the whole document) |
| `issues_render.py:163,255`; `build_settings.py:139,162,197`; `check-body-completeness.py:127` | internal field maps / config / static CLI strings | MITIGATED |

### RC-11 — uncapped iteration over attacker-listed work (VULN-015/018 family)

| Instance | List source | Cap | Verdict |
|---|---|---|---|
| `agent/verify.py:996-1033` clone loop over `requested_sources` | extractor over issue comments, told not to dedup (verify_refs.py:104-105) | none | **VULN-015 (CONFIRMED)** |
| `agent/_github_verify.py:329, 380` paginated comment/event fetch | Link-header continuation | unbounded | **VULN-018 (Low, CONFIRMED)** |
| `agent/verify.py:1104-1109` edit-reconstruction | issue body | — | **VULN-016 chain (CONFIRMED)** |
| `agent/issues_fetch.py` pagination | fixed page counts, no Link consumption | bounded | MITIGATED |

### RC-12 — untrusted text after END_UNTRUSTED (VULN-017 family)

`render_comments_file` region audit (`verify_extract.py:263-326`): pre-BEGIN prose static (trusted); narrative bodies + author + finding headings (:278-302) all inside the fence with `_neutralize_markers` applied (:222,:228); post-END content = static R6 prose + **hints rendered verbatim (:323-324)** → **VULN-017 (CONFIRMED)**. Other regions MITIGATED. Other prompt-file writers: kickoff prompts (`runner.py:200-213`, `verify.py` prompt build) interpolate only git-context/config values (trusted); `analyze_misses.build_diagnostic_prompt` = VULN-026 (CONFIRMED); `judge.py` prompt = RC-16 triage below.

### RC-13 — host allowlist glob weakness (VULN-019 family)

| Instance | Pattern | Verdict |
|---|---|---|
| `vulnhunter-fix/prompts/parse_issues.md:386-393` | `github.com\|*.github.com\|github.*` | **VULN-019 (CONFIRMED)** |
| `vulnhunter-fix/scripts/detect_mode.sh:73` | same glob | **VULN-019 (CONFIRMED — both sites in PoC scope)** |
| `agent/verify_resolve.py:63-100` `resolve_repo_hint` | exact lowercase host set membership (:90-92) | MITIGATED (no suffix/glob match) |
| `agent/_url.py:112-123` `inject_token` | exact hostname equality (:114) + path-prefix with `/` boundary (:75) | MITIGATED |

### RC-14 — raw path concat of issue-derived path (VULN-020 family)

| Instance | Concat | Verdict |
|---|---|---|
| `vulnhunter-fix/prompts/parse_issues.md:412,415` | `"$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"` + existence-only check | **VULN-020 (CONFIRMED)** |
| `parse_issues.md:399-409` clone into `.vulnhunter-fix/publish/repo` | fixed literal target; URL host allowlist (VULN-019's gate) governs the source | MITIGATED |
| `implement.md:30,160`; `deliver.md:329` | fixed worktree/clone paths; components validated (`setup_worktree.sh:32,46`) | MITIGATED |

### RC-15 — URL string-split into git argv / URLs (VULN-001/022 family)

| Instance | Split | Verdict |
|---|---|---|
| `harness/local_harness/clone.py:10-20` `parse_source_url` → 4 git sinks | pure string split, no validation | **VULN-022 (CONFIRMED)** |
| `agent/clone.py:44-53` `_derive_repo_name` | last segment, `.` kept | **VULN-001 (CONFIRMED)** |
| `harness/batch/run.py:32-64` `_repo_parts_from_url` | scheme/host/segment allowlist, `.`/`..` rejected | MITIGATED |
| `agent/_github.py parse_owner_repo`; `_github_verify.py parse_issue_url`; `verify.py:643-647` host from `issue_host` | operator CLI inputs (repo URL, issue URLs) — not attacker-controlled data flows | MITIGATED |

### RC-16 — consumed path validated by isdir/shape only → LLM input (VULN-026/023 family)

| Instance | Check | Consumer | Verdict |
|---|---|---|---|
| `harness/benchmark/analyze_misses.py:405-416` + `:270-273` `--add-dir` grants | `os.path.isdir` only | diagnostic `claude` session with Bash cat/find | **VULN-026 (CONFIRMED)** |
| `harness/scan.py:52-70` shape checks | name substring + README size | state machine (skip/rescan) | **VULN-023 (Low, CONFIRMED)** |
| `harness/benchmark/judge.py:47-53, 56-98` `read_results_report(state results_dir)` → judge prompt | isdir + README read | `claude -p` judge with **no tools, no `--add-dir`** | MITIGATED (Gate 3: verdict-steering outcome already achievable — the scanned-repo session authors the results README the judge reads, per VULN-023's documented integrity gap; no tool grant means no new read/exfil capability) |
| `benchmark/run.py:157-169` state results_dir skip checks | isdir | state machine | MITIGATED (VULN-023 covers) |
| `agent/runner.py:714` | post-session mtime pick | session-authored dirs only | MITIGATED |

### RC-17 — silent fallback disables gate check (VULN-027/028/029/032/033 family)

| Instance | Fallback | Verdict |
|---|---|---|
| `sweep-root-causes.py:137-153, 283-288` `_load_triage_sidecar` `{}` → placeholder sink → "yes (n/a)" | silent pass | **VULN-028 (CONFIRMED)** |
| `run-gates.py:60-62` `or "FULL"`/`or "VERIFIED"`/falsy→"false" | weakest section set | **VULN-027 (Low, CONFIRMED)** |
| `build_graph.py:54-61` sink_symbol from unvalidated finding location | anchor unbound | **VULN-029 (Low, CONFIRMED)** |
| `validate-verification.py:139-142` `(basename, lower(symbol))` tokenizer | collision | **VULN-032 (Low, CONFIRMED)** |
| `validate-verification.py:100` `worktree / file` | absolute/`..` escape | **VULN-033 (Low, CONFIRMED)** |
| `run-gates.py:218-228` non-strict `--sidecar` → `{}` | affects only Gate 5 (anti-merge), documented no-op for single-finding PRs; `--result` is strict-loaded (:266-271) and `REQUIRED_GATES` fails closed on zero invocations (:300-311) | MITIGATED |

### RC-18 — list spliced into child argv (VULN-030 family)

| Instance | Splice | Verdict |
|---|---|---|
| `run-gates.py:85-91` `--files-modified *files` | worker `result.json` list, verbatim | **VULN-030 (CONFIRMED)** |
| `check-scope.py:88` `nargs="*"` consumer | option-like entries consumed as options | **VULN-030 (CONFIRMED)** |
| `run-gates.py:75` `--enforce-strings *enforce` | static list (`["## Breaking Change"]` or empty) | MITIGATED |
| `run-gates.py:73,112-119,156` tier/status/anti-merge counts from worker JSON into single-value flags | option-like values make argparse error → gate fails closed | MITIGATED |
| `check-body-completeness.py:152-153` other `nargs="*"` options | fed only static strings | MITIGATED |

### RC-19 — `|| true` failure swallowing (VULN-037/038 family)

| Instance | Swallowed call | Verdict |
|---|---|---|
| `clone_repo.sh:55` `gh repo edit … --visibility private \|\| true` + `:99` hardcoded `"visibility": "private"` | privatization failure; JSON claims success | **VULN-037 (CONFIRMED)** |
| `clone_repo.sh:58` `--enable-issues \|\| true` | same GH_HOST-inconsistent block | part of **VULN-037** (fix scope) |
| `setup_worktree.sh:107` `fetch origin … \|\| true` | the VULN-038 injection sink's own failure mask | part of **VULN-038 (CONFIRMED)** |
| `detect_mode.sh:44,50`; `setup_worktree.sh:72`; `install.sh:126` | rev-parse/remote-get-url probes, sed fallback, provenance record — heuristic defaults, no security claim riding on success | MITIGATED |

### RC-20 — unvalidated positional/param → git argv (VULN-022/038 family)

| Instance | Param | Guard | Verdict |
|---|---|---|---|
| `setup_worktree.sh:28 → :106-107` fetch sink | `$3` BASE_BRANCH (skill LLM, injection-steerable) | none between :28 and sink | **VULN-038 (CONFIRMED)** |
| `harness/clone.py:75,104` | `commit_hash` from ground-truth JSON | none | **VULN-022 (CONFIRMED)** |
| `agent/clone.py:205-208` commit | `_COMMIT_SHA_RE` hex | MITIGATED |
| `agent/clone.py:109,249` URL | `_reject_option_like` + `--` | MITIGATED |

### RC-21 — `--add-dir` grants (VULN-026/039 family)

| Instance | Granted path | Verdict |
|---|---|---|
| `harness/scan.py:214` `os.path.dirname(folder_path)` | parent of the scan target — all sibling clones + results | **VULN-039 (CONFIRMED)** |
| `analyze_misses.py:270-271` | `repo_dir` + `results_dir` (state-derived) | **VULN-026 (CONFIRMED)** |
| `scan.py:213` folder_path; `:215-216` SKILLS_DIR/PHASES_DIR; `analyze_misses.py:272-273` phases dir + BENCHMARK_DIR | the scan target itself; operator-owned skill/harness dirs | MITIGATED (trusted roots) |

### Related-pattern sweeps

- **RP-1 Hardcoded secrets** (101 grep hits across source+config): all are variable/field names, empty placeholders (`config.example.toml:40` `api_key = ""`, `:58` `client_secret = ""`), env-var references, or redaction/masking logic. A value-assignment grep (`secret…= "<8+ chars>"`) over the same scope returned **zero** literal credential values. No embedded credentials, tokens, or keys in any production file. 0 candidates.
- **RP-2 Weak crypto** (6 sites): every hash is `hashlib.sha256` (`issues_extract.py:121`, `verify.py:1061`, `issue_intake.py:193`, `parse_results.py:43`, `delivery.py:342`, `graph/build.py:73`); no MD5/SHA-1, no `random`/time-seeded values used for security purposes (no token/nonce generation exists in this codebase — all credentials arrive from config/GitHub). 0 candidates.
- **RP-3 Unprotected listeners** (0 hits): no `socket`/`listen`/`bind`/server-framework code anywhere in production source — confirms Phase 1's finding that all entry points are CLIs, files, env, and outbound APIs. 0 candidates; the management/debug-endpoint sweep is N/A.
- **Sanitizer misuse** (per phase prompt): all `_sanitize_for_issue_body` call sites audited in RC-6 — every attacker-influenced field is either sanitized (residual = VULN-014, Low CONFIRMED), shape-constrained, or one of the confirmed unsanitized-field findings (VULN-007/008/013).

## Sweep candidate pipeline results

**One candidate survived the gates: VULN-041.**

### [VULN-041] `stage_report` copytree follows attacker-planted symlinks → host-file disclosure into the verify session

- **Input**: report tree content in the publish destination repo (destination-repo write actor — same documented threat model as VULN-009/010/016).
- **Class**: CWE-59 (link following) / CWE-22 · **Severity: High** · **Location**: `vulnhunter-agent/agent/verify_resolve.py:252` (pattern: `shutil.copytree(downloaded.path, target)` — default `symlinks=False`).
- **Gate 0**: staging the report is by design; dereferencing symlinks *out of* the destination repo's tree into operator-private paths is not (the in-code accepted-risk docstring at `:218-232` covers marker authenticity and name traversal only — not symlink following).
- **Gate 1**: reachable — `verify.py:323-328` on every `--mode=verify` run.
- **Gate 2a**: attacker-controlled — destination-repo writer commits a symlink (`poc/loot -> /Users/victim/.ssh`); git stores symlinks and the sparse checkout (`issues_remote_report.py:217-236`) materializes them.
- **Gate 2b**: no defense — no `symlinks=True`, no containment/allowlist between checkout and copytree (empirically verified).
- **Gate 3**: new capability — arbitrary operator-readable host-file read copied into `run_dir/report` (the verify session's tree, Read allowed), exfiltrated under the operator identity via verdict comments/audit output. NOT subsumed: VULN-004's read gap is sandbox-side (closed on hardened Linux; this read is in the unsandboxed agent process); VULN-009/016 are integrity-only attacks for the same actor.
- **PoC**: `poc/VULN-041_stage_report_symlink_disclosure.md`
- **Exploit test**: `exploit_tests/test_vuln_041_stage_report_symlink.py` — builds a real local git destination repo whose marker-named report contains a symlink to a victim secret directory outside the repo, runs the **real** `stage_report` (network/token boundary redirected; clone, sparse-checkout, checkout, copytree all real), and asserts the victim key's content materializes as a regular file in the staged tree. **Result: PASS (both tests executed and passed on this machine — `vulnhunter-agent/.venv/bin/python test_vuln_041_stage_report_symlink.py`).**

### Eliminated during sweep triage (recorded, not promoted)

| Instance | Eliminating gate | Citation |
|---|---|---|
| `verify_runner.py:266-280` VULN-003-pattern wiring | Gate 2b (context) | cwd is operator scratch (`verify.py:834`); untrusted trees staged as subdirectories — not settings-discovery roots |
| `batch/utils.py:73` copytree symlink follow | Gate 3 (subsumed) | batch session already has Bash + no sandbox + parent-dir grants (`scan.py:206-224`, VULN-039/024 baseline) — can read and re-write any operator-readable file directly |
| `judge.py` state-README into judge prompt | Gate 3 (subsumed) | session authors the results README the judge reads (VULN-023 integrity gap); judge has no tools/`--add-dir` — no new capability |
| `run-gates.py` non-strict sidecar `{}` | Gate 2b | optional Gate 5 documented no-op; `--result` strict + `REQUIRED_GATES` fail-closed (:266-271, :300-311) |
| `parse_results.py:339` finding.update(detail) | Gate 0 | worker-authored document merged into itself — designed input of the fix pipeline |
| harness `parse_source_url` traversal aspect | Gate 2b | `target_dir_name` suffix format makes pure `.`/`..` components impossible (option-injection aspect is VULN-022) |

## Conclusion

- All 22 root-cause families swept across the full codebase (source + sink patterns, transitive callers); **every row: Remaining = 0**.
- Every other triaged instance maps onto an already-confirmed finding (including the 13 Phase-2b Low findings, which the sweep re-verified as covering the harness-side shape-acceptance, sanitizer-residual, gate-fallback, and staging-collision instances).
- **One new finding promoted through the full pipeline: VULN-041 (High, CONFIRMED)** — `verify_resolve.py:252` symlink-following copytree; PoC + exploit test written, exploit test executed with PASS on this machine.
- Related-pattern sweeps (secrets, crypto, listeners, sanitizer misuse) produced 0 additional candidates.
