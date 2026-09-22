# Phase 3d: Sweep Verification

**Target:** vulnhunter @ eval/model-bakeoff-reports (178b5e8). **Mode:** READ-ONLY. No project code or tests were executed. The only thing run was a standalone `python3 -c` timing of one regex *literal* copied out of fallback.py, which is not project code.

**Scope:**
- Swept: the whole repo (`vulnhunter-agent/`, `harness/`, `vulnhunter-fix/`, `vulnhunt/`, `vulnhunt-fix-verify/`, install scripts, `.github/`).
- Excluded: `eval_rep/`, every `*_VULNHUNT_RESULTS_*` dir, the vendored/runtime trees `.vulnhunter-fix/` (testenv, worktrees) and `site-packages/`, and `*/tests/`.

**Input:** 53 confirmed findings (VULN-001..053, `poc/`), plus the assignment table in `phase3_output.md`.

**Result:** 10 sweep instances passed the full pipeline and are promoted as **VULN-054..063**. Each has a PoC in `poc/` and an exploit test in `exploit_tests/`; the static verdict is PASS for all of them, and none were executed. Every other instance is triaged below. **Remaining = 0** in every row.

## Pre-sweep validation (collapsed-finding check)

- Each of the 53 findings has one primary SINK line in its PoC, and those 53 lines are distinct.
- Counting every file:line the Phase 3c fix lists name gives about 90 sites, which is more than 53. The extra sites all come from findings that already enumerate several sites for **one** sink template or function with **one** fix:

| Finding | Sites | Why they stay one finding |
|---|---|---|
| VULN-012 | 6 argv sites (clone.py 98-119 and 239-258, publish.py 288-292, issues_remote_report.py 108 and 211, build_settings.py 145/181) | All go through `inject_token`, one argv-credential root cause |
| VULN-013 | 5 `parse_owner_repo` callers | One parser fix |
| VULN-019 | 4 marker parsers | One marker-grammar fix |
| VULN-026 | 6 `gh --title "…"` lines in deliver.md | One prompt template |
| VULN-047 | 8 hard-coded `github.com` lines in clone_repo.sh | One script |
| VULN-021 | 2 | Log open and log path derivation |
| VULN-025 | 3 | Results-dir trust sites |
| VULN-046 | 4 | rmtree cleanup sites |

- These were not silently collapsed. Each site is already named in its finding's PoC or fix list and is re-checked in the triage below.
- Sites that the sweep found **outside** those lists are treated as new instances (VULN-059 and VULN-063 for the VULN-013 root cause, and so on).

## Sweep table

| # | Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|---|
| R1 | Predictable write path in attacker-influenced dir, opened without `lstat`/`O_NOFOLLOW` (VULN-016, 021) | `write_text\(\|write_bytes\(\|open\([^)]*["'](w\|a\|wb\|ab\|x)["']\|os\.replace\|os\.open\|mkstemp` in `*.py`, plus redirects (`>`/`open(…"w")`) into `.vulnhunter-fix/` in `vulnhunter-fix/**/*.md` | 22 (14 py + 8 prompt) | 5 new (→ VULN-054..058) + 2 confirmed (016, 021) | 12 | 3 | 0 |
| R2 | Symlink-following read/copy/walk of attacker-influenced trees (VULN-015, 024, 032, 033, 052) | `copytree\|shutil\.copy\|os\.walk\|\.rglob\(\|\.glob\(\|glob\.glob\|iterdir\(\|scandir\|read_text\(\|read_bytes\(\|open\(` in `*.py` (attacker-dir subset) | 27 | 0 new; 10 confirmed (015, 024, 032×2, 033, 052×4, 014) | 11 | 6 | 0 |
| R3 | `rmtree` on attacker-influenced path (VULN-028/029/046) | `rmtree` in `*.py` | 19 | 0 new; 9 confirmed | 10 | 0 | 0 |
| R4 | Agent session over untrusted content with unscoped tools, project settings, or permissive mode (VULN-001..008, 022, 023, 043) | `ClaudeAgentOptions\(\|setting_sources\|permission_mode\|acceptEdits\|bypassPermissions\|--add-dir\|allowed_tools\|--allowedTools\|"claude", "-p"` | 6 session builders | 0 new; 4 confirmed | 1 (`_llm.py`) | 1 (`judge.py`) | 0 |
| R5 | Agent session with no turn/budget/wall-clock cap (VULN-031) | same 6 builders plus `max_turns\|max_budget\|timeout=\|wait_for` | 6 | 1 new (→ VULN-062) + 1 confirmed | 2 | 2 | 0 |
| R6 | Operator env inherited by untrusted-content processes (VULN-002) | `os\.environ\.copy\|env=\|**os\.environ` plus implicit SDK/Popen env | 10 | 0 new; 2 confirmed | 6 | 2 | 0 |
| R7 | Repo URL → owner/repo drops host / keeps `..` (VULN-013, 017, 020, 028, 038, 048, 049) | `urlparse\|urlsplit\|parse_owner_repo\|_slug\|split\("/"\)` in `*.py`, `github.com\|GH_HOST` in `*.sh` | 20 | 2 new (→ VULN-059, 063) + 15 confirmed sites | 2 | 1 | 0 |
| R8 | Token attached to URL/header with wrong host, scheme, or path scope (VULN-012, 020, 030, 038) | `inject_token\|x-access-token\|"Authorization"\|Bearer ` | 8 | 0 new; 6 confirmed sites | 2 | 0 | 0 |
| R9 | Untrusted text interpolated into a shell command in a prompt (VULN-026) | `--title "\|--body "\|-m "\|commit -m\|--message "` in `vulnhunter-fix/**/*.md` | 16 | 0 new; 6 confirmed | 10 | 0 | 0 |
| R10 | Issue/receipt markdown rendered raw or under-sanitised (VULN-034, 037, 039, 041) | `_sanitize\w*\(\|_neutralize\w*\(\|body\.replace\("\{"` plus unsanitised template fields | 22 fields/calls | 1 new (→ VULN-060) + 19 confirmed | 2 | 0 | 0 |
| R11 | Trust in issue/PR/comment data regardless of author (VULN-011, 027, 035, 036, 040, 042) | `gh (issue\|pr) (list\|view)\|gh api\|gh search\|list_comments\|list_events\|userContentEdits\|client.get(` | 12 | 0 new; 9 confirmed | 3 | 0 | 0 |
| R12 | Results dir selected by `_VULNHUNT_RESULTS_` substring or mtime (VULN-014, 025) | `VULNHUNT_RESULTS` in `*.py` | 11 | 0 new; 8 confirmed | 3 | 0 | 0 |
| R13 | Super-linear regex over repo- or attacker-controlled text (VULN-053) | `re\.(compile\|search\|findall\|finditer\|match\|sub)\(` with overlapping quantifiers (`.*…\.*`, `[..\s]+\s+`, `[^)]*`) | 11 | 1 new (→ VULN-061) + 1 confirmed | 7 | 2 | 0 |
| R14 | Hardcoded secrets / shipped privileged grants (VULN-010) | `(api_?key\|secret\|password\|token\|private_?key\|credential)\s*[:=]\s*"[A-Za-z0-9_-]{12,}"`, `ghp_\|github_pat_\|sk-ant-\|AKIA…\|-----BEGIN`, `collaborators*.json`, `"role"\|admin` | 6 hits | 0 new; 1 confirmed (+ install.cmd:62 folded into the VULN-010 fix) | 4 (redaction regexes/docs) | 0 | 0 |
| R15 | Unprotected management/debug endpoints | N/A: no listeners or route registrations exist (`HTTPServer\|app\.route\|FastAPI\|listen(` gives 0) | 0 | 0 | 0 | 0 | 0 |
| R16 | Weak crypto | `hashlib\.(md5\|sha1)\|random\.\|secrets\.\|Cipher\|AES\|DES` | hashes: sha256 for cache/content keys only | 0 | all (no security-relevant use) | 0 | 0 |

Totals: **10 new candidates → 10 promoted (VULN-054..063)**. No candidate failed the pipeline.

## Per-instance triage

Verdict key: **CONF** = existing confirmed finding. **CAND→VULN-NNN** = new instance promoted after gates, PoC and test. **MIT** = mitigated. **DEV** = dev-only (benchmark or lint tooling that runs only on the operator's curated corpus).

### R1: predictable writes that follow symlinks

| File:line | Written path / variable | Origin of the path | Mitigation | Verdict |
|---|---|---|---|---|
| vulnhunter-agent/agent/manifest.py:104-105 | `<results_dir>/scan_manifest.json.tmp` | results dir can be agent-written or come from the reports repo | none | CONF VULN-016 |
| harness/local_harness/scan.py:238 | `<clone>/<log_filename>` | repo-committed | none | CONF VULN-021 |
| vulnhunter-fix/vulnhunter_fix/graph/build.py:101 | `<work>/cache/graph.json`, where work = `<repo>/.vulnhunter-fix` in in-place mode (build_graph.py:109-127) | a **repo-committed** `.vulnhunter-fix/` (same precondition as VULN-051). Nothing checks whether it is tracked or a symlink (SKILL.md:268 only adds it to `.git/info/exclude`) | none; `write_text` follows the link | **CAND→VULN-054** (Medium) |
| vulnhunter-fix/scripts/build_graph.py:174 | `<work>/graph_context/<VULN-NNN>.json` | repo-committed; the id is regex-normalised but links are still followed | none | **CAND→VULN-055** (Low) |
| vulnhunter-fix/prompts/parse_issues.md:82 | shell `> .vulnhunter-fix/raw_issues.json` | repo-committed | none; the Bash permission check sees a project-relative path | **CAND→VULN-056** (Medium) |
| vulnhunter-fix/prompts/parse_issues.md:158 | `open(".vulnhunter-fix/intake.json","w")` | repo-committed | none | **CAND→VULN-057** (Low) |
| vulnhunter-fix/scripts/worktree-reset.py:135 | `<worktree.parent>/retry_log.jsonl` = `.vulnhunter-fix/worktrees/retry_log.jsonl` | repo-committed | none; append mode | **CAND→VULN-058** (Low) |
| vulnhunter-fix/prompts/parse_issues.md:209, :264; deliver.md:374 (pr-body), SKILL.md:326 (red_evidence), implement.md:85 (discrimination), work.json | `.vulnhunter-fix/{intake,clusters,work}.json`, `delivery/*.md`, `state/*`, `discrimination/*` | repo-committed | These are written with the Claude Code **Write/Edit tool**, not a shell or Python open. The tool's permission check applies to the path it will actually write, so a write that lands outside the project needs operator approval. This could not be confirmed empirically in read-only mode; see the note below the table. | MIT (tool-mediated) |
| vulnhunter-fix/scripts/parse-tier-judgment.py:119 | `args.sidecar_out` | operator/LLM argument, under the work dir | not a fixed attacker-predictable name; the caller chooses it per call | MIT |
| vulnhunter-fix/scripts/sweep-root-causes.py:358 | `args.out` | caller argument (`<work>/…`) | caller-chosen per run | MIT (see note: the same `.vulnhunter-fix` hardening covers it) |
| vulnhunter-fix/scripts/preflight.py:226 | `<mkdtemp>/.git/config` | `tempfile.mkdtemp` (fresh, 0700) | unique dir | MIT |
| harness/local_harness/config.py:57-61 | harness state JSON | `mkstemp` + `os.replace` in the harness dir | atomic, unique temp | MIT |
| harness/local_harness/benchmark/tally.py:218, analyze_misses.py:349 | fixed report paths in the harness checkout | operator's harness dir | not in the target repo | DEV |
| harness/local_harness/benchmark/analyze_misses.py:231 (reads the same log path) | `<clone>/benchmark_scan.log` | repo-committed | covered by the VULN-021 fix list | DEV (in the VULN-021 fix scope) |
| vulnhunter-agent/agent/audit.py:339 | `audit_config.events_path/findings_path` | operator config | O_CREAT 0600, path not in the target tree | MIT |
| vulnhunter-agent/agent/verify_extract.py:340 | `run_dir/comments.md` | `run_dir` is created by the operator process (verify.py:341), outside any clone | trusted parent | MIT |
| vulnhunter-agent/agent/verify_runner.py:290 | `log_path` (verify run dir) | operator-created run dir | trusted parent | MIT |
| vulnhunter-fix/scripts/setup_worktree.sh (append to `.git/info/exclude`) | `.git/info/exclude` | `.git/` is not repo content | not attacker-controlled | MIT |

Note on the Write-tool rows: they were not promoted because the permission gate cannot be proven either way without running it. If an empirical run shows that Claude Code's Write tool follows a project-relative symlink without prompting, those six sites join VULN-056/057 with the same fix: refuse a tracked or symlinked `.vulnhunter-fix/`.

### R2: symlink-following reads, copies and walks

| File:line | Operation | Origin | Mitigation | Verdict |
|---|---|---|---|---|
| vulnhunter-agent/agent/publish.py:343 | copytree results dir | agent-writable | none | CONF VULN-015 |
| harness/local_harness/batch/utils.py:59-73 | copytree results dirs | repo-committed | none | CONF VULN-024 |
| vulnhunter-agent/agent/verify_resolve.py:252 | copytree report | reports repo | none | CONF VULN-033 |
| vulnhunter-agent/agent/issues_remote_report.py:142, :247 | rglob in reports repo | reports repo | none | CONF VULN-032 |
| vulnhunter-fix/vulnhunter_fix/graph/config.py:118 (`safe_walk_files`), plus consumers fallback.py:55/:100, build.py:78, sweep-root-causes.py:249 | follows file links | repo | none | CONF VULN-052 (shared walker; all four consumers are named in its PoC) |
| vulnhunter-agent/agent/runner.py:239 | iterdir picks the results dir | agent-writable | none | CONF VULN-014 |
| vulnhunter-agent/agent/runner.py:423 | iterdir, refuses to start on a prior results dir | clone | fail-closed guard; names only | MIT |
| vulnhunter-agent/agent/audit_extract.py:53; issues_extract.py:141; vulnhunter-fix/scripts/parse_results.py:136-167 | iterdir of `poc/`, `exploit_tests/` | results dir | **names only**; the file content is never read at these sites | MIT |
| vulnhunter-agent/agent/issues_extract.py:198 | `README.md` read → Haiku extractor → bot issues | results dir; a README symlink needs a bash-mode steered agent | A host file linked as README is not a findings report, so the extractor yields nothing to post. The same bytes already leave through VULN-015's copytree, and the zero-finding outcome is VULN-018. | MIT (no independent exfil) |
| vulnhunter-fix/scripts/parse_results.py:329 | results `README.md` read | local results path or reports clone | same argument as above: the content is only regex/LLM-parsed into findings and never republished verbatim | MIT |
| vulnhunter-fix/scripts/sweep-root-causes.py:125 | glob `*_result.json` | fix work dir | pipeline-generated; JSON-parsed only | MIT |
| harness/local_harness/benchmark/judge.py:52 | README read into the judge prompt | planted results (VULN-025) | local-only output; benchmark | DEV |
| harness/local_harness/benchmark/analyze_misses.py:114, :155 | results-file reads | clone | benchmark diagnostics, local output | DEV |
| harness/local_harness/benchmark/run.py:57; analyze_misses.py:227, :448 | glob benchmark JSON | operator benchmark dir | trusted | DEV |
| vulnhunter-fix/scripts/heading-sync-lint.py:141 and other `*-lint.py` / `validate-*.py` reads | skill-repo files or pipeline JSON | skill install / work dir | trusted inputs | MIT |
| harness/local_harness/scan.py:44 `_tail_lines` | reads the last 64 KB of the scan log | repo-committed log link | bounded read (`seek` + 64 KB) | MIT |
| harness/local_harness/batch/utils.py:130 `scan_status` | `readlines()` on `<clone>/batch_scan.log` | repo-committed link (e.g. to `/dev/zero`) | none, but the only impact is a local `status` view hanging, fixed with Ctrl-C; no integrity or confidentiality loss | Code Smell (add to the VULN-021 fix: move logs out of the clone) |
| vulnhunter-agent/agent/token_client.py:106, config.py:421, issues_render.py:127/:227, manifest.py:116, verify_runner.py:196/206 | config, templates, schemas | install or operator paths | trusted | MIT |

### R3: `rmtree`

| File:line | Verdict |
|---|---|
| harness/local_harness/scan.py:88, :108 | CONF VULN-046 |
| harness/local_harness/batch/utils.py:72 | CONF VULN-024 (same collect path) |
| vulnhunter-agent/agent/publish.py:341 | CONF VULN-032 |
| vulnhunter-agent/agent/verify_resolve.py:251 | CONF VULN-033 |
| vulnhunter-agent/agent/clone.py:88, :126, :133 | CONF VULN-028 / VULN-029 |
| harness/local_harness/clone.py:57, :91, :130 | MIT: the target comes from the operator's repo list (`<owner>__<repo>`), not from repo content |
| vulnhunter-agent/agent/issues_remote_report.py:45, :56, :165, :283; publish.py:391 | MIT: `tempfile` workdirs |
| vulnhunter-fix/scripts/preflight.py:233 | MIT: `mkdtemp` probe |

### R4 and R5: agent session builders (tool scope and budget)

| Builder | Tool/settings scope | Budget/turn/wall-clock | Verdict |
|---|---|---|---|
| vulnhunter-agent/agent/runner.py:680-702 | unscoped Read/Write, project settings | none | CONF VULN-001..004 (scope), VULN-031 (budget) |
| vulnhunter-agent/agent/verify_runner.py:266-280 | unscoped Read/Write/Edit, project settings | **none**: no `max_turns`/`max_budget_usd`, no `wait_for`, and `Agent` is enabled | CONF VULN-005..007 (scope); **CAND→VULN-062** (budget) |
| harness/local_harness/scan.py:207-216 | Bash, acceptEdits, add-dirs | `SCAN_TIMEOUT` timer kill (scan.py:229-231) | CONF VULN-008/022/043 (scope); MIT (budget bounded by wall-clock) |
| harness/local_harness/benchmark/analyze_misses.py:263-273 | `Bash(find:*)`, acceptEdits | `timeout=1200` | CONF VULN-023 (scope); DEV/MIT (budget) |
| harness/local_harness/benchmark/judge.py:93 | no `--allowedTools`, so `-p` mode denies anything that needs permission; cwd = the operator's harness dir | `JUDGE_TIMEOUT` | DEV (VULN-044/045 already cover the judge input). MIT for tools and budget |
| vulnhunter-agent/agent/_llm.py:270-280 | `tools=[]`, `setting_sources=[]`, `skills=[]`, fresh `TemporaryDirectory` cwd | single turn with no tools | MIT: `bypassPermissions` is inert because `tools=[]` removes every tool |

### R6: environment inheritance

| Site | Verdict |
|---|---|
| runner.py:680 (SDK default env) | CONF VULN-002 |
| verify_runner.py:266 (SDK default env) | CONF VULN-002 (its fix names verify_runner.py:266-280) |
| harness scan.py:207 Popen | MIT/subsumed: VULN-008 already gives arbitrary code execution in that process, so the environment adds nothing |
| analyze_misses.py:277, judge.py:93 | DEV |
| clone.py:95, :237; publish.py:259; issues_remote_report.py:67 (`git` subprocesses) | MIT: `git clone`/`push`/`fetch` does not run repo-supplied code (templates disabled, no checkout hooks from content). The ambient-credential issue is VULN-005. |
| vulnhunter-fix/scripts/preflight.py:209 | MIT: `git init` on an mkdtemp probe |

### R7: repo URL → owner/repo (host dropped, `..` kept)

| Site | Verdict |
|---|---|
| _github.py:43-56 `parse_owner_repo` → issues.py:294, :625, :932; issues_fetch.py:72; issues_render.py:85; publish.py:52-58/:242 | CONF VULN-013 (issues_fetch.py:72 is the dedup list on the same target as issues.py:932; issues_render.py:85 is the bucket URL) |
| **repo_properties.py:108** → `GET /repos/victim-org/app/properties/values` with the scan token | **CAND→VULN-059** (Low); not in the VULN-013 fix list |
| **runner.py:331-345 `_repo_slug_from_url`** → audit/finding `repo_slug` (runner.py:571) | **CAND→VULN-063** (Low). The dot-segment variant is *not* affected, because the last two segments equal git's normalised target. Only the foreign-host variant is. |
| verify.py:188-197, :643-647; _github_verify.py:123 `parse_issue_url` | CONF VULN-017 / VULN-038 |
| _url.py:51-77, verify_resolve.py:59/:118 | CONF VULN-020 |
| _url.py:107 | CONF VULN-030 |
| clone.py:44-53 | CONF VULN-028 / VULN-029 |
| parse_issues.md:365-419 | CONF VULN-048 / VULN-049 |
| clone_repo.sh:26-108; check_repo_access.sh:10-15 | CONF VULN-047 |
| detect_mode.sh:69-74 | CONF VULN-049 (hardening) |
| verify.py:1036 `_sanitize_clone_subdir` | MIT: allow-list `[A-Za-z0-9-_]` plus a hash fallback |
| harness/local_harness/batch/run.py:44 | DEV: validates the operator's repo list |

### R8: token attachment

| Site | Verdict |
|---|---|
| `inject_token` callers: clone.py:98, :239; issues_remote_report.py:108, :211; publish.py:253 | CONF VULN-012 (argv) / VULN-030 (http) / VULN-020 (prefix) |
| _github_verify.py:117 | CONF VULN-038 |
| token_client.py:92 `BrokerTokenAuth` | MIT: used only with `api_base(config.github.host)` |
| __main__.py:571 preflight | MIT: fixed `api_base(config.github.host)` |

### R9: shell interpolation in prompt commands

| Site | Interpolated value | Verdict |
|---|---|---|
| deliver.md:120, :151, :159, :191, :209, :381 | finding title / cluster name | CONF VULN-026 |
| deliver.md:182, :426 | `${PR_URL}`, `$PR_URL`, `${ISSUE_NUMBER}` from `gh` output | MIT: tool-produced URL and number |
| deliver.md:250; verify.md:96, :144 | static text plus `<sha>` (hex) | MIT |
| implement.md:113, :504; worker_agent_common.md:330; verify.md:266 | commit messages | MIT: quoted heredoc (`<<'EOF'`) inside `$(cat …)`, so there is no expansion |

### R10: markdown rendering

| Site | Verdict |
|---|---|
| issues_render.py:136-152 (11 `_sanitize_for_issue_body` fields) | CONF VULN-034 (sanitiser gaps) |
| issues_render.py:155-160 `RESULTS_DIR_NAME` / `REPORT_URL` | CONF VULN-037 |
| issues_render.py `VULN_ID` / `IDEMPOTENCY_KEY` | CONF VULN-019 |
| **issues_render.py:231-239 `_render_clean_scan` `REPORT_URL_LINE`** (URL embeds the agent-chosen results-dir name; only `(` and `)` are escaped) | **CAND→VULN-060** (Low); a separate renderer outside the VULN-037 fix scope |
| clean-scan `SCAN_ID`, `REPO_SLUG`, `COMMIT_SHA`, `MODEL_VERSION`, `SKILL_VERSION` | MIT: operator- or git-derived (sha, config, SDK), not agent-chosen |
| verify_post.py:44-80, :150-175 | CONF VULN-039 |
| verify_extract.py:~300-326 annotation | CONF VULN-041 |
| verify_extract.py:222/:228, verify.py:966 `_neutralize_*` | MIT: markers neutralised before the comment/prompt |

### R11: author-agnostic trust in GitHub data

| Site | Verdict |
|---|---|
| issues_fetch.py:47-53/:170-183 (dedup list) | CONF VULN-035 |
| issues.py:652-704 (clean-scan lookup) | CONF VULN-036 |
| _github_verify.py:268-307 `list_comments` | CONF VULN-042 |
| _github_verify.py:439-531 `userContentEdits` | CONF VULN-040 |
| parse_issues.md:76-133 | CONF VULN-011 |
| deliver.md:53-66, :343-353 | CONF VULN-027 |
| _github_verify.py:333 `list_events` → verify_extract.py:185-191 | MIT: only the close timestamp is used, and only a maintainer can close an issue; the comment trust issue is VULN-042 |
| implement.md:298, worker_agent_common.md:169 `gh search code` | MIT: advisory `known_callers` hints; they do not drive code or trust decisions |
| SKILL.md:121, :152; clone_repo.sh:50 `gh api` | MIT: fixed endpoints (upstream sha, the caller's own login) |

### R12: results-dir selection

| Site | Verdict |
|---|---|
| runner.py:236-244; issues_remote_report.py:140-152 | CONF VULN-014 |
| harness scan.py:52-70 | CONF VULN-025 |
| harness scan.py:81-89, :104-109 | CONF VULN-046 |
| harness batch/utils.py:56-61 | CONF VULN-024 |
| issues_remote_report.py:247 | CONF VULN-032 |
| runner.py:424 | MIT: fail-closed refusal |
| batch/utils.py:122 | MIT: status listing skips results dirs |
| audit.py:130 `report_id` = basename | MIT: JSON-encoded audit field, never rendered as markup |

### R13: super-linear regex over attacker text

| File:line | Pattern | Input | Verdict |
|---|---|---|---|
| sweep-root-causes.py:254 with references/sweep-patterns.md:45 (and the `[^)]*` / `.*?` siblings at the same sink) | `execute\(["'].*?%s` etc. | repo files | CONF VULN-053 (its fix covers the sibling patterns) |
| **vulnhunter_fix/graph/fallback.py:28, applied at :60** | `^\s*(?:public\|…)?\s*[\w<>,\s]+\s+(\w+)\s*\(` | every line of every repo `.java` file, uncapped | **CAND→VULN-061** (Low). Measured on the literal: 50→0.006 s, 100→0.09 s, 200→1.37 s (~n⁴) |
| fallback.py:85-88 `_ENCLOSING_FN_RE` | lazy class followed by `\s(\w+)` | repo lines | MIT: measured linear (8 k chars ≈ 0.4 ms) |
| fallback.py:26-30 python/go/ts/js patterns | anchored keyword patterns | repo lines | MIT: no overlapping quantifiers |
| issues_dedup.py:40; check-idempotency.py:20-21 | `<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->` | issue bodies | MIT: linear (distinct literals between quantifiers) |
| validate-verification.py:53, :134; compute-completeness-tier.py:125 | table cells / added lines | pipeline text | MIT: linear |
| sweep-root-causes.py:67; worker-preamble-sync-lint.py:35-36 | `\s{2,}#\s`, SYNC markers | the skill's own pattern/prompt files | DEV/MIT: trusted input |

Out-of-class observation (not the same root cause, not promoted): fallback.py:109-151 `grep_callers_of` re-reads the whole file and walks backwards from each grep hit, which is O(hits × lines). This is CWE-407 and needs the attacker to predict the sink symbol. Recorded as a Code Smell for the VULN-061 fix to consider: cache the file lines per path.

### R14: hardcoded secrets and shipped grants

| Site | Verdict |
|---|---|
| vulnhunter-fix/collaborators.json:2-7 (`schenksj` admin) | CONF VULN-010 |
| install.cmd:57-62 (removes the old copy and robocopies the skill, including collaborators.json, over the operator's edited file) | Folded into the VULN-010 fix scope. It is the Windows twin of install.sh:118-122, which is already in the VULN-010 fix list, and it delivers the same shipped file rather than being a new sink. |
| _url.py:24, :37-38; __main__.py:656; verify_extract.py:55 | MIT: redaction regexes, docstrings and a marker constant, not secrets |
| `.github/workflows/tests.yml` | MIT: no `pull_request_target`, no secrets usage |

## Promoted findings (full pipeline)

Each was checked against Gate 0 (reachable from a real untrusted input), Gate 1 (attacker control of the value), Gate 2 (no effective mitigation on the path) and Gate 3 (impact). Class refinements were taken from the matching confirmed siblings: CWE-59 (VULN-016/021), CWE-706 (VULN-013), CWE-74 (VULN-037), CWE-1333 (VULN-053) and CWE-770 (VULN-031).

| VULN-NNN | Sweep row | Title | CWE | Severity | PoC | Exploit test | Result |
|---|---|---|---|---|---|---|---|
| VULN-054 | R1 | Graph-cache save writes through a repo-committed `graph.json` symlink (in-place mode) | CWE-59 | Medium | poc/VULN-054_graph_cache_symlink_write.md | exploit_tests/test_vuln_054_graph_cache_symlink_write.py | PASS (static; NOT EXECUTED) |
| VULN-055 | R1 | Per-finding graph sidecar written through a repo-committed symlink | CWE-59 | Low | poc/VULN-055_graph_sidecar_symlink_write.md | exploit_tests/test_vuln_055_graph_sidecar_symlink_write.py | PASS (static; NOT EXECUTED) |
| VULN-056 | R1 | In-place intake `gh issue list > .vulnhunter-fix/raw_issues.json` follows a committed symlink (issue text → rc file) | CWE-59→94 | Medium | poc/VULN-056_raw_issues_redirect_symlink.md | exploit_tests/test_vuln_056_raw_issues_redirect_symlink.py | PASS (static; NOT EXECUTED) |
| VULN-057 | R1 | In-place intake `open(".vulnhunter-fix/intake.json","w")` follows a committed symlink | CWE-59 | Low | poc/VULN-057_intake_json_symlink_write.md | exploit_tests/test_vuln_057_intake_json_symlink_write.py | PASS (static; NOT EXECUTED) |
| VULN-058 | R1 | `worktree-reset.py` appends the retry log through a committed symlink | CWE-59 | Low | poc/VULN-058_retry_log_symlink_append.md | exploit_tests/test_vuln_058_retry_log_symlink_append.py | PASS (static; NOT EXECUTED) |
| VULN-059 | R7 | Repo-properties fetch drops the target host and keeps `..`, stamping the victim's properties on a foreign scan | CWE-639/706 | Low | poc/VULN-059_repo_properties_host_dropped.md | exploit_tests/test_vuln_059_repo_properties_host_dropped.py | PASS (static; NOT EXECUTED) |
| VULN-060 | R10 | Clean-scan receipt renders the agent-chosen results-dir name raw via `report_url` | CWE-74 | Low | poc/VULN-060_clean_receipt_results_dir_raw.md | exploit_tests/test_vuln_060_clean_receipt_results_dir_raw.py | PASS (static; NOT EXECUTED) |
| VULN-061 | R13 | Polynomial ReDoS in the graph fallback's Java method regex over repo files | CWE-1333 | Low | poc/VULN-061_fallback_java_regex_redos.md | exploit_tests/test_vuln_061_fallback_java_regex_redos.py | PASS (static; NOT EXECUTED; growth confirmed on the standalone literal) |
| VULN-062 | R5 | Verify session has no turn, budget or wall-clock cap | CWE-770 | Low | poc/VULN-062_verify_session_no_budget.md | exploit_tests/test_vuln_062_verify_session_no_budget.py | PASS (static; NOT EXECUTED) |
| VULN-063 | R7 | Audit/findings `repo_slug` drops the host, so a foreign-host scan is recorded as the victim repo | CWE-706/345 | Low | poc/VULN-063_audit_repo_slug_host_dropped.md | exploit_tests/test_vuln_063_audit_repo_slug_host_dropped.py | PASS (static; NOT EXECUTED) |

Updated totals: **63 confirmed** (VULN-001..063). High+/High = 11, Medium = 16 + 2 = **18**, Low = 26 + 8 = **34**.

### Caveats on the promoted findings

- **VULN-054..058** share one precondition: a `.vulnhunter-fix/` tree committed to the target repo and used in in-place mode, the same precondition as the already-confirmed VULN-051. One fix covers all five:
  - refuse to run when `.vulnhunter-fix` is tracked (`git ls-files`) or contains symlinks;
  - or keep the in-place work dir outside the checkout.
- **VULN-056/057** run through prompt-scripted commands. The redirect and `open()` are deterministic, but in a Claude Code session with the OS sandbox enabled, writes outside the project are blocked. The Medium rating assumes the sandbox is not enabled.
- **VULN-058** also needs a repair-loop retry. The `$(...)` payload in `aborted_files` needs the attacker's own tests to create a file with that name.
- **VULN-061**: the fallback is the default path whenever `ANTHROPIC_API_KEY` (or another cloud key) is set in the operator environment (build.py:106-113).

### Cross-cutting fix additions (extend Phase 3c)

- **Symlink-safe helper**: add build.py:101, build_graph.py:174, worktree-reset.py:135 and the parse_issues.md:82/:158 writes. Also add a `.vulnhunter-fix` tracked/symlink precheck to SKILL.md Step 4 and setup_worktree.sh.
- **Host-bound repo-URL parser**: add repo_properties.py:108 and runner.py:331-345.
- **Results-dir name validation** (VULN-014/037): also URL-encode path segments in `_build_report_url` (issues_render.py:85-90), which fixes VULN-060.
- **Session caps** (VULN-031): apply to verify_runner.py:266-280 as well, and wrap the verify session in `asyncio.wait_for`.
- **VULN-053 regex hardening**: include fallback.py:26-30, add a line-length cap, and cap file size in `build_fallback_graph`.
- **VULN-010**: add install.cmd:57-62 (preserve the operator's collaborators.json) next to install.sh:118-122.
- **VULN-021**: add batch/utils.py:130 (`scan_status` log read) to the "move logs out of the clone" change.
