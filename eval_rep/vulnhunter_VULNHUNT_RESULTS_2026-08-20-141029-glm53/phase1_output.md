# Phase 1: Reconnaissance — Attack Surface Report

**Target**: /Users/schenksj/tmp/x/vulnhunter (capitalone/vulnhunter @ main, git 4042d34)
**Scan directory**: vulnhunter_VULNHUNT_RESULTS_2026-08-20-141029

## Step 1: Structural Overview

Production source (excluding tests, venvs/site-packages, `eval_rep/`, `*.VULNHUNT_RESULTS*` dirs, `.vulnhunter-fix/` scratch worktrees, `__pycache__`, `.venv`):

**Languages**: Python 3.11/3.12 (primary, ~17k LOC), Bash (install/uninstall + 4 fix-skill helpers), Windows batch (`install.cmd`, `uninstall.cmd`), Markdown (skill phase prompts — data consumed by the Claude CLI, not code).

**Frameworks / key libraries**:
- `claude-agent-sdk` — spawns/drives the Claude Code CLI as a subprocess (the /vulnhunt skill runner)
- `httpx` — all outbound HTTP (GitHub REST/GraphQL, OAuth token endpoint)
- `jsonschema>=4.18` — scan-manifest / finding-schema validation
- `tenacity` — retries; `certifi` — TLS
- `graphifyy` (optional, vulnhunter-fix) — AST graph backend with grep fallback

**Packages / modules**:
| Package | Path | Role |
|---|---|---|
| c1-vulnhunter-agent | `vulnhunter-agent/agent/` (30 files), `vulnhunter-agent/vulnhunter/app.py` (stub) | Production CLI: `--mode=scan` (clone repo → run /vulnhunt via SDK → publish results → file GitHub issues) and `--mode=verify` (fix-verify of closed issues) |
| c1-vulnhunter-fix | `vulnhunter-fix/vulnhunter_fix/` (graph lib) + `vulnhunter-fix/scripts/` (~30 gate scripts) | Shared AST-graph library + validation/gate scripts invoked by the vulnhunter-fix Claude skill |
| c1-vulnhunter-harness | `harness/local_harness/` (batch/, benchmark/) | Batch repo scanner + detection benchmark; spawns `claude -p "/vulnhunt …"` with Bash allowed |
| shell scripts | `install.sh`, `uninstall.sh`, `install.cmd`, `uninstall.cmd`, `vulnhunter-fix/scripts/{clone_repo,check_repo_access,setup_worktree,detect_mode}.sh` | Installer, repo clone/fork, git worktree management |
| skill prompt docs | `vulnhunt/phases/*.md`, `vulnhunt-fix-verify/phases/*.md` | Instructions executed (as prompts) by Claude — data, but security-relevant: they define the audit being scanned |

There are **no network listeners** anywhere in the codebase — all entry points are CLIs, files, environment, and outbound API responses.

## Step 1a: Sink Enumeration Pre-Pass

### Process-execution sinks (all argv-list form; no `shell=True` found in production code)

| file:line | sink | external input reaching argv |
|---|---|---|
| vulnhunter-agent/agent/clone.py:118 | `git clone --depth 1 -- <url> <target>` | repo URL (CLI positional) after `inject_token` + `_reject_option_like` |
| vulnhunter-agent/agent/clone.py:148 | `git remote set-url origin <url>` | scrub of token from clone |
| vulnhunter-agent/agent/clone.py:224,250,275 | `git rev-parse` / `git fetch -- <url> <commit>` / `git checkout --detach <commit>` | commit SHA (CLI `--commit`, regex-validated `^[0-9a-f]{7,40}$`) |
| vulnhunter-agent/agent/runner.py:375 | `git <static args>` in clone dir | static |
| vulnhunter-agent/agent/__main__.py:412 | `git rev-parse HEAD` | clone path (agent-owned) |
| vulnhunter-agent/agent/issues_remote_report.py:69 | `subprocess.run` (git, env=`os.environ.copy()` at :67) | destination repo URL from config |
| vulnhunter-agent/agent/publish.py:170,298 | `git clone`/`git push` of results to destination repo | destination repo (config), results dir |
| harness/local_harness/clone.py:31,65,69,74,79,95,103,136 | `git clone/init/remote/fetch/checkout` | URLs from `REPO_LIST.txt` (batch input file) |
| harness/local_harness/scan.py:206 | `Popen(["claude","-p",prompt,…,"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode","acceptEdits",…])` | prompt embeds `folder_path`; scanned repo content then drives a **Bash-enabled** agent |
| harness/local_harness/benchmark/judge.py:92 | `subprocess.run` (claude judge) | findings content |
| harness/local_harness/benchmark/analyze_misses.py:278 | `subprocess.run` | finding data |
| vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127 | `grep -rIin … -E <pattern> <root>` | symbol name (re.escape'd at :119) from findings |
| vulnhunter-fix/scripts/preflight.py:71,90,105,211,246,255,284,288,302 | `git/gh/claude --version`, git config probes | static |
| vulnhunter-fix/scripts/pr-body-check.py:61 | `pytest` run | repo under test |
| vulnhunter-fix/scripts/check-scope.py:55, check-committed-test-naming.py:55, worktree-reset.py:41, run-gates.py:237 | `git` plumbing | repo state |
| vulnhunter-fix/scripts/clone_repo.sh:80,~100 | `gh repo fork` / `git clone` | `$1` repo URL (skill-supplied) |

### HTTP URL-construction sinks (SSRF / URL-injection / API-path-injection class)

| file:line | sink | interpolated values |
|---|---|---|
| agent/publish.py:91,102,119,122,128,135 | `client.get(f"{api}/repos/{owner}/{name}")`, `/users/{owner}`, `/orgs/{owner}/repos`, POST create | owner/name from CLI repo URL |
| agent/repo_properties.py:129,143 | `client.get(f"{api}/repos/{owner}/{name}/properties/values")` | owner/name; `properties_url` from API response at :143 |
| agent/__main__.py:577 | `client.get(f"{api}/installation/repositories")` | `api` from config host |
| agent/auth.py:118 | `client.post(oauth.token_endpoint, data={client_id, client_secret})` | endpoint from config — **secret-bearing POST to config-defined URL** |
| agent/issues.py:241,256,268,336,382,424 | label/issue create + get, comment POST | owner/name, label, **LLM-generated issue bodies** |
| agent/issues_fetch.py:92 | `client.get(f"{api}/repos/{owner}/{name}/issues")` | owner/name from CLI repo URL |
| agent/_github_verify.py:246,285,348,460,554,578 | REST/GraphQL issue ops | owner/repo from **issue URL parsing** (CLI positional) |
| agent/_github_verify.py:329,380 + issues_fetch (pagination) | follows `Link: rel="next"` URL from **response header** (`_next_link` :384-395) | server-controlled URL is re-requested with token-bearing client |
| agent/verify.py:647 | `f"https://{host}/{owner}/{repo}.git"` → git clone | host from issue URL, owner/repo from parsed issue URL |
| vulnhunter-fix/scripts/check_repo_access.sh:15 | `gh api "repos/${OWNER_REPO}"` | OWNER_REPO from `$1` via unanchored sed strip |
| vulnhunter-fix/scripts/clone_repo.sh | `gh repo fork "$OWNER_REPO" …`, `git clone` | `$1` URL, `--fork-org`/`--fork-prefix` args |

### Filesystem sinks
- Results-dir creation/writes: agent/runner.py:398-408 (`_compute_results_dir`), agent/manifest.py (`scan_manifest.json`), audit JSONL paths (config `[audit] events_path/findings_path`, CLI `--audit-*`).
- Scanned-clone reads → results parsing: agent/issues_extract.py, audit_extract.py, verify_extract.py (parse of LLM-generated + repo-content-influenced files — **second-order inputs**).
- Report download/unpack: agent/issues_remote_report.py (clones publish-destination repo, `--no-scan` path).
- vulnhunter-fix: graph cache writes (graph/build.py:101), sidecar writes, `worktree-reset.py`, `setup_worktree.sh` (worktree dirs under `.vulnhunter-fix/`).

### Secrets / redaction utilities (defense inventory)
- agent/_url.py:28-48 `redact()` — 4-pass secret masking (documented residual risk: pattern-based, novel formats pass — VULN-012 note in code).
- agent/_url.py:80-126 `inject_token()` — host + path-prefix allowlist (CWE-441 confused-deputy guard).
- agent/clone.py:31-41,28 — CWE-88 argv option-injection guards (`_reject_option_like`, `--` separator, SHA regex).
- agent/__main__.py:630-663 token fingerprinting (never logs raw token).

## Step 1b: Input Inventory

Entry points: (A) agent scan CLI, (B) agent verify CLI, (C) harness batch, (D) harness benchmark, (E) vulnhunter-fix graph CLI + gate scripts, (F) fix-skill shell helpers, (G) install/uninstall. Trust levels: `local` (CLI operator), `config` (operator-controlled files/env), `remote-content` (data fetched from network that an attacker can influence), `file` (on-disk data influenced by other inputs).

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional | agent/__main__.py:109 | `targets` (repo URL) | `--mode=scan` | local |
| 2 | CLI positional | agent/__main__.py:109 | `targets` (issue URLs, 1+) | `--mode=verify` | local |
| 3 | CLI flag | agent/__main__.py:117 | `--config` path | both | local |
| 4 | CLI flag | agent/__main__.py:122 | `--model` | both | local |
| 5 | CLI flag | agent/__main__.py:131 | `--clone-dir` | scan | local |
| 6 | CLI flag | agent/__main__.py:136 | `--re-clone` | scan | local |
| 7 | CLI flag | agent/__main__.py:141 | `--scan-id` | scan | local |
| 8 | CLI flag | agent/__main__.py:148/155 | `--scan/--no-scan` | scan | local |
| 9 | CLI flag | agent/__main__.py:164/172 | `--publish/--no-publish` | scan | local |
| 10 | CLI flag | agent/__main__.py:181/189 | `--issues/--no-issues` | scan | local |
| 11 | CLI flag | agent/__main__.py:196 | `--issues-target-repo` | scan | local |
| 12 | CLI flag | agent/__main__.py:202/211 | `--notify-clean-scan` | scan | local |
| 13 | CLI flag | agent/__main__.py:219/228 | `--read-only/--no-read-only` | scan | local |
| 14 | CLI flag | agent/__main__.py:237 | `--enable-bash` | scan | local |
| 15 | CLI flag | agent/__main__.py:252 | `--commit` (SHA) | verify | local |
| 16 | CLI flag | agent/__main__.py:258 | `--scratch-dir` | verify | local |
| 17 | CLI flag | agent/__main__.py:263/268 | `--no-post`, `--no-reopen` | verify | local |
| 18 | CLI flag | agent/__main__.py:276/288 | `-v`, `--log-level` | both | local |
| 19 | CLI flags | agent/__main__.py:302-353 | `--audit/--no-audit`, `--audit-events-path`, `--audit-findings-path`, `--audit-stdout`, `--app-id`, `--audit-actor` | both | local |
| 20 | CLI flag (repeatable) | agent/__main__.py:363 | `--repo-property NAME=VALUE` | both | local |
| 21 | env var | agent/config.py:344 | `VULNHUNT_AGENT_CONFIG` (config path) | both | local |
| 22 | env vars (pattern) | agent/config.py:358,391 | `VULNHUNT_<SECTION>_<KEY>` overrides (every section/key incl. `github.host`, `publish.destination_repo`, `oauth.token_endpoint`, `tls.ssl_cert_path`, `sandbox.*`) | both | config |
| 23 | env var | agent/config.py:446 | `ANTHROPIC_API_KEY` | both | config |
| 24 | TOML config file | agent/config.py:412-530 | `raw` → AgentConfig (tokens, endpoints, hosts, allow-lists) | both | config |
| 25 | credential store | agent/token_client.py:57-64,96-112 | broker JSON files `{scan,reports}.json` (`token`,`expires_at`,`app_id`) | both | file (broker dir) |
| 26 | API response | agent/auth.py:138-148 | OAuth `access_token`, `expires_in` | bedrock_oauth mode | remote-content |
| 27 | API response | agent/_github_verify.py:253-262 | issue `title`, `body`, `state`, `state_reason` | verify | remote-content (issue authors/editors) |
| 28 | API response | agent/_github_verify.py:298-308 | issue comments (`body`, `author`) | verify | remote-content (any commenter) |
| 29 | API response | agent/_github_verify.py:360-368 | issue events (`event`, `actor`, `commit_id`) | verify | remote-content |
| 30 | API response | agent/_github_verify.py:499-539 | GraphQL `userContentEdits` diffs | verify | remote-content |
| 31 | API response header | agent/_github_verify.py:311-329,384-395; issues_fetch.py:99 | `Link: rel="next"` pagination URLs | verify + issues dedup | remote-content |
| 32 | API response | agent/issues_fetch.py:100-117,170-183 | open-issue bodies/titles/labels (dedup pool) | issues stage | remote-content |
| 33 | API response | agent/repo_properties.py:143,213-219 | repo custom-properties values + `properties_url` | scan (audit on) | remote-content |
| 34 | API response | agent/__main__.py:577-606 | preflight response body/headers (PAT-vs-App classification) | scan | remote-content |
| 35 | API response | agent/publish.py:91-135 | repo existence/owner type/user login | publish | remote-content |
| 36 | repo content (2nd-order) | agent/clone.py:56+ → runner.py:171 prompt | cloned repo files → LLM prompt → results files | scan | remote-content (scanned repo authors) |
| 37 | results files | agent/issues_extract.py:273-285, issues_extract.py:151-177 | findings JSON (ids, titles, severity, paths, exploit text) | issues/audit | file (LLM+repo-derived) |
| 38 | downloaded report | agent/issues_remote_report.py | report archive cloned from publish destination repo | `--no-scan --issues` | remote-content (destination repo writers) |
| 39 | harness input file | harness/local_harness/batch/run.py:81 (`parse_repo_list`) | `REPO_LIST.txt` URLs | batch scan | file (operator-curated but arbitrary URLs) |
| 40 | harness CLI flags | harness/local_harness/batch/run.py:194-211 | `--re-clone --resume --max-workers --readonly --upload-dir` | batch | local |
| 41 | harness CLI flags | harness/local_harness/benchmark/run.py:348-365 | `--scan-only --judge-only --tally-only --force-rescan --force-rejudge --repos --findings --max-workers --skip-stable` | benchmark | local |
| 42 | benchmark ground truth | harness/local_harness/benchmark/ (CSV, judge.py:92 prompt) | findings + ground-truth rows | benchmark judge | file |
| 43 | benchmark state | analyze_misses.py:356-360 | `--finding`, `--state-file` | analyze_misses | file |
| 44 | fix-skill CLI args | vulnhunter-fix/scripts/build_graph.py (argparse: `--repo-root --work-dir --findings`), validate_*.py, sweep-root-causes.py, parse_results.py, run-gates.py, preflight.py | paths + findings JSON | vulnhunter-fix skill phases | local/skill-LLM |
| 45 | issue body markers | vulnhunter-fix/scripts/issue_intake.py:41-47 | `vulnfix-key`, `vulnhunt-finding-id`, `vulnhunt-results-dir` regexes from issue bodies | in-place fix flow | remote-content (issue editors) |
| 46 | shell args + env | vulnhunter-fix/scripts/clone_repo.sh:8-10,15 | `REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix`, `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR` | fix skill Bash | local/skill-LLM |
| 47 | shell args + env | vulnhunter-fix/scripts/check_repo_access.sh:8,13 | `REPO_URL` positional, `VULNFIX_GH_HOST` | fix skill Bash | local/skill-LLM |
| 48 | shell args | vulnhunter-fix/scripts/setup_worktree.sh:26-28 | `KEY` (16-hex validated :32), `SLUG` (sanitized :46), `BASE_BRANCH` | fix skill Bash | local/skill-LLM |
| 49 | env var | vulnhunter-fix/vulnhunter_fix/graph/build.py:51 | `GRAPHIFY_PARALLEL` | graph build | config |
| 50 | env vars | vulnhunter-fix/scripts/preflight.py:340-352 | cloud-LLM env var presence check (`CLOUD_LLM_ENV_VARS`) | preflight | config |
| 51 | env + script path | install.sh:6,11-19 | `HOME`, repo dir; installs skills to `~/.claude/skills/`, builds venv from PyPI | install.sh / install.cmd | local |
| 52 | env | vulnhunter-fix/scripts/detect_mode.sh | mode detection env/args | fix skill | local |

**Total**: 52 inventory rows across 7 entry-point groups. Prioritization note: the highest-risk inputs are the `remote-content` rows (#26-#38) — they cross the network boundary into a process holding operator GitHub tokens and an Anthropic key.

## Step 1c: Indirect Dispatch Detection

- **SDK-driven dispatch (dominant pattern)**: `runner.py` / `verify_runner.py` drive `ClaudeSDKClient` whose *model* decides tool calls (Read/Write/Edit/Bash/Agent per `build_settings.py` allow-list). The prompt (runner.py:132-213) embeds clone path, branch, repo URL, model tag. This is an indirect dispatch surface: scanned-repo content can steer the LLM toward sinks (prompt injection) — the scan sandbox policy (`sandbox.enabled`, tool allow-list stripping Bash, `--enable-bash` CLI-only pairing at __main__.py:1246-1265) is the enforcement layer.
- **SDK event stream**: `_stream_events.py:92-113,138-147` dispatches on event/tool names via dict/getattr — consumed for logging only.
- **Config resolution dispatch**: `config.py:376-409` `_resolve()` (env > TOML > default) — no function dispatch.
- **No function/strategy/handler map dispatch tables** found in production Python. `harness/local_harness/scan.py:206` dispatches to the `claude` CLI as an external process with a prompt-embedded path.
- **Actor/entity identity**: `issues_dedup.py:40` `vulnfix-key` HTML-comment markers (anchored regex) are the entity key for issue dedup — collision-resistance comes from SHA-256 key (`compute_vulnfix_key`); verify-mode homogeneity check (verify.py:622-640) requires one (owner, repo, results_dir) tuple per run.

## Step 1d: Adjacency Map & Subgraph Partitioning

### Application Call Graph (Level 1 + 2)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| EP-A `--mode=scan` | #1,3-14,18-24,37 | `load_config`, `_preflight_standalone_tokens`, `_resolve_repo_properties`→`fetch_from_github`, `shallow_clone`, `run_vulnhunt`→`_build_vulnhunt_prompt`/`_git_context`/`build_settings`/ClaudeSDK, `publish_results`, `extract_findings`, `post_issues`→`fetch_open_issues_with_label`/`issues_dedup`/`issues_render`/`_ensure_label`, `write_manifest`, `build_finding_events` | subprocess git clone/push; httpx GET/POST (repos/users/issues/labels); LLM-driven file writes in clone; audit JSONL writes | agent/__main__.py, clone.py, runner.py, build_settings.py, _llm.py, _stream_events.py, publish.py, issues.py, issues_extract.py, issues_fetch.py, issues_dedup.py, issues_render.py, audit.py, audit_extract.py, repo_properties.py, manifest.py |
| EP-B `--mode=verify` | #2-4,15-19,21-25,27-31,45 | `run_verify`→`parse_issue_url`/`get_issue`/`list_comments`/`list_events`/`list_user_content_edits`/`_enforce_homogeneity`/`clone_at_commit`/verify_runner(ClaudeSDK)/`extract_dispositions`/`post_verdicts`→`post_comment`/`reopen_issue`; `_body_reconstruct` | httpx REST/GraphQL (issue ops, follows Link headers); subprocess git clone/fetch/checkout; POST comments with LLM+issue-derived markdown; PATCH reopen | agent/__main__.py, verify.py, _github_verify.py, verify_runner.py, verify_extract.py, verify_post.py, verify_resolve.py, verify_refs.py, clone.py, _body_reconstruct.py |
| EP-C batch scan | #39,40 | `cmd_scan`→`parse_repo_list`/`repo_target_name_from_url`/`shallow_clone`/`scan_targets`→`scan_folder`(Popen claude)/`collect_results` | subprocess git clone; Popen `claude -p` **with Bash allowed**; file copies to upload dir | harness/batch/run.py, batch/utils.py, clone.py, scan.py, config.py |
| EP-D benchmark | #41-43 | `run`→`scan_folder_with_retry`/`judge_findings`(Popen claude)/`tally`/`finding_history`/`analyze_misses` | Popen claude (judge); git clone; JSON state writes | harness/benchmark/run.py, judge.py, tally.py, finding_history.py, analyze_misses.py, scan.py, clone.py |
| EP-E graph CLI + gates | #44,49,50 | `build_graph`→`build_or_load`(graphifyy or `build_fallback_graph`)→`grep_callers_of`; validate_*/check-* scripts (file parse + git plumbing) | subprocess grep; git plumbing; cache/sidecar writes | vulnhunter-fix/vulnhunter_fix/graph/{build,query,fallback,config,schema}.py, scripts/*.py |
| EP-F fix shell helpers | #45-48,52 | `clone_repo.sh` (gh fork/clone), `check_repo_access.sh` (gh api), `setup_worktree.sh` (git worktree/fetch), `detect_mode.sh` | gh api with interpolated path; git clone/fetch/worktree | vulnhunter-fix/scripts/*.sh |
| EP-G installers | #51 | `install.sh`→`build_vulnfix_venv`(pip install), cp -R to ~/.claude/skills | rm -rf of skill dirs; pip from PyPI | install.sh, uninstall.sh, install.cmd, uninstall.cmd |

### Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| URL/token hygiene | secret redaction + token injection allowlist | vulnhunter-agent/agent/_url.py |
| config resolution | TOML+env config loading | vulnhunter-agent/agent/config.py |
| token providers | Anthropic auth modes; GitHub role tokens | agent/auth.py, agent/token_client.py |
| GitHub REST helpers | api_base / parse_owner_repo / timestamp | agent/_github.py |
| SDK client wrapper | Claude session, stream events | agent/_llm.py, agent/_stream_events.py |
| audit stream | JSONL emission | agent/audit.py, agent/audit_extract.py |
| harness constants | paths, model, timeouts | harness/local_harness/config.py |
| graph lib | AST/grep graph | vulnhunter-fix/vulnhunter_fix/graph/* |

### Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Marker |
|---|---|---|---|---|---|
| SG-1 scan+clone+SDK stage | #1,3-7,13,14,18,20-24 | EP-A (scan/run) | agent/__main__.py, agent/clone.py, agent/runner.py, agent/build_settings.py, agent/manifest.py | _url, config, auth, token_client, _llm, _stream_events | |
| SG-2 publish+download stage | #9,24,35,38 | EP-A (publish/--no-scan download) | agent/publish.py, agent/issues_remote_report.py | _url, _github, config, token_client | |
| SG-3 issues+audit stage | #10-12,19,20,24,31-34,37 | EP-A (issues/audit) | agent/issues.py, issues_extract.py, issues_fetch.py, issues_dedup.py, issues_render.py, audit_extract.py, repo_properties.py | _github, config, token_client, _llm, auth | |
| SG-4 verify mode | #2-4,15-17,21-25,27-31,45 | EP-B | agent/verify.py, _github_verify.py, verify_runner.py, verify_extract.py, verify_post.py, verify_resolve.py, verify_refs.py, _body_reconstruct.py, agent/clone.py (clone_at_commit) | _github, _url, config, auth, token_client, _llm | |
| SG-5 harness batch+benchmark | #39-43 | EP-C, EP-D | harness/local_harness/batch/*.py, scan.py, clone.py, benchmark/*.py | harness/config.py | PRODUCTION (see below) |
| SG-6 fix graph+gates | #44,49,50 | EP-E | vulnhunter-fix/vulnhunter_fix/graph/*.py, vulnhunter-fix/scripts/*.py | — | |
| SG-7 fix shell helpers + installers | #45-48,51,52 | EP-F, EP-G | vulnhunter-fix/scripts/*.sh, install.sh, uninstall.sh, install.cmd, uninstall.cmd | — | |

Pathological-partition check: SG-1 (25+ inventory rows across the whole EP-A when counting config/env rows) was split by stage into SG-1/2/3; SG-4 verify is the largest single-flow partition (9 app files, ~12 inputs) — within limits. No SEQUENTIAL-FALLBACK needed. SG-7 is small but thematically distinct (different language + execution context); not merged because shell + installers share no Python app functions with other partitions.

**Production reachability**: all partitions are production-reachable — every entry point is a CLI invoked directly; no env gates (`if env == dev`) guard any flow. SG-5 (harness) is self-described "Dev-only harness" in `harness/pyproject.toml` description, but there is **no code-level gate** — annotate PRODUCTION per the file:line rule (pyproject description is not code).

**Partition coverage check (MANDATORY)**:
| Production app (Step 1) | Covered by | Status |
|---|---|---|
| c1-vulnhunter-agent | SG-1, SG-2, SG-3, SG-4 | PASS |
| c1-vulnhunter-fix (lib+scripts) | SG-6, SG-7 | PASS |
| c1-vulnhunter-harness | SG-5 | PASS |
| shell scripts (install/uninstall) | SG-7 | PASS |
| skill prompt docs (vulnhunt/, vulnhunt-fix-verify/) | data files — no sinks/inputs themselves; consumed by SG-1/SG-4 subprocesses | PASS (noted) |
| vulnhunter-agent/vulnhunter/app.py | stub ("Hello, Python Project!") — no inputs | PASS (no-input module) |

## Step 1e: Authorization & Classification Gate Audit

No HTTP authorization middleware exists (no listeners). Equivalent gates audited:

| Gate | Location | Check | Candidate? |
|---|---|---|---|
| Token-injection path allowlist | agent/_url.py:63-77 | `candidate == prefix or candidate.startswith(prefix + "/")` — properly anchored; prefix normalized | No — anchored |
| Commit-SHA gate | agent/clone.py:28,205 | `^[0-9a-f]{7,40}$` anchored | No |
| Option-injection gate | agent/clone.py:31-41 | rejects leading `-` | No |
| PAT-vs-App classification | agent/__main__.py:602-606 | `_PAT_ON_APP_ENDPOINT_MARKER in body` — **unanchored substring** on HTTP response body decides "auth OK vs auth failed" | **CANDIDATE** — a response body (GHE host / proxy / MITM on non-verified TLS path) containing the marker suppresses preflight failure reporting. Severity bounded: only downgrades an error message, does not mint identity. |
| Repo-slug classifiers (inconsistent pair) | agent/_github.py:35-56 `parse_owner_repo` takes **first two** path segments vs agent/runner.py:331-350 `_repo_slug_from_url` takes **last two** segments | **CANDIDATE** — classification consistency: same security-relevant dimension (owner/repo identity for audit records vs API calls/issue filing) derived by different logic; a URL with extra path segments yields different slugs at the two sites (e.g. `/owner/repo/tree/main` → `owner/repo` at publish vs `tree/main` in audit). Phase 2 should trace which is reachable with attacker-shaped URLs. |
| Issue-marker gates | issues_dedup.py:40, issue_intake.py:41-47, verify_extract.py:77-88 | anchored HTML-comment regexes | No |
| gh api path construction | check_repo_access.sh:11-15 | OWNER_REPO from unanchored sed (`s|.*github\.com[:/]||`) interpolated into `gh api repos/${OWNER_REPO}` | **CANDIDATE** — API-path injection / classification: URL fragments (`?`, `#`, `/..`) can redirect the permissions check to a different API path than the repo actually cloned. Inputs are skill-supplied (LLM-driven), trust level local/skill. |
| Sandbox / tool allow-list gates | agent/__main__.py:1246-1265, build_settings.py, config `[sandbox]` | CLI-only `--enable-bash` pairing; Bash stripped by default | No (defense) |
| Broker token file gate | agent/token_client.py:96-112 | reads JSON, uses `token` verbatim — **no verification** of file origin/contents | **CANDIDATE** (auth bypass path) — any process able to write `broker_token_dir/{scan,reports}.json` becomes the agent's GitHub identity. Trust is the local filesystem boundary. |

## Step 1f: Authentication Path Enumeration

Outbound-credential branches (there is no inbound authentication anywhere):

| Branch | Credential | Cryptographically verified? | Identity source |
|---|---|---|---|
| `api_key` (default) | `ANTHROPIC_API_KEY` / `[anthropic].api_key` | key presented to Anthropic API; no local verification | config/env (operator) |
| `bedrock_oauth` | client_id+client_secret → OAuth token endpoint POST (auth.py:115-148) | endpoint is config-defined; response `access_token`/`expires_in` trusted as-is | config + token endpoint response (#26) |
| `bedrock_sigv4` | AWS credential chain | signed by bundled CLI; empty bearer | env/shared config (operator) |
| GitHub standalone | `[github].scan_token` / `reports_token` (TOML/env) | presented to GitHub; preflight smoke-test at __main__.py:560-590 (GET /installation/repositories) | config/env (operator) |
| GitHub broker | broker-dir JSON files | **not verified** — file contents used verbatim (#25) | local filesystem (broker daemon) |

Grep for `bypass|skip auth|without auth|no token` in production code: only doc-comment references to read-only scan semantics and the deliberately CLI-only `--enable-bash` design note (__main__.py:237-247) — the latter is a documented intentional code-execution opt-in, flagged for Phase 2 confirmation that the pairing invariant holds at every call path.

## Step 2: Threat Model

There are no network listeners; the execution boundary for every entry point is *local CLI invocation*. For remote-content inputs the relevant boundary is "can supply content that the process fetches/acts on." All three enforcement fields are NONE for every group (nothing in the audited code rejects inbound requests — there are no inbound requests; outbound calls present operator credentials but do not bind remote-supplied identities).

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| agent scan CLI (EP-A / SG-1,2,3) | NONE | NONE | NONE |
| agent verify CLI (EP-B / SG-4) | NONE | NONE | NONE |
| harness CLIs (EP-C/D / SG-5) | NONE | NONE | NONE |
| fix scripts + shell helpers (EP-E/F / SG-6,7) | NONE | NONE | NONE |
| installers (EP-G / SG-7) | NONE | NONE | NONE |

- **Attacker profile (all rows)**: any party that can reach the entry point — i.e. (a) the local CLI user (full trust), (b) for remote-content inputs: anyone who can write to the scanned repo, the issue tracker of the target/destination repos, or the token endpoint/GHE host responses (#26-#38). Per the all-NONE constraint, baseline capability is "can reach the entry point / can supply fetched content" — nothing more; each flow's operations (token use, issue posting, git push, comment/reopen) remain subject to CWE-306/639 evaluation in Phase 2.
- **Attacker controls**: repo URL / issue URLs (#1,#2); scanned repo file contents (#36); issue titles/bodies/comments/edit-diffs (#27-#30); pagination URLs in Link headers (#31); open-issue pool content (#32); repo custom properties (#33); preflight response bodies (#34); OAuth endpoint responses (#26); REPO_LIST.txt URLs (#39); findings JSON content (#37,#44); fix-skill shell args (#46-#48); results-dir/report archives (#38).
- **Attacker does NOT control**: GitHub scan/reports tokens, Anthropic API key, OAuth client secret, broker token files (unless local FS write), TLS trust roots, the operator's GitHub/Anthropic identity, model allow-list/tool policy (config-file compromise excepted — that is `config` trust), the installed skill phase markdown (repo-committed, operator-controlled).
- **Existing attacker capabilities (per row)**: the documented contract of each flow — scan CLI clones the given URL with the scan token and pushes results to the configured destination repo + files issues on the target repo with the reports identity; verify CLI reads the given issues, clones their repo at the given/HEAD commit, posts comments, and reopens issues; harness clones listed repos and runs a Bash-enabled Claude session over their content; fix scripts run git plumbing in the operator's checkout. These are the Gate 3 baselines.

## Step 3: Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI argv/env → process | agent/__main__.py:1219-1298; harness CLIs; fix scripts argparse | local operator | argparse choices/mode pairing; `--commit` SHA regex at clone.py:205; `--repo-property` NAME=VALUE parse at __main__.py:704-724 |
| Config file + env overrides → runtime policy (hosts, endpoints, tokens, sandbox, tool allow-lists) | agent/config.py:412-530 | operator (TOML/env); `VULNHUNT_AGENT_CONFIG` path | type coercion + required checks; auth_mode enum; **no schema on host/URL values** (Phase 2: SSRF via `github.host`/`oauth.token_endpoint` is config-trust) |
| Broker dir → GitHub credentials | agent/token_client.py:96-112 | external local process | JSON shape + non-empty token only; no verification |
| Network egress (GitHub REST/GraphQL, OAuth endpoint) | httpx call sites (Step 1a table) | remote server responses | TLS via config `tls.ssl_cert_path` or system trust; response codes checked; **response bodies/headers flow into prompts and further URLs with no content validation** (#26-#35) |
| Scanned repo content → LLM prompt → tool execution | agent/runner.py:132-213 prompt; harness scan.py:192-224 | arbitrary repo authors | sandbox config + tool allow-list (Bash stripped unless `--enable-bash`); read-only suffix; NO sanitization of repo content (inherent to design — prompt-injection surface) |
| Results files → issue posting / audit | agent/issues_extract.py, audit_extract.py | LLM output over scanned repo (2nd-order attacker-influenced) | jsonschema validation (scan_manifest.schema.json, verify_disposition.schema.json); issue-body rendering via issues_render.py |
| Issue tracker content → verify prompt → comments/reopen | agent/verify.py, _github_verify.py | issue authors/commenters/editors | CWE-400 byte/page caps; marker regexes; homogeneity check; body-tamper detection via edit history |
| Destination-repo clone → report extraction (`--no-scan`) | agent/issues_remote_report.py | publish-destination repo writers | directory-shape checks |
| Skill-install boundary | install.sh:93-134 | repo checkout → `~/.claude/skills/` | SKILL.md presence check; pip install pinned deps |

## Step 4: Build-Time Code Swapping Detection

No build-time code swapping exists in the audited production trees: no Makefile/bundler copies source between prod/mock directories. `install.sh` **copies** skill trees (`vulnhunt/`, `vulnhunt-fix-verify/`, `vulnhunter-fix/`) into `~/.claude/skills/` (install.sh:80-84,122) and records `.installed-from` commit — a **deployment-time copy**, not a variant swap; the source of truth for skill behavior is the repo directories scanned above. `.vulnhunter-fix/worktrees/*` are runtime scratch clones (excluded as generated). Agent behavior differences come from config, not swapped code. No action needed; Phase 2 reads production sources directly.

## Key Phase-2 Pointers (candidates surfaced by recon)

1. **Prompt-injection chain (SG-1/SG-5)**: scanned repo content drives an agent holding operator credentials; `harness/local_harness/scan.py:206-216` grants `Bash` + `acceptEdits` unconditionally — unlike the agent's CLI-gated `--enable-bash` policy (highest-priority divergence).
2. **Token exfiltration paths (SG-1/SG-2/SG-4)**: `inject_token` guards clone URLs; verify Phase 2 confirms every git URL construction (verify.py:647, issues_remote_report.py, publish.py) and every httpx call cannot be steered to attacker hosts with credentials attached (repo URL → owner/repo → api path; GHE host from config).
3. **Response-driven request following (#31)**: Link-header pagination URLs re-requested with token-bearing clients.
4. **Classification candidates (Step 1e)**: `_is_pat_on_app_endpoint` substring gate; `parse_owner_repo` vs `_repo_slug_from_url` inconsistency; `check_repo_access.sh` sed-based owner/repo into `gh api`.
5. **Issue-body markers as security keys (#45)**: `vulnfix-key`/`results-dir` from attacker-editable issue bodies steer the in-place fix flow's worktree branch/paths.
6. **Broker token files (#25)**: unverified credential injection from local FS.
7. **Markup injection (#37 → issues.py:336)**: LLM/repo-derived finding text rendered into GitHub issue bodies (issues_render.py) — verify escaping discipline.
