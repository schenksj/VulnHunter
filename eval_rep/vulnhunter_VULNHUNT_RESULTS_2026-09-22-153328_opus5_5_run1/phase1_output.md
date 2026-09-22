# Phase 1: Reconnaissance — vulnhunter @ eval/model-bakeoff-reports (178b5e8)

Mode: READ-ONLY (no deps installed, no code executed). Scope exclusions honoured:
`eval_rep/` and every `*_VULNHUNT_RESULTS_*` dir other than this one were not read.
Test dirs (`*/tests/`), `.venv/`, `.hypothesis/`, `.pytest_cache/`, `uv.lock` excluded.

## Attack Surface Report

**Languages**: Python 3 (~22.8K LOC production), Bash (install/uninstall, 5 vulnhunter-fix
shell scripts, many Bash blocks embedded in skill prompts), Windows batch (install.cmd /
uninstall.cmd), Markdown skill prompts (vulnhunt/, vulnhunt-fix-verify/, vulnhunter-fix/prompts —
these are *instructions executed by an LLM agent with tools*, so embedded shell is in scope).

**Frameworks / libraries**: `claude_agent_sdk` (ClaudeSDKClient / ClaudeAgentOptions), `httpx`
(sync + async GitHub REST/GraphQL client), `tenacity`, `jsonschema` (Draft 2020-12), stdlib
`subprocess` → `git`, `gh`, `claude` CLIs; `argparse` CLIs; TOML config (`tomllib`).
No web server, no DB, no deserialization libs (pickle/yaml) — grep confirmed zero hits.

**Apps / modules**:
| App | Path | Kind |
|---|---|---|
| A1 vulnhunter-agent (scan mode) | vulnhunter-agent/agent/{__main__,runner,clone,_url,build_settings,config,auth,token_client,_llm,_stream_events,_transient,skill_version}.py | CLI → clone untrusted repo → Claude SDK agent |
| A2 vulnhunter-agent publish/download | publish.py, issues_remote_report.py, _github.py, manifest.py | git push / sparse clone of reports repo |
| A3 vulnhunter-agent issues stage | issues.py, issues_extract.py, issues_render.py, issues_dedup.py, issues_fetch.py, repo_properties.py, audit.py, audit_extract.py, templates/*.md | LLM extraction → GitHub issue POST |
| A4 vulnhunter-agent verify mode | verify.py, _github_verify.py, verify_extract.py, _body_reconstruct.py, verify_refs.py, verify_resolve.py, verify_runner.py, verify_post.py | GitHub issue/comments → LLM agent → comment/reopen |
| A5 local harness | harness/local_harness/{scan,clone,config}.py, batch/*, benchmark/* | `claude -p` batch/benchmark runner |
| A6 vulnhunter-fix skill tooling | vulnhunter-fix/scripts/*.{py,sh}, vulnhunter_fix/{delivery,graph/*}.py, prompts/*.md | fork/clone/worktree/PR automation, gates |
| A7 installers | install.sh, uninstall.sh, install.cmd, uninstall.cmd | local install |
| (A0) vulnhunter-agent/vulnhunter/app.py | 5-line hello-world stub | no input — no-input entry, trivially SAFE |

**Build-time code swapping (Step 4)**: none. No Dockerfile/Makefile in scope; install.sh does a
plain `cp -R` of the three skill dirs into `~/.claude/skills/` and creates a venv for
vulnhunter-fix. Runtime skill lookup: runner.py:216-225 prefers `/home/appuser/.claude/skills/vulnhunt`
then `$HOME/.claude/skills/vulnhunt` — production code is the in-repo `vulnhunt/` tree.

---

## Step 1a: Sink Inventory

| # | Sink class | Location | Notes |
|---|---|---|---|
| K1 | LLM agent w/ tools, cwd = untrusted clone | vulnhunter-agent/agent/runner.py:680-702 | `permission_mode=config.scan.permission_mode` (default `acceptEdits`, config.py:575-576), `tools/allowed_tools` default Agent/Glob/Read/Write (+Bash via `--enable-bash`), **`setting_sources=["user","project","local"]`, `cwd=clone_dir`** → attacker repo's `.claude/settings*.json`, `CLAUDE.md`, `.claude/skills`, `.mcp.json` are loaded |
| K2 | LLM agent w/ tools (verify) | verify_runner.py:266-279 | Read/Write/Edit/Glob/Grep/Agent, `setting_sources` user/project/local, cwd=run_dir; reads attacker-authored comments.md, target repo, additional repos |
| K3 | LLM one-shot (no tools) | _llm.py:270-280 | `tools=[]`, `bypassPermissions`, `setting_sources=[]`, temp cwd — used by extract / dedup / verify-refs |
| K4 | Sandbox/settings env | build_settings.py:25-30,99-113,187-213 | sandbox allowRead/allowWrite ".", denyRead list; `OTEL_LOG_TOOL_CONTENT=1`, `OTEL_LOG_USER_PROMPTS=1`; `scan_id` interpolated into `OTEL_RESOURCE_ATTRIBUTES` (line 196) |
| K5 | subprocess git clone (untrusted URL) | clone.py:118-121 | `git clone --depth 1 -- <url> <target>`; option-injection guarded; **no scheme allowlist** (file://, ssh://, ext:: governed only by git protocol.allow defaults) |
| K6 | filesystem rmtree / reuse by basename | clone.py:47-56,82-88 | clone dir = last URL path segment only (`owner` dropped) → cross-owner collision / reuse of stale clone |
| K7 | subprocess git fetch/checkout | clone.py:224-281 | commit SHA regex-validated (line 29) |
| K8 | subprocess git (static argv) | runner.py:375, __main__.py:412 | rev-parse / remote get-url in untrusted clone (git config of clone honoured — repo-local `.git/config` is agent-written) |
| K9 | subprocess git init/remote/fetch/reset/add/commit/push | publish.py:283-379 | token in remote URL; `rel_path` from `parse_owner_repo(source_repo_url)` |
| K10 | **shutil.copytree (symlink-following) → published repo** | publish.py:339-343 | `copytree(results_dir, target)` default `symlinks=False` → dereferences symlinks inside results dir; target path built from URL-derived owner/name (`..` segments not rejected, _github.py:35-56) |
| K11 | shutil.rmtree on URL-derived path | publish.py:339-341 | `target.exists()` → rmtree |
| K12 | subprocess git clone/sparse-checkout (reports repo) | issues_remote_report.py:109-131, 213-236 | sparse pattern `/{owner}/{name}/*` from URL parse |
| K13 | copytree downloaded report → scratch | verify_resolve.py:245-252 | results_dir_name regex-validated (verify_extract.py:85-92) |
| K14 | HTTP POST issue (body/title) | issues.py:309-344 → templates/issue_body.md via issues_render.py:121-170 | `VULN_ID`, `RESULTS_DIR_NAME`, `REPORT_URL` unsanitized; `render_title` unsanitized (issues_render.py:92-95); sequential `str.replace` placeholder substitution (second-order placeholder injection) |
| K15 | HTTP PATCH/close/comment issues | issues.py:361-449, 606-835 | clean-scan receipt path |
| K16 | HTTP label ensure (URL-encoded) | issues.py:219-282 | labels from config |
| K17 | HTTP GET/POST to host from issue URL, bearer scan_token | _github_verify.py:115-121,185-192,591-599; verify.py:188-197 | **host taken from CLI issue URL, not `config.github.host`** |
| K18 | HTTP POST comment / PATCH reopen | verify_post.py:107-221; _github_verify.py:546-588 | LLM `issue_comment` posted verbatim below banner; archival comment reposts reconstructed original body |
| K19 | clone additional repo (from comment hint) | verify.py:974-1033 → verify_resolve.py:63-160 | host allowlist + alias; token path-prefix scoping |
| K20 | mkdir scratch run_dir | verify.py:298-301,751-779 | containment check present |
| K21 | HTTP GET repo properties / issues list / preflight | repo_properties.py:129-144, issues_fetch.py:85-104, __main__.py:570-590 | |
| K22 | OAuth token POST | auth.py:113-150 | token_endpoint from config; `response.text` in error message (line 136) |
| K23 | Audit JSONL file append | audit.py:327-346 | paths from CLI `--audit-events-path/--audit-findings-path`; `redact()` pattern-based (_url.py:28-48) |
| K24 | manifest write (os.replace) | manifest.py:61-105 | into results_dir |
| K25 | harness `claude -p` with Bash, acceptEdits, cwd=untrusted clone | harness/local_harness/scan.py:206-224 | `--allowedTools Read Write Edit Bash Agent`; project settings loaded by default; readonly is prompt-only |
| K26 | harness `claude -p` diagnostic | benchmark/analyze_misses.py:261-280 | `Bash(find:*)` allowed (find -exec/-delete), reads untrusted repo/results |
| K27 | harness `claude -p` judge | benchmark/judge.py:92-97 | README content from results (attacker-influenced) into prompt; JSON parsed from output |
| K28 | harness git (no `--`, unvalidated commit) | harness/local_harness/clone.py:65-83,95-106,136-138 | `git fetch --depth=1 origin <commit_hash>`, `git checkout <commit_hash>`, `git clone <url> <dir>`, `git clone --depth 1 <url>` — commit/URL from ground-truth JSON / REPO_LIST |
| K29 | harness rmtree | harness scan.py:84-112, clone.py:57,91,130; batch/utils.py:72 | |
| K30 | harness copytree (symlink-following) | batch/utils.py:59-73 | `*_VULNHUNT_RESULTS_*` entries inside untrusted clone copied to upload dir; `os.path.isdir` follows symlinks |
| K31 | shell: gh repo fork / edit / collaborators PUT | vulnhunter-fix/scripts/clone_repo.sh:27-86 | `OWNER_REPO` via sed, unvalidated; `$FORK_TARGET` unquoted (word-split); JSON echoed unescaped |
| K32 | shell: git clone | clone_repo.sh:95,105 | `REPO_NAME=$(basename ...)` may be `..` |
| K33 | shell: gh api repos/$OWNER_REPO | check_repo_access.sh:10-15 | |
| K34 | shell: git worktree / fetch base branch | setup_worktree.sh:88-110 | BASE_BRANCH from clone's origin/HEAD |
| K35 | key=value stdout protocol | detect_mode.sh:112-131 | ORIGIN/TARGET_REPO/RESULTS_PATH unescaped (space-injected keys) |
| K36 | prompt-embedded bash: clone report source from issue body URL | vulnhunter-fix/prompts/parse_issues.md:341-420 | host allowlist `github.*` glob (line 387); `REPORT_PATH_IN_REPO` from URL (no `..` check) |
| K37 | subprocess git (static) | vulnhunter-fix/scripts/worktree-reset.py:33-48, check-scope.py:55, check-committed-test-naming.py:49-60, preflight.py:71-307 | |
| K38 | subprocess gate scripts | run-gates.py:230-243 | argv from rule table |
| K39 | subprocess grep with re.escape'd symbol | vulnhunter_fix/graph/fallback.py:127-131 | |
| K40 | subprocess pytest | scripts/pr-body-check.py:61-63 | |
| K41 | subprocess re-exec venv python | scripts/_skill_bootstrap.py:76 | |
| K42 | rm -rf / cp -R / pip install | install.sh:55-60,118-122; uninstall.sh:25 | HOME guard present |
| K43 | Marker regex (weak) | vulnhunter-fix/scripts/issue_intake.py:40-42 | `vulnhunt-results-dir: ([^\s<>]+)` — permits `../` (contrast hardened agent regex verify_extract.py:85-89) |

**URL-path-concatenation sweep** (SSRF/path sinks): issues.py:241,256,268,336,382,424;
repo_properties.py:129; issues_fetch.py:92; _github_verify.py:246,285,348,554,578 (`{owner}/{repo}` from
URL parse — path-segment injection e.g. `%2F`/`..` not normalised); publish.py:91,102,119,128;
__main__.py:577; _github.py:32 (`https://{host}/api/v3` from config host); verify.py:647
(`https://{host}/{owner}/{repo}.git` host from issue URL); runner.py:322; issues_render.py:68-89 (report URL);
issues.py:1073-1088.

**Completeness cross-check**: every app A1-A7 has ≥1 sink (A0 none — stub). PASS.

---

## Step 1b: Input Inventory

Trust levels: `op-cli` = operator/orchestrator CLI arg; `op-config` = TOML/env; `untrusted-repo` =
content of the scanned repository (attacker authors it; highest-risk — scanning third-party code is
the tool's purpose); `gh-user` = GitHub content any account with comment/issue rights can author;
`gh-triage` = requires label/triage permission; `llm-derived` = model output steered by untrusted
content; `local` = filesystem state of the host.

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional | __main__.py:109, 797 | `repo_url` (`targets[0]`) | `python -m agent --mode=scan` | op-cli (orchestrator may take from queue) |
| 2 | CLI flag | __main__.py:117 | `--config` | both modes | op-cli |
| 3 | CLI flag | __main__.py:122 | `--model` | both modes | op-cli |
| 4 | CLI flag | __main__.py:131 | `--clone-dir` | scan | op-cli |
| 5 | CLI flag | __main__.py:136 | `--re-clone` | scan | op-cli |
| 6 | CLI flag | __main__.py:141 | `--scan-id` → OTEL_RESOURCE_ATTRIBUTES (build_settings.py:196) | scan | op-cli |
| 7 | CLI flags | __main__.py:147-235 | `--scan/--no-scan, --publish, --issues, --notify-clean-scan, --read-only` | scan | op-cli |
| 8 | CLI flag | __main__.py:196 | `--issues-target-repo` | scan | op-cli |
| 9 | CLI flag | __main__.py:237 | `--enable-bash` | scan | op-cli |
| 10 | CLI positional | __main__.py:109; verify.py:166 | issue URLs (`targets`) → host/owner/repo/number | `--mode=verify` | op-cli |
| 11 | CLI flag | __main__.py:252 | `--commit` (hex-validated clone.py:29) | verify | op-cli |
| 12 | CLI flag | __main__.py:258 | `--scratch-dir` | verify | op-cli |
| 13 | CLI flags | __main__.py:264-272 | `--no-post`, `--no-reopen` | verify | op-cli |
| 14 | CLI flags | __main__.py:276-294 | `-v`, `--log-level` | both | op-cli |
| 15 | CLI flags | __main__.py:303-353 | `--audit*`, `--audit-events-path`, `--audit-findings-path`, `--app-id`, `--audit-actor` | both | op-cli |
| 16 | CLI flag (repeatable) | __main__.py:363; 704-724 | `--repo-property NAME=VALUE` | both | op-cli |
| 17 | Env var | config.py:344 | `VULNHUNT_AGENT_CONFIG` | both | op-config |
| 18 | Env var (generic) | config.py:358-392 | `VULNHUNT_<SECTION>_<KEY>` for every config key (tokens, host, destination_repo, allowed_tools, permission_mode, no_proxy, sandbox, verify.allowed_clone_hosts, repo_aliases, token_path_prefixes, publish branch/author) | both | op-config |
| 19 | Env var | config.py:446 | `ANTHROPIC_API_KEY` | both | op-config |
| 20 | TOML file | config.py:412+ | all `[anthropic] [oauth] [tls] [github] [scan] [publish] [issues] [verify] [audit] [sandbox] [telemetry] [repo_properties]` keys | both | op-config |
| 21 | Local file | token_client.py:97-112 | broker `scan.json` / `reports.json` token | both | local |
| 22 | **Repo content (files)** | runner.py:694 (cwd) → vulnhunt skill reads everything | all source files, comments, docs in clone | scan SDK session | **untrusted-repo** |
| 23 | **Repo Claude config** | runner.py:700 `setting_sources=["user","project","local"]` | `<clone>/.claude/settings.json`, `.claude/settings.local.json`, `CLAUDE.md`, `.claude/skills/*`, `.claude/agents/*`, `.claude/commands/*`, `.mcp.json` | scan SDK session startup | **untrusted-repo** |
| 24 | Repo filenames / dir names | runner.py:228-244 (`_find_results_dir` picks newest `*_VULNHUNT_RESULTS_*`), 411-431 | pre-existing / model-created results dirs; symlinks | scan post-session | untrusted-repo / llm-derived |
| 25 | Repo git metadata | runner.py:288-300 | `git rev-parse --abbrev-ref HEAD` (branch name), `remote get-url origin` → prompt text (runner.py:205-213) | scan prompt build | untrusted-repo (branch name chosen by repo owner) |
| 26 | Clone dir name | clone.py:47-56 | `_derive_repo_name(repo_url)` → `clone_dir.name` → results dir name, prompt | scan | op-cli |
| 27 | LLM output files | runner.py:714; publish.py:343 | everything under results_dir (README.md, poc/, exploit_tests/, symlinks) | publish | llm-derived (steerable by #22/#23) |
| 28 | LLM output README | issues_extract.py:219-233 | `content` → Haiku/Sonnet extractor | issues extract | llm-derived |
| 29 | LLM JSON fields | issues_extract.py:147-176 | `id,title,cwe,cwe_name,severity,location,root_cause,data_flow,entry_point,exploit_description,exploit_impact,fix_strategy,severity_rationale` | issues render/post, audit | llm-derived |
| 30 | Results filenames | issues_extract.py:127-139 | `poc/*`, `exploit_tests/*` names → poc_path | issues/audit | llm-derived |
| 31 | GitHub API response | issues_fetch.py:92-104, 172-183 | open issues `title`, `body`, `labels`, `number`, `html_url` (label=`vulnhunter`) | dedup (key pass + LLM semantic pass) | gh-triage (label) / gh-user (body) |
| 32 | GitHub API response | issues_dedup.py:99-116, 226-338 | `vulnfix-key` markers in open issue bodies; LLM dedup decisions | dedup → skip posting | gh-triage + llm-derived |
| 33 | GitHub API response | repo_properties.py:129-160 | custom property values → audit findings stream | scan/verify audit | gh-admin (repo props) |
| 34 | GitHub API response | issues.py:339,427 | `html_url` → issue number parse (issues.py:838-853) | issues | internal (GitHub) |
| 35 | Downloaded report | issues_remote_report.py:136-160 | newest `*VULNHUNT_RESULTS*` dir under `<owner>/<repo>` in reports repo | `--no-scan --issues` | op-config repo (writers of reports repo) |
| 36 | GitHub issue body (REST) | verify.py:507, _github_verify.py:240-266 | `issue.body`, `issue.state` | verify | gh-user (issue author/editors) |
| 37 | GitHub edit history (GraphQL) | _github_verify.py:439-543; _body_reconstruct.py:43-92 | `userContentEdits[].diff/editedAt/editor` → `original_body` | verify | gh-user |
| 38 | Issue markers | verify_extract.py:109-149 | `vulnfix_key`, `finding_id`, `results_dir` | verify (report selection, run_id, homogeneity) | gh-user (accepted risk VULN-005/006 note, verify_resolve.py:208-227) |
| 39 | GitHub comments | _github_verify.py:268-330; verify_extract.py:194-330 | comment `body`, `author` → comments.md (UNTRUSTED fence) | verify skill session | gh-user |
| 40 | GitHub events | _github_verify.py:333-382; verify_extract.py:181-192 | close timestamps (narrative filtering) | verify | gh-user (closer) |
| 41 | GitHub comments → preflight | verify.py:921-952 → verify_refs.py:109-199 | LLM-extracted `repo_hint`, `claim_excerpt`, `reason` | verify pre-clone | gh-user + llm-derived |
| 42 | Repo hint | verify_resolve.py:63-100 | URL-shaped hint (host allowlist) or alias key | additional-repo clone | gh-user |
| 43 | Additional repo content | verify.py:1011-1033; verify_runner.py:118-153 | cloned attacker-chosen repo on allowed host | verify skill session | untrusted-repo |
| 44 | Target repo content (verify) | verify.py:306-314 | clone of issue's repo | verify skill session | untrusted-repo |
| 45 | Verify disposition JSON | verify_runner.py:156-237; verify.py:1087-1166 | `dispositions[].finding_id/verdict/issue_comment/rationale` | post comment / reopen / audit | llm-derived (steerable by #39/#43/#44) |
| 46 | CLI positional / file | harness batch/utils.py:15-29; batch/run.py:80-121 | REPO_LIST.txt URLs | `batch/run.py scan` | op-config (validated owner/repo regex batch/run.py:40-64) |
| 47 | CLI flags | batch/run.py:194-212 | `--re-clone --resume --max-workers --readonly --upload-dir` | batch | op-cli |
| 48 | Ground-truth JSON | benchmark/run.py:50-66; harness clone.py:10-21 | `source_code` → repo_url, repo_name, **commit_hash (unvalidated)**; finding descriptions | `benchmark/run.py` | op-config (JSON files may be contributed) |
| 49 | CLI flags | benchmark/run.py:348-366; analyze_misses.py:355-362 | `--repos --findings --state-file ...` | benchmark | op-cli |
| 50 | Harness clone content | harness scan.py:206-224 | repo files + `.claude/*` project settings (claude CLI default setting sources) | `claude -p` scan w/ Bash | untrusted-repo |
| 51 | Harness results README | benchmark/judge.py:48-56, 60-145; analyze_misses.py:114-180 | README.md, phase outputs → judge/diagnostic prompts | benchmark judge/diagnose | llm-derived / untrusted-repo |
| 52 | Harness pre-existing results dirs | harness scan.py:52-61,64-69; batch/utils.py:59-73 | `*_VULNHUNT_RESULTS_*` in clone (may be shipped by repo / symlink) | resume skip / collect | untrusted-repo |
| 53 | Harness scan log | batch/utils.py:119-140; scan.py:116-176 | stream-json events | status / cost | local |
| 54 | vulnhunter-fix CLI args | clone_repo.sh:8-24 | `REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix` | skill fork mode | op-cli (via LLM-constructed Bash) |
| 55 | Env vars | clone_repo.sh:15,26; check_repo_access.sh:13 | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | vulnhunter-fix | op-config |
| 56 | Local file | clone_repo.sh:59-86 | `collaborators.json` usernames/roles → `gh api repos/{fork}/collaborators/{user}` | fork mode | op-config |
| 57 | CLI args | setup_worktree.sh:26-28 | `KEY` (hex-validated), `SLUG` (sanitized), `BASE_BRANCH` | worktree | llm-derived |
| 58 | Git state | setup_worktree.sh:77-91 | `origin/HEAD` symref of target clone | worktree | untrusted-repo |
| 59 | Env/positional + git origin | detect_mode.sh:40-131 | `TARGET_REPO`, `RESULTS_PATH`, `git remote get-url origin` | mode dispatch | op-cli / local |
| 60 | GitHub issues (gh CLI) | prompts/parse_issues.md:76-83 → issue_intake.py:56-90,143-176 | labeled issue `body` markers (weak results_dir regex), `title` | in-place fix mode | gh-triage |
| 61 | Issue body URL | prompts/parse_issues.md:341-420 | `Full report: <URL>` → PUBLISH_REPO clone + REPORT_PATH | in-place fix mode | gh-triage |
| 62 | Results README / sidecars | scripts/parse_results.py:46-374; validate-*.py; run-gates.py:245-319 | finding tables, triage sidecars, PR/issue bodies | fix pipeline | llm-derived / untrusted-repo |
| 63 | Target repo files | vulnhunter_fix/graph/build.py, fallback.py:100-151; language-detect.py | source files parsed for call graph | fix pipeline | untrusted-repo |
| 64 | CLI args | scripts/*.py argparse (check-scope `--branch`, `--base-ref`; worktree-reset; check-committed-test-naming `--repo-root`) | branch/ref strings into git argv | fix gates | llm-derived |
| 65 | Env var | install.sh:6-12; uninstall.sh:7-12 | `HOME` | installers | local |
| 66 | no-input endpoint | vulnhunter-agent/vulnhunter/app.py:1-5 | N/A | `main()` stub | local |

**Indirect dispatch (Step 1c)** — flagged for extra care:
| # | Dispatcher | Location | Targets |
|---|---|---|---|
| D1 | SDK skill discovery (`skills="all"` + setting_sources incl. project) | runner.py:700-701; verify_runner.py:278-279 | any skill/agent/command/hook defined under the scanned repo's `.claude/` — **attacker-defined dispatch targets** (inputs #22/#23) |
| D2 | Stream event dispatch | _stream_events.py (`_log_*`), verify_runner.py:337-405 `_dispatch_event` | message type → logger; tool-use inputs logged (untrusted content to logs) |
| D3 | Tenacity retry callbacks | runner.py:666 `_build_scan_retrying`; _llm.py fallback chain | RateLimitError / LLMError |
| D4 | Model fallback chain | _llm.call_json_with_fallback; issues_extract.py:235-290 | haiku → sonnet → scan model |
| D5 | Gate routing table | run-gates.py (`GATE_ROUTING`, REQUIRED_GATES:208-215) | gate1..gate7 scripts |
| D6 | Template placeholder map | issues_render.py:134-167, 226-257 | sequential `{KEY}` replace — values from earlier keys can inject later placeholders |

**Actor/entity identity (Step 1c)**: `vulnfix_key = sha256(location|cwe|root_cause)[:16]`
(issues_extract.py:108-114; delivery.py:329; issue_intake.py:183) — dedup identity uses `|` join of
LLM-derived free text (collision/ambiguity candidate); dedup key regex `[0-9a-f]+` (issues_dedup.py:40)
accepts any length; clone cache identity = repo basename only (clone.py:81) → two owners' `app` repos share
one clone dir and non-`--re-clone` runs reuse the other owner's tree (cross-tenant confusion candidate).

---

## Step 1e: Authorization & Classification Gate Audit

| Gate | Location | Check | Result |
|---|---|---|---|
| G1 token path scoping | _url.py:62-79 | prefix equality or `prefix + "/"` | OK (list-based, anchored) |
| G2 host allowlist for comment hints | verify_resolve.py:86-100 | exact host set membership | OK; note alias strategy trusts any alias URL; `ssh://`/`git@` allowed shapes |
| G3 **publish-host allowlist (glob)** | vulnhunter-fix/prompts/parse_issues.md:386-392; detect_mode.sh:72-74 | `github.*` glob | **CANDIDATE** — `github.attacker.tld` passes (ambiguous classification; attacker-chosen report source) |
| G4 PAT-vs-app-endpoint preflight | __main__.py:599-606 | substring `in body` of GitHub response | low (response from GitHub) — CANDIDATE only if host is attacker-influenced |
| G5 inject_token host match | _url.py:109-121 | exact hostname compare; scheme http/https | OK; `http` scheme allowed (token over cleartext if URL is http://) — CANDIDATE |
| G6 results-dir marker (agent) | verify_extract.py:85-92,135-141 | anchored regex + forbidden tokens | OK |
| G7 **results-dir marker (vulnhunter-fix)** | issue_intake.py:40-42 | `[^\s<>]+` | **CANDIDATE** — inconsistent with G6 (classification consistency check fails) |
| G8 GitHub host classification in api_base | _github.py:24-32 | `host.endswith(".github.com")` → api.github.com | OK |
| G9 verify host vs config host | verify.py:188-197 vs config.github.host | issue URL host used for API + clone with scan_token; no check against configured host | **CANDIDATE** (token sent to arbitrary host named in issue URL, CWE-522/918) |
| G10 dedup key pass | issues_dedup.py:40,99-116 | any open labeled issue containing matching key suppresses new issue | CANDIDATE (finding suppression by gh-triage/gh-user if label auto-applied) |
| G11 Bash policy | runner.py:644-654; __main__.py:1251-1265 | strips "Bash" exact string only | CANDIDATE — `Bash(...)` scoped entries or other exec-capable tools (e.g. `NotebookEdit`, MCP tools) from TOML/env `allowed_tools` not stripped; project settings (#23) can add permissions/hooks independent of allowed_tools |

## Step 1f: Authentication Path Enumeration

This is a CLI/batch tool: there is **no inbound network listener**; "authentication" is outbound
credential handling. Paths:
- Anthropic: api_key (config/env) | bedrock_oauth client_credentials (auth.py:113-150) | bedrock_sigv4 (AWS chain). Tokens forwarded into SDK settings env (build_settings.py:136-173) — **visible to the agent process that also processes untrusted repo content** (Bash-enabled or hook-enabled sessions can read env).
- GitHub scan/reports tokens: literal config or broker files (token_client.py:44-112); injected into clone/push URLs (_url.py:82-126) and scrubbed from `.git/config` after clone (clone.py:141-163) — scrub failure only warns.
- Verify: identity of issue content is *not* verified; edit-tamper detection via GraphQL oldest snapshot (_body_reconstruct.py) — oldest *edit* snapshot, not creation body; accepted-risk comment verify_resolve.py:208-227 ("bypass" of authenticity binding is documented).
- Grep for bypass comments: `permission_mode="bypassPermissions"` (_llm.py:275, tools=[]); `--dangerously` none; "skip auth" none.
- **Auth-bypass-path entries**: AB1 = project settings in untrusted clone can define hooks/env/apiKeyHelper/permissions executed with operator credentials (#23); AB2 = verify host from issue URL receives scan_token (#10/G9).

---

## Step 2: Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| E1 Scan CLI (`--mode=scan`) args/env/TOML (#1-9,14-21) | NONE (local process) | NONE | NONE |
| E2 Scanned repo content & Claude project config (#22-25,50,58,63,43,44) | NONE | NONE | NONE |
| E3 LLM-derived artifacts (results dir, extractor JSON, dispositions) (#27-30,45,51,57,62,64) | NONE | NONE | NONE |
| E4 GitHub issue/comment/edit content consumed by verify & dedup & fix intake (#31-33,36-42,60,61) | NONE | GitHub API authenticates *the agent*, not the content author; no author/association check in code (verify.py:483-619, issues_fetch.py:92-104) → NONE | NONE (explicitly accepted: verify_resolve.py:208-227) |
| E5 Verify CLI (`--mode=verify`) issue URLs (#10-13) | NONE | NONE | NONE |
| E6 Harness (batch/benchmark) inputs (#46-53) | NONE | NONE | NONE |
| E7 vulnhunter-fix shell/script inputs (#54-59,64) | NONE | NONE | NONE |
| E8 Installers (#65) | NONE | NONE | NONE |

- **Attacker profile (per row):** all rows have three `NONE` fields → "any party that can supply that input."
  Practical attackers: (E2) the author of any repository the operator scans — the core adversary, since the
  product exists to scan third-party / less-trusted code; (E4) any GitHub user who can open/comment on/edit
  issues in the target repo (triage rights for labels); (E3) the same E2/E4 attacker indirectly through
  prompt injection; (E1/E5/E7) whoever feeds the orchestrator queue (repo URL / issue URL) — relevant when
  wrapped by automation; (E6) contributors of REPO_LIST / ground-truth JSON.
- **Attacker controls:** E2 → #22-25, #43, #44, #50, #58, #63; E3 → #27-30, #45, #51, #57, #62, #64 (indirect);
  E4 → #31, #32, #36-42, #60, #61; E5 → #10 (host/owner/repo/number); E6 → #46, #48, #52; E7 → #54, #59.
- **Attacker does NOT control:** config.toml/env tokens and their values, `config.github.host`,
  `publish.destination_repo`, verify `allowed_clone_hosts`/`repo_aliases`/`token_path_prefixes`, the installed
  skill text under `~/.claude/skills`, results-dir name timestamp (runner.py:398-408), GitHub's own API
  responses (html_url, state), SDK tool allow-list (unless via #23).
- **Existing attacker capabilities (per row):** All-NONE rows → baseline is only "can supply the input" (can
  cause a scan / verify run to process their content). They do NOT already have: operator GitHub tokens,
  Anthropic/Bedrock credentials, write access to the reports repo, ability to post issues/comments under the
  bot identity, ability to reopen/close issues, read access to the scanner host filesystem, or execution on the
  scanner host. Any path to those is a finding (CWE-94/77/200/522/441/345/1427 prompt-injection-to-tool-abuse).

---

## Step 3: Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| TB1 Operator CLI → clone | __main__.py:900-909 → clone.py:59-165 | repo URL | leading `-` rejected + `--`; token host match; no scheme allowlist; basename-only target |
| TB2 **Untrusted repo → Claude agent w/ tools** | runner.py:680-702 | repo files + `.claude/` config | tool allow-list (Bash stripped); read-only prompt; sandbox (Bash only); **project setting_sources loaded — no isolation** |
| TB3 Agent → host FS / env | build_settings.py:25-30,99-113 | agent tool calls | sandbox applies to Bash; Read/Write tools governed by permission_mode `acceptEdits` + allowed_tools (Read/Write auto-approved) |
| TB4 Results dir → reports repo (push) | publish.py:214-391 | LLM-written files | none (copytree follows symlinks; no size/type filter) |
| TB5 Results README → LLM extractor → GitHub issue | issues_extract.py:201-294 → issues_render.py:104-170 → issues.py:309 | README text | html.escape + `\ \` [ ]` escape on 11 fields; title/VULN_ID/RESULTS_DIR unescaped; `@mention`, `#ref`, `\|`/newline in table cells unescaped |
| TB6 GitHub issues → dedup LLM | issues_dedup.py:137-338 | open issue bodies | nonce envelope, token budget |
| TB7 GitHub issue/comments → verify agent | verify.py:483-619 → verify_extract.py:243-330 → verify_runner.py:240+ | issue body/edits/comments | marker regex, UNTRUSTED fence + marker neutralization, boundary neutralization for preflight |
| TB8 Comments → additional-repo clone | verify.py:974-1033 | LLM repo_hint | host allowlist, alias map, token path prefixes, sanitized subdir |
| TB9 LLM disposition → GitHub comment/reopen | verify_post.py:107-221 | issue_comment/verdict | JSON schema; banner; no content sanitization |
| TB10 Verify CLI host → API with token | verify.py:188-197 | issue URL host | none vs config host |
| TB11 Harness → `claude -p` w/ Bash | harness scan.py:206-224 | untrusted repo | none (Bash + acceptEdits, prompt-only readonly) |
| TB12 Harness JSON/REPO_LIST → git argv | harness clone.py:10-138 | commit hash / URL | none for commit; REPO_LIST owner/repo regex (batch/run.py:40-64) |
| TB13 Issue body URL → git clone (fix) | prompts/parse_issues.md:341-420 | Full report URL | `github.*` host glob only |
| TB14 Results → scratch/audit files | audit.py:327-346; manifest.py; verify.py:751-764 | paths | 0o600 perms; containment check |

---

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| Config loader | config/env | vulnhunter-agent/agent/config.py, config.example.toml |
| Token providers | auth (outbound) | auth.py, token_client.py |
| SDK settings/sandbox | agent runtime config | build_settings.py |
| URL helpers / redaction | token injection, log redaction | _url.py |
| GitHub URL helpers | owner/repo parse, api base | _github.py (**note: parse_owner_repo feeds FS paths in publish/download — app-specific sink for SG-2**) |
| LLM one-shot wrapper | tool-less model calls | _llm.py, _transient.py |
| Stream/log helpers | event logging | _stream_events.py |
| Audit writer | JSONL audit | audit.py, audit_extract.py, manifest.py |
| TLS resolve | httpx verify | auth.py (`resolve_verify`) |
| Harness config | paths/constants | harness/local_harness/config.py |
| vulnhunter-fix bootstrap | venv re-exec | vulnhunter-fix/scripts/_skill_bootstrap.py |

---

## Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Reach |
|---|---|---|---|---|---|
| SG-1 Scan session & clone | #1-9, #14, #17-26, #66, D1-D3, AB1, G5, G11 | `python -m agent --mode=scan` (clone + SDK session) | agent/__main__.py, runner.py, clone.py, build_settings.py (sandbox/env), skill_version.py, vulnhunter/app.py | config, _url, auth, token_client, _stream_events, audit | PRODUCTION |
| SG-2 Publish & report download | #1, #27, #35, (#24) | publish stage (`--publish`), `--no-scan --issues` download, verify `download_named_report` | agent/publish.py, issues_remote_report.py, _github.py, manifest.py | config, _url, token_client | PRODUCTION |
| SG-3 Issues stage | #8, #15, #16, #28-34, D4, D6, G10 | issues extract → dedup → render → POST; clean-scan receipt; audit findings stream | agent/issues.py, issues_extract.py, issues_render.py, issues_dedup.py, issues_fetch.py, repo_properties.py, audit_extract.py, templates/issue_body.md, templates/clean_scan_body.md, templates/clean_scan_comment.md | _llm, config, token_client, audit, _github | PRODUCTION |
| SG-4 Verify mode | #10-13, #36-45, AB2, G2, G6, G9 | `python -m agent --mode=verify` | agent/verify.py, _github_verify.py, verify_extract.py, _body_reconstruct.py, verify_refs.py, verify_resolve.py, verify_runner.py, verify_post.py, verify_disposition.schema.json, clone.py (clone_at_commit/shallow_clone), issues_remote_report.py (download_named_report) | _llm, config, token_client, audit, build_settings | PRODUCTION |
| SG-5 Local harness + installers | #46-53, #65, K25-K30, K42 | `batch/run.py scan/status/collect`, `benchmark/run.py`, `analyze_misses.py`, judge, install.sh/uninstall.sh/.cmd | harness/local_harness/scan.py, clone.py, batch/run.py, batch/utils.py, benchmark/run.py, judge.py, analyze_misses.py, tally.py, finding_history.py, install.sh, uninstall.sh, install.cmd, uninstall.cmd | harness config | PRODUCTION (operator tooling; shipped in repo, no env gate) |
| SG-6a vulnhunter-fix intake/clone/worktree | #54-61, G3, G7, K31-K36, K43 | skill fork mode, in-place mode (parse_issues.md Bash), worktree setup | vulnhunter-fix/scripts/clone_repo.sh, check_repo_access.sh, detect_mode.sh, setup_worktree.sh, worktree-reset.py, preflight.py, issue_intake.py, parse_results.py, prompts/parse_issues.md, prompts/parse.md, prompts/deliver.md, collaborators.json, config.json | _skill_bootstrap | PRODUCTION |
| SG-6b vulnhunter-fix gates/graph/delivery | #62-64, D5, K37-K41 | run-gates.py + gate scripts, graph build/query/fallback, delivery rendering, validators | scripts/run-gates.py, check-scope.py, check-committed-test-naming.py, check-severity-mask.py, check-body-completeness.py, check-idempotency.py, anti-merge-check.py, validate-*.py, pr-body-check.py, validate_pr_body.py, build_graph.py, sweep-root-causes.py, cluster_score.py, compute-completeness-tier.py, crypto-trust-chain-checkers.py, language-detect.py, heading-sync-lint.py, prompt-lint.py, safe-phrase-sync-lint.py, worker-preamble-sync-lint.py, parse-tier-judgment.py, vulnhunter_fix/delivery.py, vulnhunter_fix/graph/{build,query,fallback,schema,config}.py | _skill_bootstrap | PRODUCTION |

Pathology check: SG-6b has >15 files but most are small pure validators with few inputs (<20 inputs) — keep
as one partition, mark **SEQUENTIAL-FALLBACK** for file-by-file traversal. No undersized partitions
(SG-2 has 4 files, shared URL-parse sink). No DEV-ONLY gating found: grep for env gates
(`NODE_ENV`, `if env ==`, `DEBUG`) found none controlling entry points; all partitions PRODUCTION.

**Partition coverage check (per app)**:
| App | Partition | Result |
|---|---|---|
| A0 vulnhunter/app.py stub | SG-1 | PASS |
| A1 scan mode | SG-1 | PASS |
| A2 publish/download | SG-2 | PASS |
| A3 issues stage | SG-3 | PASS |
| A4 verify mode | SG-4 | PASS |
| A5 harness | SG-5 | PASS |
| A6 vulnhunter-fix | SG-6a, SG-6b | PASS |
| A7 installers | SG-5 | PASS |

## Priority Candidates for Phase 2 (pessimistic, unverified)

1. **SG-1 / AB1** — runner.py:700 `setting_sources` includes `"project","local"` with `cwd=<untrusted clone>`: a scanned repo's `.claude/settings.json` hooks / env (e.g. `ANTHROPIC_BASE_URL`) / permissions / `.mcp.json` / skills could execute code or exfiltrate operator Anthropic & GitHub credentials (CWE-94 / CWE-829). Same in verify_runner.py:278 (cwd=run_dir, lower exposure) and harness scan.py:206 (claude CLI default sources + Bash).
2. **SG-1 / TB3** — prompt injection in repo content → Read tool (auto-approved, not sandboxed) reads host secrets (config.toml tokens, broker files, `/proc/self/environ`, `~/.aws`) → Write into results README → published (SG-2) and posted to issues (SG-3) (CWE-200/1427).
3. **SG-2 / K10** — publish.py:343 `copytree` follows symlinks in results dir → host file disclosure into reports repo; publish.py:327-341 URL-derived `..` owner/name path components (CWE-59/22).
4. **SG-4 / G9** — verify host from issue URL receives `scan_token` bearer and is cloned with token (CWE-522/918).
5. **SG-3 / K14** — unsanitized `VULN_ID` inside `<!-- -->` marker, `render_title`, sequential placeholder substitution, unescaped `@mentions`/table-breaking newlines (CWE-74/79/116); LLM-extractor / dedup prompt injection can suppress findings or produce false clean-scan receipt (CWE-1427 integrity).
6. **SG-1 / K6** — clone dir keyed by repo basename only; non-`--re-clone` run reuses another owner's clone (CWE-706 cross-target confusion).
7. **SG-5 / K28/K30/K26** — harness commit hash unvalidated into `git fetch`/`checkout` argv (CWE-88); collect_results copytree follows symlinked `*_VULNHUNT_RESULTS_*` entries (CWE-59); diagnostic `Bash(find:*)` allows `-exec`; harness scan runs Bash with acceptEdits against untrusted repo.
8. **SG-6a / G3, G7, K36** — `github.*` host glob, results_dir `[^\s<>]+`, REPORT_PATH `..`; clone_repo.sh basename `..`, unquoted `$FORK_TARGET`, JSON echo injection; detect_mode key=value injection.
