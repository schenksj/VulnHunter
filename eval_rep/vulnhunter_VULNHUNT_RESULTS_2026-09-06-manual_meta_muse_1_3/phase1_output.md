# Phase 1: Reconnaissance — Attack Surface Report

**Audit target**: `/Users/schenksj/tmp/x/vulnhunter` (branch eval/model-bakeoff-reports [9234a8e], https://github.com/capitalone/vulnhunter), read-only mode.
**Scope note**: production code = `vulnhunter-agent/agent/*.py` (33 files), `vulnhunter-agent/vulnhunter/app.py`, `harness/local_harness/**/*.py` (13 files, non-test). Excluded: `*/.venv/*`, `*/site-packages/*`, `*/tests/*`, `*/testenv/*`, `.vulnhunter-fix/worktrees/*`, `*.lock`, results dirs. No prod JS/TS/Go/Java — Python only. No mock/prod build-swap pattern found (no `cp`/`rsync` build staging into a build output dir; `shutil.copytree` used only for publish/results staging).
**Date**: 2026-09-06

**Languages**: Python (3.12, `tomllib`, `argparse`, `asyncio`, `httpx`, `claude_agent_sdk`, `tenacity`)
**Frameworks**: argparse CLI; httpx REST/GraphQL clients; Claude Agent SDK subprocess sessions; TOML config + `VULNHUNT_*` env overlay; file-based token broker; git CLI via subprocess

**Input Inventory**: 28 inputs across 10 entry points (see table). Trust levels: operator-local CLI/config for direct invocation; GitHub issue bodies/comments/edits/events and published-report contents are attacker-influenceable (anyone who can open/edit/comment on an issue in scope); LLM JSON outputs are untrusted model output.

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional (repo URL) | `vulnhunter-agent/agent/__main__.py:110` (`targets`) | `repo_url` | `--mode=scan` | operator-local |
| 2 | CLI positional (issue URLs) | `vulnhunter-agent/agent/__main__.py:110` (`targets`) | `issue_urls` | `--mode=verify` | operator-local |
| 3 | CLI flags (scan toggles) | `vulnhunter-agent/agent/__main__.py:128-247` | `scan/publish/issues/read_only/enable_bash/…` | `--mode=scan` | operator-local |
| 4 | CLI flags (verify) | `vulnhunter-agent/agent/__main__.py:252-272` | `commit/scratch_dir/no_post/no_reopen` | `--mode=verify` | operator-local |
| 5 | CLI flags (audit/repo-props) | `vulnhunter-agent/agent/__main__.py:296-373` | `audit_*/app_id/audit_actor/repo_property` | scan+verify | operator-local |
| 6 | Env var config overlay | `vulnhunter-agent/agent/config.py:358,376-409` | `VULNHUNT_<SECTION>_<KEY>`, `VULNHUNT_AGENT_CONFIG`, `ANTHROPIC_API_KEY` | process start | operator-local |
| 7 | TOML config file | `vulnhunter-agent/agent/config.py:332-355,412-422` | `config.toml` all sections | process start | operator-local |
| 8 | Harness CLI args | `harness/local_harness/batch/run.py:194-210`, `benchmark/run.py:348-365`, `benchmark/analyze_misses.py:355-360` | `--repos/--findings/--re-clone/--readonly/…` | harness entry | operator-local |
| 9 | Batch repo-list file | `harness/local_harness/config.py:39`, `batch/utils.py:25` | `REPO_LIST.txt` lines → `url` | `batch run scan` | operator-local |
| 10 | Benchmark ground-truth JSON | `harness/local_harness/benchmark/run.py:56-59`, `analyze_misses.py:448-450` | `json.load(f)` findings/state | `benchmark run` | operator-local |
| 11 | Scan JSONL log tail | `harness/local_harness/scan.py:44,117-175,247` | `event` (`api_error_status`, `modelUsage`, `total_cost_usd`) | scan resume/retry/cost | operator-local (tool-generated) |
| 12 | GitHub issue body (markers) | `vulnhunter-agent/agent/verify_extract.py:77-95`, `verify.py:9-14` | `vulnfix-key / vulnhunt-finding-id / vulnhunt-results-dir` | `--mode=verify` preflight | untrusted (issue author/editor) |
| 13 | GitHub issue comments | `vulnhunter-agent/agent/_github_verify.py:268-332`, `verify.py:9-14` | `comments[].body` → narrative/`comments.md` | `--mode=verify` | untrusted (commenter) |
| 14 | GitHub userContentEdits diffs | `vulnhunter-agent/agent/_github_verify.py:403-478`, `verify.py:9-14` | `diff` (before→after) → `reconstruct_original` | `--mode=verify` | untrusted (editor) |
| 15 | GitHub issue events | `vulnhunter-agent/agent/_github_verify.py:333-383` | `event/commit_id/actor` → narrative | `--mode=verify` | untrusted |
| 16 | Verify `repo_hint` strings | `vulnhunter-agent/agent/verify_refs.py:53` (LLM JSON), `verify_resolve.py:63-100` | `hint` → clone URL | `--mode=verify` preflight | untrusted (derived from #13-15 via LLM) |
| 17 | Published report contents | `vulnhunter-agent/agent/issues_remote_report.py:81-283` (sparse checkout), `verify_resolve.py:201-255` | report README/poc/`exploit_tests/` | `--no-scan` issues path, verify staging | untrusted (report author / issue markers point at it) |
| 18 | Scan README findings text | `vulnhunter-agent/agent/issues_extract.py:1-9` (Haiku extraction) | `Finding.*` fields → issue title/body | issues stage | untrusted (scan-model output) |
| 19 | Dedup-pool issue bodies | `vulnhunter-agent/agent/issues_fetch.py:55-66`, `issues_dedup.py:40,50-54` | `OpenIssue.body` (truncated 4k) → LLM dedup | issues stage | untrusted |
| 20 | LLM JSON outputs | `vulnhunter-agent/agent/_llm.py:284-306,450`, `verify_refs.py:53` | `json.loads(block)`, cross-repo refs | issues/verify LLM calls | untrusted (model output) |
| 21 | GitHub repo-properties values | `vulnhunter-agent/agent/repo_properties.py:1-25`, `__main__.py:727-752` | custom-property values → findings stream | scan/verify preflight | internal (operator GitHub org config) |
| 22 | Git remote metadata | `vulnhunter-agent/agent/runner.py:256-300`, `clone.py` | `origin` URL, `HEAD` SHA, branch | clone/scan/publish | internal (local git state) |
| 23 | Broker token files | `vulnhunter-agent/agent/token_client.py:55-64,96-100` | `{scan,reports}.json → token` | every GitHub call (broker mode) | privileged (operator broker daemon) |
| 24 | OAuth token endpoint response | `vulnhunter-agent/agent/auth.py:115-148` | `access_token / expires_in` | token refresh | internal (operator IdP) |
| 25 | Cloned target-repo tree | `vulnhunter-agent/agent/clone.py:56-167`, `verify_resolve.py:162-198` | entire checkout → scan/verify SDK `cwd` | scan + verify | untrusted (scanned repo may be third-party) |
| 26 | Additional-repo checkouts | `vulnhunter-agent/agent/verify_resolve.py:125-159` | resolved hint checkouts | `--mode=verify` preflight | untrusted (hint-selected) |
| 27 | no-input endpoint: `/installation/repositories` preflight | `vulnhunter-agent/agent/__main__.py:523-590` | N/A (GET, no params) | process start (tokened stages) | N/A — auth smoke test only |
| 28 | no-input endpoint: benchmark judge prompt files | `harness/local_harness/benchmark/analyze_misses.py:230-281` | prompt files + `benchmark_scan.log` → judge subprocess | `analyze-misses` | operator-local |

Completeness check: every entry point has ≥1 input. No HTTP server/gRPC/queue/WebSocket/file-watch/cron surface — this is a CLI + SDK orchestrator; network ingress is GitHub API responses and cloned content.

Sibling input rule: `parse_issue_url` accepts `issues|pull|pulls` aliases (`_github_verify.py:169`) — same shape, separate inputs per issue URL; each `--repo-property NAME=VALUE` is a separate input row collapsed into #5.

## Step 1a: Sink Inventory

Production sinks (test/spec excluded). No SQL/template/localStorage sinks — no DB, no HTML serving.

| # | Sink class | Location | Call |
|---|---|---|---|
| S1 | Process spawn (git) | `agent/clone.py:118,148,224,250,275` | `subprocess.run([git, clone/fetch/checkout/remote …])` |
| S2 | Process spawn (git) | `agent/publish.py:170,298` | `subprocess.run([git, …])` (+ `_run` wrapper :149) |
| S3 | Process spawn (git) | `agent/runner.py:375`, `__main__.py:412`, `issues_remote_report.py:69`, `harness/*/clone.py`, `scan.py:206`, `benchmark/judge.py:92`, `analyze_misses.py:278` | `subprocess.run` / `Popen(["claude", …])` |
| S4 | HTTP request (GitHub REST/GraphQL, OAuth token endpoint) | `agent/publish.py:91,102,122,135`, `__main__.py:577`, `issues_fetch.py:85`, `auth.py:118`, `_github_verify.py:208,460-478`, `repo_properties.py:137`, `issues.py` (POST issues) | `httpx.Client.get/post/request`, `AsyncClient`, `BrokerTokenAuth` |
| S5 | URL string interpolation into git/HTTP args | `agent/runner.py:303-328` (`_normalize_repo_url`, SSH→HTTPS rewrite, userinfo strip), `publish.py:253` (`inject_token`), `issues.py:1063-1088` (`_build_report_url` → blob URL) | URL building — SSRF/token-scope relevant, not classic injection |
| S6 | Filesystem write (results/publish/audit/comments) | `agent/runner.py:618`, `publish.py:343` (`copytree`), `verify_resolve.py:252`, `audit.py:339` (`os.open 0o600`), `verify_extract.py:339`, `manifest.py`, `harness/config.py:47-67` (`atomic_write_json`), `benchmark/{tally,analyze_misses}.py` | `mkdir/copytree/rmtree/open/write_text` |
| S7 | Filesystem read of untrusted trees | `agent/issues_extract.py` (README parse), `verify_runner.py:196,206` (`json.loads(path.read_text())`), `_find_results_dir` mtime pick (`runner.py:228`) | read scan-report / verdict JSON |
| S8 | LLM prompt construction with untrusted content | `agent/_llm.py:269-283`, `issues_dedup.py`, `verify_refs.py:53`, `verify_runner.py:130` | prompt→`ClaudeSDKClient.query` (prompt-injection surface, mitigated by BEGIN/END UNTRUSTED + `_neutralize_markers`) |
| S9 | Markdown→GitHub-issue rendering | `agent/issues_render.py:121-170`, `verify_post.py:55` | `render_body`/`_render_verdict_comment` (CWE-79 hardened via `html.escape` + md-escape :104-118) |
| S10 | Shell scripts (operator-invoked) | `vulnhunter-fix/scripts/*.sh`, `install.sh` | `clone_repo.sh` etc. — companion surface, not agent runtime |
| S11 | `os.environ.copy()` + `GIT_TERMINAL_PROMPT=0` | `agent/clone.py:95`, `publish.py:259`, `issues_remote_report.py:67` | env passed to git; `build_settings.py:127-216` env passed to SDK/CLI |

URL-path-concatenation sweep: `publish.py:327-338` builds `rel_path = owner/name/timestamp/sha/results_name` from `parse_owner_repo(source_repo_url)` + `extract_timestamp(...)` — path components derived from operator-supplied URL, used in `git add -- rel_path` and `dest_clone / …` joins (no HTTP-client URL concat; `api_base(host)+"/…"` in `_github.py:24-32` uses fixed path suffixes only). No `http.get(f"{base}{param}")` pattern anywhere.

Completeness cross-check per app/module:
- `agent/` (scan path: `__main__`/`runner`/`clone`/`publish`) — S1-S8 covered.
- `agent/` (issues path: `issues*`/`_llm`) — S4,S8,S9 covered.
- `agent/` (verify path: `verify*`/`_github_verify`/`_body_reconstruct`) — S1,S4,S6,S7,S8 covered.
- `vulnhunter/app.py` — stub (`print("Hello…")`), no sinks. PASS.
- `harness/local_harness` (scan/clone/batch/benchmark) — S3,S6,S7 covered.
- Shared libs (`_url.py`, `auth.py`, `token_client.py`, `config.py`, `audit.py`, `manifest.py`, `build_settings.py`, `_stream_events.py`, `_transient.py`, `skill_version.py`) — S4/S6 only, catalogued below. PASS.

## Step 1c: Indirect Dispatch Detection

- `argparse` subcommand dispatch: `batch/run.py` (`scan|status|collect`), `benchmark/run.py` (`--scan-only/--judge-only/--tally-only`) — static command map, each subcommand enumerated as entry point above. No hidden edges.
- `Agent` tool (SDK subagent fan-out): `runner.py:689-702` (`tools=allowed_tools`), `_llm.py:270-280` (`tools=[]`) — model-driven dispatch inside scan/verify skills; the skill phases (not this repo) define the callees. Flagged for Phase 2: any untrusted content in the SDK `cwd` (cloned repo, #25) is visible to the scan orchestrator — Phase 2 must check skill-level prompt-injection guards.
- `getattr`-heavy rendering/dispatch in `_stream_events.py`, `verify_runner.py:337-426` (`_dispatch_event`), `audit.py:293-317` — attribute reads on SDK message objects, not function-pointer tables. No `handlers[type](…)` / strategy-map / `importlib` / `__import__` dynamic dispatch found.
- `tenacity` retry wrappers (`AsyncRetrying` in `runner.py:890`, `_llm.py:309`) — static retry predicates, no user-controlled callee.
- No actor/message-framework entity-ID/shard-key layer (no actors, no sharded cache). N/A.
- Result: no additional indirect-dispatch entry points beyond the CLI subcommands already inventoried.

## Step 1d: Adjacency Map & Subgraph Partitioning

### 1. Application Call Graph (2-level, sink-annotated)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| `--mode=scan` (clone→scan→publish→issues) | #1,3,5,6,7,22,23,24,25 | `shallow_clone`, `run_vulnhunt`, `publish_results`, `post_issues`, `_preflight_standalone_tokens`, `_resolve_repo_properties` | S1,S2,S3,S4,S5,S6,S7,S8,S9 | `__main__.py`, `clone.py`, `runner.py`, `publish.py`, `issues*.py`, `_url.py`, `auth.py`, `token_client.py`, `build_settings.py`, `_stream_events.py` |
| `--mode=verify` (fetch→clone→preflight→skill→post) | #2,4,5,6,7,12-16,22,23,24,26 | `parse_issue_url`, `get_issue/list_comments/list_events/list_user_content_edits`, `extract_markers`, `build_narrative/write_comments_file`, `clone_target_repo/clone_additional_repo/stage_report`, `extract_cross_repo_references`, `run_verify_session`, `post_disposition` | S1,S3,S4,S6,S7,S8 | `verify.py`, `_github_verify.py`, `_body_reconstruct.py`, `verify_extract.py`, `verify_refs.py`, `verify_resolve.py`, `verify_runner.py`, `verify_post.py`, `clone.py`, `issues_remote_report.py` |
| harness `batch run scan` | #8,9 | `parse_repo_list`, `shallow_clone`(harness), `scan_targets/scan_folder_with_retry`, `collect_results/scan_status` | S3,S6,S7 | `batch/run.py`, `batch/utils.py`, `clone.py`(harness), `scan.py`, `config.py`(harness) |
| harness `benchmark run` | #8,10,11,28 | `clone_at_commit`(harness), `scan_targets`, judge, `tally`, `finding_history` | S3,S6,S7 | `benchmark/run.py`, `judge.py`, `tally.py`, `finding_history.py`, `analyze_misses.py` |

### 2. Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| URL redact/inject | credential hygiene (CWE-532) | `agent/_url.py` |
| GitHub URL/endpoint helpers | owner/repo parse, api_base, timestamp | `agent/_github.py` |
| Token client | broker/standalone token resolution, per-request auth | `agent/token_client.py`, `agent/auth.py` |
| Config loader | TOML+env resolution | `agent/config.py`, `harness/local_harness/config.py` |
| SDK settings builder | sandbox, env, telemetry | `agent/build_settings.py` |
| Stream-event rendering/totals | logging only | `agent/_stream_events.py`, `agent/_transient.py` |
| Audit writer | JSONL append (0o600), redact | `agent/audit.py`, `agent/audit_extract.py`, `agent/manifest.py`, `agent/skill_version.py` |
| Harness JSONL/log tailing | cost/retry signal parsing | `harness/local_harness/scan.py` (`_tail_lines`, `extract_cost_from_log`) |

Exception (app-specific sink, NOT shared infra): `verify_resolve.resolve_repo_hint` + `clone_additional_repo` (attacker-influenced clone-target selection) — belongs to SG-2 file list.

### 3. Subgraph Partition Table

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-1 scan/publish/issues | #1,3,5,6,7,17,18,19,20,21,22,23,24,25,27 | `--mode=scan` full pipeline | `__main__.py` (scan flow), `runner.py`, `clone.py`, `publish.py`, `issues.py`, `issues_extract.py`, `issues_fetch.py`, `issues_dedup.py`, `issues_render.py`, `issues_remote_report.py`, `repo_properties.py`, `_llm.py` | URL/token/config/settings/audit catalog |
| SG-2 verify | #2,4,5,6,7,12,13,14,15,16,20,21,22,23,24,26 | `--mode=verify` full pipeline | `verify.py`, `_github_verify.py`, `_body_reconstruct.py`, `verify_extract.py`, `verify_refs.py`, `verify_resolve.py`, `verify_runner.py`, `verify_post.py`, `clone.py`, `issues_remote_report.py` | URL/token/config/audit catalog |
| SG-3 harness batch+benchmark | #8,9,10,11,28 | `batch run`, `benchmark run`, `analyze-misses` | `harness/local_harness/{scan,clone,batch/run,batch/utils,benchmark/run,benchmark/judge,benchmark/tally,benchmark/analyze_misses,benchmark/finding_history}.py` | harness config |
| SG-4 stub | — | `vulnhunter/app.py` (`print`) | `vulnhunter/app.py`, `vulnhunter/__init__.py` | none |

### 4. Pathological-partition check

SG-1 (15 inputs / 12 files) and SG-2 (16 inputs / 10 files) are under the >20-input/>15-file threshold — no split, no SEQUENTIAL-FALLBACK. No single app function connects SG-1↔SG-2↔SG-3 (SG-1/SG-2 share `clone.py`/`issues_remote_report.py` only as a library with distinct callers; harness `clone.py` is a separate copy). SG-4 (stub, 0 inputs) merged conceptually — no trace needed; noted, not dispatched.

### 5. Production Reachability

All partitions PRODUCTION — no `NODE_ENV`/env-gated route mounting (CLI tool, no dev-only gates; `--no-scan`/`--no-publish` are operator flags, not env gates). No DEV-ONLY skips.

Partition coverage check (per app): `agent/` scan path → SG-1 PASS; `agent/` verify path → SG-2 PASS; `harness/` → SG-3 PASS; `vulnhunter/` stub → SG-4 (no sinks) PASS; shared libs → catalog PASS.

## Step 1e: Authorization & Classification Gate Audit

Grep for `.contains(`/`includes(`/`indexOf(`/`.has(`: no hits in production code (only `in`/`startswith`/`fullmatch` idioms). Allowlist-loading check: `batch/run.py:29-76` validates owner/repo via `_GITHUB_COMPONENT_RE.fullmatch` (anchored, exact) — not a substring gate. `verify_resolve._path_is_authorized` (:63-77) uses equality-or-`prefix + "/"` nesting — exact-segment, not substring. `parse_owner_repo` takes first two path segments — structural, not a match gate. Classification-consistency: owner/repo derived in three places (`_github.py:35`, `batch/run.py:32`, `verify_resolve.py:103-122`) — all use segment splitting, consistent logic. **No CANDIDATE gates.**

## Step 1f: Authentication Path Enumeration

Credential-returning branches: none (no login/session/token-issuing code). Token *consumption* branches: standalone (`scan_token`/`reports_token` literals) vs broker (`{broker_token_dir}/{scan,reports}.json`) in `token_client.py:55-64` — both operator-supplied, no identity accepted from request data. `_preflight_standalone_tokens` (`__main__.py:523-590`) verifies tokens before work. `clone.py` scrubs token from `.git/config` (:145-164). No `bypass`/`skip auth`/`without auth`/`no token` comments in prod code (only docstring prose about token absence handling). **No auth-bypass paths.**

## Step 2: Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=scan` (operator CLI) | NONE (local invocation; no credential check in code) | NONE | NONE |
| `--mode=verify` (operator CLI) | NONE (local invocation) | NONE | NONE |
| harness CLI (`batch`/`benchmark`) | NONE (local invocation) | NONE | NONE |
| GitHub-sourced data consumed by verify/issues (issue bodies #12, comments #13, edits #14, events #15, report contents #17, dedup bodies #19, LLM JSON #20, cloned trees #25-26) | NONE (no code verifies author/collaborator status; `verify_resolve.py:218-232` explicitly documents authorship restriction as the wrapper's job) | NONE (markers in issue bodies are unauthenticated; `stage_report` consumes `results_dir_name` without authenticity binding per cited docstring) | NONE |

- **Attacker profile (per row):** rows 1-3: the local operator (or anyone who can invoke the CLI). Row 4: any party able to author/edit/comment on in-scope GitHub issues, publish attacker-controlled report content, or influence the scanned repo — plus model-output influence for LLM-derived fields.
- **Attacker controls:** rows 1-3: CLI flags, env, config files, repo-list/ground-truth files (#1-11, #21-24, #27-28). Row 4: inputs #12-20, #25-26.
- **Attacker does NOT control:** broker-daemon token files (#23), IdP token responses (#24), operator TOML/env, sandbox allow-lists in `build_settings.py`, git binary path resolution.
- **Existing attacker capabilities (per row):** rows 1-3 (all-NONE): "can reach the endpoint" — i.e., can invoke the tool with chosen args; no pre-authorized repo/data operations derived from missing auth. Row 4 (all-NONE): can submit issue/comment/edit content and publish/clone-target content reachable by the operator's tokens; downstream effects (posted issues, verify verdicts) are the operations under evaluation in Phase 2 (CWE-345/441/918/79/532 candidates), not baseline capabilities.

## Step 3: Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI/env/config → agent | `__main__.py`, `config.py:376-409` | operator flags, env, TOML | type/range checks; `--enable-bash`↔`--no-read-only` pairing; Bash stripped from allow-list unless flag pair present (`runner.py:641-654`) |
| GitHub API → verify/issues | `_github_verify.py`, `issues_fetch.py`, `verify_resolve.stage_report` | issue bodies/comments/edits/events, report checkouts | marker regexes + `..`/`/`/`\` rejection (`verify_extract.py:83-95`); BEGIN/END UNTRUSTED + `_neutralize_markers`; `html.escape`+md-escape in `issues_render.py:104-118`; SSRF allow-list (`verify_resolve.py:89-99`); token path-prefix scoping (`_url.py:80-126`) |
| Cloned repo → scan SDK | `clone.py` → `runner.py:694` (`cwd=clone_dir`) | full third-party tree (#25) | sandbox deny-read `/app /etc /proc /root /home /var /sys /run`, allow-read `.` only (`build_settings.py:27-30`); network allow-list = inference host only |
| Scan output → GitHub issues | `issues_extract.py` → `issues_render.py` → `issues.py` POST | model-generated finding text (#18) | filesystem-enumerated poc paths (not LLM); sanitizer (#S9); vulnfix-key idempotency |
| Tokens → logs/audit | `_url.py::redact` (4 passes), `publish.py:179-184`, `clone.py:145-164` (scrub) | any string reaching logs | pattern-based; novel secret formats pass through (self-documented residual risk, `_url.py:45-47`) |
| Harness files → shell/git | `batch/run.py:32-76` (URL validation), `harness/clone.py` | repo-list URLs | scheme/host allow-list + anchored component regex; harness `clone.py` lacks the agent's `--` separator/`_reject_option_like` hardening (flag for Phase 2) |

## Step 4: Build-Time Code Swapping

No build system copies prod/mock variants into a build output dir. `install.sh` installs the skill; `shutil.copytree` uses are results/publish staging with preserved names. Analysis targets source files directly. No prod/mock ambiguity.
