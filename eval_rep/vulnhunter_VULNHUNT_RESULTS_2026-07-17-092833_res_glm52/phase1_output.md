# Phase 1: Reconnaissance — Attack Surface Report

**Codebase audited**: the vulnhunter repository itself (skill source, harness, agents, fix
scripts). Repository root: `/Users/schenksj/tmp/x/vulnhunter`.

**Languages**: Python (production), Bash (install/scripts), Markdown (skill phases/prompts),
JSON (schemas/config). No JS/TS/Go/Java/Rust.
**Frameworks/Libraries**: `httpx` (GitHub REST/GraphQL + OAuth), `claude_agent_sdk` (Claude
Code SDK — drives LLM scan/verify sessions), `tenacity` (retry), `jsonschema`,
`graphifyy` (AST extraction), `tomllib` (config), argparse. Subprocess `git`/`gh`/`claude`
CLIs. No web framework, no DB, no SQL.

**Structural overview**: four production app groups, all CLI-driven (no network listeners):
1. **vulnhunter-agent** (`vulnhunter-agent/agent/*.py`, `vulnhunter-agent/vulnhunter/app.py`) —
   `python -m agent --mode=scan|verify`. Clones GitHub repos, runs /vulnhunt via the SDK,
   publishes results, posts GitHub issues, and reacts to closed issues with /vulnhunt-fix-verify.
2. **harness** (`harness/local_harness/**/*.py`) — benchmark + batch scan harness. Clones
   known-vulnerable repos at pinned commits, runs `claude` scans in parallel, LLM-judges results.
3. **vulnhunter-fix** (`vulnhunter-fix/scripts/*.py`, `vulnhunter-fix/vulnhunter_fix/**/*.py`) —
   in-place/fork fix pipeline scripts (graph build, gates, sweep, validation, worktree reset,
   issue intake) invoked by the fix skill prompts.
4. **shell scripts** (`install.sh`, `uninstall.sh`, `vulnhunter-fix/scripts/*.sh`) — install,
   clone/fork, mode-detect, worktree setup.

**Sink enumeration pre-pass** (file:line; production only, tests excluded):

| Sink class | Locations |
|---|---|
| subprocess argv (git/gh/claude) | `agent/clone.py:118,148,224,250,275`; `agent/__main__.py:412`; `agent/runner.py:375`; `agent/issues_remote_report.py:69`; `agent/publish.py:170,298`; `harness/local_harness/clone.py:31,65,69,74,95,103,136`; `harness/local_harness/scan.py:206`; `harness/local_harness/benchmark/judge.py:92`; `harness/local_harness/benchmark/analyze_misses.py:262`; `vulnhunter-fix/scripts/preflight.py:71,90,105,154,189`; `vulnhunter-fix/scripts/worktree-reset.py:41,107,117`; `vulnhunter-fix/scripts/check-scope.py:55`; `vulnhunter-fix/scripts/check-committed-test-naming.py:55`; `vulnhunter-fix/scripts/pr-body-check.py:53`; `vulnhunter-fix/scripts/run-gates.py:237`; `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127`; `vulnhunter-fix/scripts/clone_repo.sh:44,96,108` |
| file path from external data (path traversal) | `agent/publish.py:327-338,347`; `harness/local_harness/clone.py:23-25`; `harness/local_harness/batch/run.py:27-32,54`; `harness/local_harness/batch/utils.py:68-73`; `vulnhunter-fix/scripts/validate-verification.py:100`; `vulnhunter-fix/scripts/issue_intake.py:82`; `vulnhunter-fix/scripts/sweep-root-causes.py:146`; `vulnhunter-fix/scripts/build_graph.py:173` |
| httpx URL concat from owner/name (SSRF/path) | `agent/publish.py:91,102,119,128,135`; `agent/issues.py:241,256,268,281,336,382,423`; `agent/issues_fetch.py:92`; `agent/repo_properties.py:129`; `agent/_github_verify.py:246,285,348,460,553,578`; `agent/__main__.py:577`; `agent/issues.py:1063,1088` |
| git clone URL → subprocess | `agent/clone.py:119`; `agent/issues_remote_report.py:113,128,217,233`; `agent/publish.py:289,298`; `harness/local_harness/clone.py:96,137`; `vulnhunter-fix/scripts/clone_repo.sh:96,108` |
| json deserialization (attacker data) | `agent/issues_fetch.py:100`; `agent/_github_verify.py:253,298,360,482`; `agent/repo_properties.py:182`; `agent/auth.py:103`; `agent/token_client.py:106`; `agent/_llm.py:450`; `agent/verify_runner.py:196,206`; `harness/* JSON loads`; `vulnhunter-fix/scripts/*.py json.loads` (build_graph:145, run-gates:224, sweep:116, validators, parse-tier-judgment:96) |
| ReDoS (external regex over external text) | `vulnhunter-fix/scripts/sweep-root-causes.py:254`; `agent/_llm.py:218` (LLM-output fence regex); `harness/local_harness/benchmark/analyze_misses.py:142-195` |
| prompt-injection surface (external text → LLM prompt) | `agent/issues_extract.py:200-206`; `agent/verify_refs.py:132-139`; `agent/verify_extract.py:299`; `harness/local_harness/benchmark/judge.py:69-86`; `harness/local_harness/benchmark/analyze_misses.py:233-252` |
| rm -rf / shutil.rmtree from path | `agent/clone.py:88,126`; `agent/publish.py:341,391`; `install.sh:55,118`; `uninstall.sh:21,25`; `harness/local_harness/scan.py:88,108,130`; `vulnhunter-fix/scripts/worktree-reset.py:107` |

**Completeness cross-check**: every app group has ≥1 sink entry above. vulnhunter-agent
(SSRF/subprocess/path), harness (subprocess/path/rmtree), vulnhunter-fix (subprocess/path/json/ReDoS),
shell (subprocess/rmtree). No app with zero sinks.

**URL-path-concatenation sweep**: all GitHub API calls in vulnhunter-agent build paths via
`f"{api}/repos/{owner}/{name}/..."` where `owner`/`name` come from `parse_owner_repo` of a
repo/issue URL. `httpx` does not normalize `..`; a URL like `https://github.com/../x` yields
`owner=".."`. Same pattern in `repo_properties.py`, `issues_fetch.py`, `_github_verify.py`.
`clone_repo.sh:27` and harness `clone.py:19` derive repo names from URL segments without
sanitization.

---

## Step 1b: Input Inventory

Trust levels: **local** = operator CLI/env/config (the invoking party); **external-issue** =
GitHub issue body/comment/label/edit-diff/PR-body (user-editable on GitHub, reachable by any
account that can comment on the target repo); **external-repo** = contents of a scanned/cloned
repo (attacker-controllable if the repo is public/attacker-owned); **external-report** =
published-results README/findings JSON (controllable by anyone with write access to the publish
destination repo); **internal** = files this tool wrote and re-reads (state.json, graph cache,
scan logs) — tamperable on disk by a local attacker.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 1 | CLI positional (repo URL) | `agent/__main__.py:110` (`targets`) | `repo_url` | `--mode=scan` | local |
| 2 | CLI positional (issue URLs) | `agent/__main__.py:110` (`targets`) | `issue_urls` | `--mode=verify` | local |
| 3 | CLI flag | `agent/__main__.py:123,131,142,196,…` | `--config/--model/--clone-dir/--commit/--scan-id/...` | both modes | local |
| 4 | CLI flag `--repo-property NAME=VALUE` | `agent/__main__.py:363` | `repo_property` | scan+verify | local |
| 5 | CLI flag `--enable-bash`/`--no-read-only` | `agent/__main__.py:237,219` | `enable_bash`,`read_only` | scan | local |
| 6 | env vars `VULNHUNT_*` + TOML | `agent/config.py:324,371,…` | tokens, model, paths, aliases | both modes | local |
| 7 | env `ANTHROPIC_API_KEY` | `agent/config.py:426` | `api_key` | both | local |
| 8 | broker token files `scan.json`/`reports.json` | `agent/token_client.py:97,106` | `token` | both | local (parent process) |
| 9 | GitHub issue body (REST) | `agent/_github_verify.py:259` | `issue.body` | verify | external-issue |
| 10 | GitHub issue title/state/html_url | `agent/_github_verify.py:258,261` | `title`,`state`,`html_url` | verify | external-issue |
| 11 | GitHub comments (paginated) | `agent/_github_verify.py:299` | `body` (per comment) | verify | external-issue |
| 12 | GitHub issue events | `agent/_github_verify.py:360` | `event`,`actor`,`commit_id` | verify | external-issue |
| 13 | GraphQL userContentEdits diff | `agent/_github_verify.py:505` | `diff` (body snapshots) | verify | external-issue |
| 14 | issue-body markers (vulnfix-key/finding-id/results-dir) | `agent/verify_extract.py:117-145` | `results_dir`,`finding_id` | verify | external-issue |
| 15 | developer comment `repo_hint` (via Haiku) | `agent/verify_refs.py:182` → `agent/verify.py:998` | `hint` | verify | external-issue |
| 16 | GitHub open-issue bodies/labels (dedup pool) | `agent/issues_fetch.py:170-183` | `OpenIssue.body/title/labels` | scan issues stage | external-issue |
| 17 | GitHub custom-property values | `agent/repo_properties.py:182,219` | `RepoProperties.values` | scan+verify | external-issue |
| 18 | published report README/findings JSON | `agent/issues_extract.py:198`; `agent/issues_remote_report.py:152` | `content`,`newest` | scan issues + --no-scan download | external-report |
| 19 | downloaded report dir name (`results_dir_name`) | `agent/verify_resolve.py:236` | `results_dir_name` | verify | external-issue (marker) |
| 20 | cloned repo contents (scanned target) | `agent/runner.py` (SDK cwd=clone_dir) | repo tree | scan | external-repo |
| 21 | GitHub API JSON (owner type/login/html_url) | `agent/publish.py:108,123`; `agent/issues.py:339` | `owner_type`,`login`,`html_url` | scan publish+issues | external-issue |
| 22 | Link-header `rel="next"` URL | `agent/_github_verify.py:394` | `next_url` | verify pagination | external-issue |
| 23 | harness: benchmark ground-truth `source_code` URL | `harness/local_harness/benchmark/run.py:61` | `_repo_url`,`_repo_name`,`_commit_hash` | `benchmark.run` | local-data (tamperable) |
| 24 | harness: `REPO_LIST.txt` URLs | `harness/local_harness/batch/run.py:37` | `urls` | `batch.run scan` | local-data |
| 25 | harness: `state.json` (`results_dir`,`clone_dir`) | `harness/local_harness/benchmark/run.py:100`; `analyze_misses.py:369` | state fields | benchmark resume/analyze | internal (tamperable) |
| 26 | harness: scan log JSONL | `harness/local_harness/scan.py:128,154` | `event` | scan/judge | internal (repo-influenced) |
| 27 | harness: cloned repo tree (scan target) | `harness/local_harness/scan.py:56,81,104` | `entry` (listdir) | scan/batch | external-repo |
| 28 | harness: `--state-file` override | `harness/local_harness/benchmark/analyze_misses.py:362` | `state_file` | analyze-misses | local |
| 29 | vulnhunter-fix: PR body (cell text) | `vulnhunter-fix/scripts/validate-verification.py:95` | `file`,`line` | fix verify gate | external-issue (PR) |
| 30 | vulnhunter-fix: PR body (`Closes #N`) | `vulnhunter-fix/scripts/validate_pr_body.py:107` | body | fix gate | external-issue |
| 31 | vulnhunter-fix: issue body markers | `vulnhunter-fix/scripts/issue_intake.py:82` | `results_dir` | in-place fix | external-issue |
| 32 | vulnhunter-fix: `findings.json`/`result.json`/triage sidecar | `vulnhunter-fix/scripts/build_graph.py:145`; `run-gates.py:224`; `sweep-root-causes.py:127,150` | `location`,`sink`,`files_modified`,`vuln_id` | fix phases | external-report |
| 33 | vulnhunter-fix: fix diff (target repo code) | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:91`; `compute-completeness-tier.py:59`; `check-scope.py:57` | diff | fix gates | external-repo |
| 34 | vulnhunter-fix: `--patterns` regex file | `vulnhunter-fix/scripts/sweep-root-causes.py:82` | regex strings | sweep | local (any path) |
| 35 | vulnhunter-fix: graph cache `graph.json` | `vulnhunter-fix/vulnhunter_fix/graph/build.py:89`; `query.py:35` | `GraphDocument` | fix graph phases | internal |
| 36 | shell: `REPO_URL` positional | `vulnhunter-fix/scripts/clone_repo.sh:8`; `check_repo_access.sh:8` | `REPO_URL` | clone_repo.sh | local/external |
| 37 | shell: `--fork-org`/`--fork-prefix` | `vulnhunter-fix/scripts/clone_repo.sh:20-21` | `FORK_ORG`,`FORK_PREFIX` | clone_repo.sh --fork | local |
| 38 | shell: `KEY`/`SLUG`/`BASE_BRANCH` | `vulnhunter-fix/scripts/setup_worktree.sh:26-28` | `KEY`,`SLUG`,`BASE_BRANCH` | setup_worktree.sh | local |
| 39 | shell: `$HOME` env | `install.sh:6`; `uninstall.sh:7` | `HOME` | install/uninstall | local |
| 40 | vulnhunter-fix: repo tree walked by graph build | `vulnhunter-fix/vulnhunter_fix/graph/config.py:118` | `root.rglob` | build_graph | external-repo |

**Sibling/zero-input note**: `agent/vulnhunter/app.py` is a stub (`print("Hello")`) — no inputs,
no sinks. The SDK-driven scan (`agent/runner.py:run_vulnhunt`) and verify (`verify_runner.py`)
sessions themselves are entry points whose primary input is the LLM prompt (built from
`clone_path`/`report`/`comments` — external-repo + external-issue derived). These are captured
in #20/#13.

**Step 1c (indirect dispatch)**: `vulnhunter-fix/scripts/run-gates.py:162-192` `GATE_ROUTING`
dict maps gate names → `{script, build_invocations}`; script paths and callables are hardcoded
(not attacker-influenced). `vulnhunter_fix/graph/build.py:183` `_RELATION_MAP`, `delivery.py:286`
`_CWE_DESCRIPTOR_MAP`, `sweep-root-causes.py:34` `CWE_CLASS_ROUTING` — all fixed dict lookups
with default fallback. No `getattr`/`importlib`/dynamic-plugin dispatch of attacker-named code
anywhere. No actor/message framework dispatch.

---

## Step 1d: Adjacency Map & Subgraph Partitioning

### Application Call Graph (2-level, app-functions only)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| `--mode=scan` (`_amain`→`_run_scan_flow`) | #1,3,4,5,6,8,16,17,18,20,21 | `load_config`, `shallow_clone`, `run_vulnhunt`, `_git_context`, `publish_results`, `ensure_destination_repo`, `extract_findings`, `post_issues`, `fetch_open_issues_with_label`, `download_latest_report`, `fetch_from_github`, `_build_report_url` | git subprocess, httpx (GitHub API), SDK subprocess, json.loads, path join | `__main__.py,clone.py,runner.py,publish.py,_github.py,_url.py,issues.py,issues_fetch.py,issues_extract.py,issues_remote_report.py,repo_properties.py,auth.py,token_client.py,config.py` |
| `--mode=verify` (`_amain_verify`→`verify.run_verify`) | #2,3,4,6,8,9-15,17,19 | `load_config`, `parse_issue_url`, `get_issue`, `list_comments`, `list_events`, `list_user_content_edits`, `reconstruct_original`, `extract_markers`, `clone_target_repo`/`clone_at_commit`, `stage_report`/`download_named_report`, `extract_cross_repo_references`, `resolve_repo_hint`, `clone_additional_repo`, `build_narrative`, `write_comments_file`, `run_verify_session`, `post_disposition` | git subprocess, httpx (REST+GraphQL), SDK subprocess, json.loads, sparse-checkout, path join | `__main__.py,verify.py,_github_verify.py,verify_extract.py,verify_resolve.py,verify_refs.py,verify_runner.py,verify_post.py,_body_reconstruct.py,clone.py,issues_remote_report.py,_llm.py,auth.py,token_client.py` |
| `benchmark.run` / `batch.run scan` | #23,24,27 | `load_all_benchmarks`, `parse_source_url`, `clone_at_commit`, `shallow_clone`, `scan_folder`, `scan_folder_with_retry`, `scan_targets`, `judge_findings_batch`, `collect_results` | git subprocess, `claude` subprocess, json.loads, shutil.copytree/rmtree, path join | `benchmark/run.py,clone.py,scan.py,batch/run.py,batch/utils.py,benchmark/judge.py,benchmark/analyze_misses.py,benchmark/tally.py,benchmark/finding_history.py,config.py` |
| `vulnhunter-fix scripts` (issue_intake, build_graph, run-gates, validate-verification, sweep-root-causes, worktree-reset, check-scope, crypto-trust-chain-checkers, clone_repo.sh) | #29-38,40 | `extract_markers`, `build_or_load`, `GraphQuery.*`, `grep_callers_of`, `_git`, `run-gates GATE_ROUTING`, `_check_citation_exists`, `_load_yaml_flat` | git/gh/claude/grep subprocess, json.loads, regex over repo text, path join, rmtree | `vulnhunter-fix/scripts/*.py,vulnhunter_fix/**/*.py,clone_repo.sh,setup_worktree.sh` |

### Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| config loader | env+TOML → AgentConfig | `agent/config.py` |
| token client | GitHub role tokens (broker/standalone) | `agent/token_client.py` |
| auth providers | Anthropic API-key / OAuth token managers | `agent/auth.py` |
| SDK settings builder | Claude Code settings JSON, sandbox, telemetry env | `agent/build_settings.py` |
| URL helpers | token inject + redact (CWE-532/441) | `agent/_url.py` |
| GitHub URL helpers | api_base, parse_owner_repo, extract_timestamp | `agent/_github.py` |
| LLM client | SDK one-shot JSON calls, transient retry | `agent/_llm.py` |
| stream events | SDK event rendering + totals | `agent/_stream_events.py` |
| transient classifier | 429/5xx typed-first classify | `agent/_transient.py` |
| redaction util | `redact()` (used across agent) | `agent/_url.py` |
| graph schema/query | GraphDocument, GraphQuery | `vulnhunter-fix/vulnhunter_fix/graph/{schema,query,config,build,fallback}.py` |

These are cross-cutting; trace agents may read them for defenses but they do not define trace
scope. `agent/_url.py:inject_token` is shared infra (not an app-specific sink) — it is a
*guard*, not a sink.

### Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-1 (agent scan) | #1,3-8,16-21 | `--mode=scan` | `__main__.py,clone.py,runner.py,publish.py,issues.py,issues_fetch.py,issues_extract.py,issues_remote_report.py,issues_render.py,repo_properties.py,manifest.py` | config,token_client,auth,build_settings,_url,_github,_llm,_stream_events |
| SG-2 (agent verify) | #2-15,17,19 | `--mode=verify` | `__main__.py,verify.py,_github_verify.py,verify_extract.py,verify_resolve.py,verify_refs.py,verify_runner.py,verify_post.py,_body_reconstruct.py,clone.py,issues_remote_report.py` | config,token_client,auth,build_settings,_url,_github,_llm,_stream_events,_transient |
| SG-3 (harness) | #23-28 | `benchmark.run`, `batch.run scan`, `analyze_misses` | `benchmark/run.py,clone.py,scan.py,batch/run.py,batch/utils.py,benchmark/judge.py,benchmark/analyze_misses.py,benchmark/tally.py,benchmark/finding_history.py,config.py` | (none — self-contained) |
| SG-4 (vulnhunter-fix) | #29-38,40 | fix scripts + `clone_repo.sh`/`setup_worktree.sh` | `scripts/issue_intake.py,build_graph.py,run-gates.py,validate-verification.py,sweep-root-causes.py,worktree-reset.py,check-scope.py,check-committed-test-naming.py,check-severity-mask.py,check-body-completeness.py,check-idempotency.py,validate_pr_body.py,validate-*.py,compute-completeness-tier.py,cluster_score.py,parse_results.py,parse-tier-judgment.py,crypto-trust-chain-checkers.py,preflight.py,pr-body-check.py,clone_repo.sh,setup_worktree.sh`, `vulnhunter_fix/{delivery.py,graph/*}` | graph schema/query/config/build/fallback |

No pathological partitions (each ≤20 inputs / ≤15 app files). `clone.py` is shared between SG-1
and SG-2 (same app); not split. No single function collapses all partitions.

### Production Reachability Annotation

All four partitions are **PRODUCTION** — invoked by operators in real runs, not env-gated:
- SG-1/SG-2: `agent/__main__.py:1218` `main()` → `asyncio.run(_amain/_amain_verify)`; no
  `NODE_ENV`-style gate. `--enable-bash`/`--no-read-only` is a deliberate CLI opt-in
  (`__main__.py:1251-1265`) — Bash is otherwise stripped (`runner.py:644`).
- SG-3: `harness/local_harness/benchmark/run.py` and `batch/run.py` `main()` — no gate.
- SG-4: scripts invoked by the fix skill prompts and `preflight.py`; no gate.

`agent/vulnhunter/app.py` is a non-production stub (`if __name__=="__main__"` hello-world) —
excluded; no sinks, no inputs.

**Per-app coverage check**:
- vulnhunter-agent → SG-1 + SG-2 ✓
- harness → SG-3 ✓
- vulnhunter-fix → SG-4 ✓
- shell scripts → SG-4 (clone_repo.sh/setup_worktree.sh) + install/uninstall (no partition —
  pure installers, no runtime attack surface beyond `pip install` of pinned deps) ✓

---

## Step 1e: Authorization & Classification Gate Audit

Grep for `.contains(`/`includes(`/`indexOf(`/`has(` in authz helpers. The codebase has **no
network-facing authz layer** (CLI tools). Findings:

- `agent/_url.py:_path_is_authorized` (`:63-77`) — token-path-prefix membership uses
  `candidate == prefix or candidate.startswith(prefix + "/")` — anchored prefix match, not
  bare substring. Safe (CWE-441 guard).
- `agent/verify_resolve.py:resolve_repo_hint` (`:89-99`) — SSRF host allow-list uses set
  membership `{h.lower() for h in allowed_hosts}` (`host in allowed`) — exact match, not
  substring. Safe.
- `vulnhunter-fix/vulnhunter_fix/graph/config.py:check_backend_isolation` (`:64-70`) —
  exact-match `env.get(name)` over a tuple; not substring. Safe.
- `vulnhunter-fix/scripts/check-severity-mask.py:_matches_safe_phrase` (`:64-85`) — uses
  `.find()` then **range containment** (`p_start <= start and end <= p_end`); properly bounded.
- `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:271,278` — `term.lower() in added`
  substring containment for approved/denied key-source terms; **denied check runs first and
  fail-closes** — bias toward denial. Acceptable.
- `harness/local_harness/scan.py:57,82,105` and `batch/utils.py:56,61,122` —
  `"_VULNHUNT_RESULTS_" in entry` substring tag identifies result dirs for cleanup/copy. This is
  **not** an authz allowlist, but it gates `shutil.rmtree`/`copytree` — a malicious repo can
  plant a dir/symlink matching the tag (see candidates SG-3-C1/C2). Tagged for Phase 2.

No reversed `input.contains(allowlistValue)` or unanchored classification of attacker input into
security-relevant categories found. No tenant/sensitivity-tier classifiers.

## Step 1f: Authentication Path Enumeration

No credential-returning entry points in the audited code (no login/session endpoints — CLI
tools). The agent's GitHub tokens are read from config/broker files (`token_client.py`) and the
Anthropic bearer from `ApiKeyTokenManager`/`OAuthTokenManager` (`auth.py`); these are
**outbound** credentials, not inbound identity. `_preflight_standalone_tokens`
(`__main__.py:523-590`) smoke-tests a token against `GET /installation/repositories` but does
not authenticate an inbound caller.

- `agent/clone.py:is_at_commit` analog in harness (`harness/local_harness/clone.py:36`):
  `result.stdout.strip().startswith(commit_hash[:8])` — 8-hex-prefix comparison, no
  constant-time, no full-hash verify. A crafted/collision-suffixed `commit_hash` can match a
  different commit → harness scans the wrong commit. Local trust; impact = benchmark validity.
  Flagged for Phase 2 (not an auth bypass, an integrity check weakness).
- Grep for `bypass`/`skip auth`/`without auth`/`no token`: only prose in docstrings/comments
  (e.g. `verify_resolve.py` "without an authenticity binding", `stage_report` docstring
  describing the accepted-risk marker-binding gap). No code-level skip-auth branches.

---

## Step 2: Threat Model

This is a CLI tool suite with no inbound network surface. "Reach this entry point" = ability to
invoke the CLI (operator) **or** influence the data the CLI consumes (GitHub issue authors,
scanned-repo authors, publish-destination writers). The three auth fields below are evaluated
against the audited code's own enforcement on the *data inputs*, not the CLI invocation.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| vulnhunter-agent `--mode=scan` (clone+publish+issues) | NONE | NONE | NONE |
| vulnhunter-agent `--mode=verify` (fetch issue→clone→verify→post) | NONE | NONE | NONE |
| harness `benchmark.run` / `batch.run scan` | NONE | NONE | NONE |
| vulnhunter-fix scripts + clone_repo.sh | NONE | NONE | NONE |

- **Attacker profile (per row)**: all three fields NONE → any party that can (a) reach the CLI
  invocation (operator/local), or (b) author/influence the GitHub issues, PRs, scanned repos, or
  published reports the tool consumes. The highest-reachability attacker is an **unauthenticated
  external party who can post issues/PRs on a target GitHub repo** (verify mode reads their
  bodies/comments) or **anyone who controls the contents of a scanned repo** (scan mode feeds
  repo code to the SDK with Bash/Edit tools).
- **Attacker controls**: inputs #9-19 (issue bodies, comments, edit diffs, markers, repo_hint,
  dedup pool, custom properties, published reports), #20/#27/#33/#40 (scanned repo contents &
  fix diffs), #29-32 (PR bodies, findings/result/sidecar JSON). Also #22 (Link-header next URL)
  and #16/#21 (GitHub API JSON fields).
- **Attacker does NOT control**: operator CLI args/flags (#1-8,28,34,37-39), the configured
  GitHub/Anthropic tokens (#6-8), the destination-repo/branch config, the SDK tool allow-list
  policy (stripped by `runner.py:644`), the SSRF host allow-list and token-path-prefix
  allow-lists (operator config), the reference YAML/schema files.
- **Existing attacker capabilities (Gate 3 baseline)**: per the all-NONE constraint, the
  baseline is "can reach/contribute data to the entry point" — nothing more. The operations each
  endpoint performs (cloning, publishing, posting issues, running the LLM with Bash/Edit) are
  subject to CWE-306/639/88/22/918/79/400 evaluation in Phase 2 NAV; missing auth does not
  pre-authorize them. Notable: `--mode=scan` with `--no-read-only --enable-bash` grants the SDK
  `Bash` over an attacker-controllable repo (`runner.py:644-646`); the harness `scan_folder`
  (`scan.py:206-224`) grants `Bash` unconditionally even under `--readonly` (readonly only edits
  the prompt, not the tool list) — these are the highest-impact pre-existing capabilities.

---

## Step 3: Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| GitHub REST/GraphQL → agent | `agent/_github_verify.py:240-585`; `agent/issues_fetch.py:85`; `agent/publish.py:84`; `agent/repo_properties.py:137` | external-issue/API JSON | CWE-400 page/byte caps (`max_comment_pages`, `max_timeline_bytes`, `max_edit_diff_bytes`); response-code checks; `_coerce` shape normalization |
| Issue body → machine markers | `agent/verify_extract.py:109-145` | external-issue | regex-anchored markers; `results_dir` constrained to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_…` + `..`/`/`/`\` rejection; `vulnfix-key`=16-hex; `finding_id`=VULN-NNN |
| Attacker comment → LLM | `agent/verify_extract.py:58-70,243-326`; `agent/verify_refs.py:132-139`; `agent/verify.py:921-971` | external-issue | `BEGIN/END UNTRUSTED` markers; `_neutralize_markers`/`_neutralize_preflight_body` substitute boundary tokens in user content |
| repo_hint → clone URL | `agent/verify_resolve.py:63-100` | external-issue (via Haiku) | SSRF host allow-list (`allowed_hosts` set membership); no URL inference; alias-only fallback |
| additional-repo clone token | `agent/clone.py:80-126` + `agent/_url.py:80-126` | external (attacker-chosen owner/repo) | confused-deputy guard: token injected only on host match AND `_path_is_authorized` prefix match; empty prefix set → no token |
| commit SHA → git argv | `agent/clone.py:205-208,250-276` | external-issue (`--commit`/verify) | `_COMMIT_SHA_RE` hex validation + `_reject_option_like` + `--` separator |
| cloned repo → SDK session | `agent/runner.py:644-702`; `harness/local_harness/scan.py:206` | external-repo | tool allow-list strips Bash by default (agent); harness does NOT strip Bash (gap) |
| published report → findings | `agent/issues_extract.py:198-294` | external-report | README read; Haiku JSON extraction; filesystem PoC enumeration (not LLM-supplied paths) |
| GitHub API → owner/name path | `agent/_github.py:35-56`; `agent/issues.py:294,932`; `agent/publish.py:76,102` | local repo URL (operator) | `parse_owner_repo` takes first 2 path segments; **no `..` rejection** (candidate) |
| harness ground-truth URL → git | `harness/local_harness/clone.py:10-20,41-117` | local-data (tamperable) | **none** — commit_hash unvalidated, no `--` separator, no SHA regex (candidate) |
| harness repo name → path | `harness/local_harness/clone.py:23-25`; `batch/run.py:27-32` | local-data | **none** — `..`/`/` not rejected (candidate) |
| PR body cell → file path | `vulnhunter-fix/scripts/validate-verification.py:95-107` | external-issue (PR) | `CITATION_RE` excludes `:()` only — **`/`/`..` permitted** (candidate) |
| in-place issue marker → path | `vulnhunter-fix/scripts/issue_intake.py:41-42,82` | external-issue | `[^\s<>]+` — **permissive, no traversal rejection** (candidate; contrast with hardened `verify_extract`) |
| LLM/SDK output → disposition | `agent/verify_runner.py:156-234`; `vulnhunter-fix/scripts/validate-*.py` | external (model output) | `jsonschema` Draft202012 validation against repo-root schemas |
| token broker file → bearer | `agent/token_client.py:96-112` | local (parent process) | retry-once on missing/JSON error; `isinstance(str)` check; no cache (request-boundary `BrokerTokenAuth`) |
| TLS verification | `agent/auth.py:37-42` | local config | `resolve_verify` returns `ssl_cert_path` or `True` (system trust); never `False` |

---

## Step 4: Build-Time Code Swapping Detection

No build-time code-swapping pattern detected. No Makefile/bundler `cp`/`rsync`/`ln -s`
populating a build dir from mock-vs-prod variants. `install.sh` copies skill directories from
`$SCRIPT_DIR/<src>` to `$HOME/.claude/skills/<name>` (hardcoded `SKILLS` array of `name:src`
pairs) — the source dirs are the repo's own `vulnhunt/`, `vulnhunt-fix-verify/`,
`vulnhunter-fix/`, `vulnhunter-agent/` (authoritative). No parallel mock/prod structures. The
SDK discovers skills from `~/.claude/skills/<name>/SKILL.md` at runtime (`runner.py:216-225`,
`verify_runner.py:276-279`) — the installed copy is what runs; analysis targets the repo source
(which equals the install source).

---

## Candidate Findings for Phase 2 (prioritized: lowest-trust/external first)

> These are CANDIDATES — Phase 2 traces each to a proven or refuted disposition. Trust denotes
> the highest-reachability attacker who can reach the input.

- **C-1 [external-repo→RCE] harness `scan.py:206-224`**: `claude` subprocess runs with
  `Read Write Edit Bash Agent` + `permission-mode acceptEdits` over cloned repos whose contents
  are attacker-controllable (benchmark known-vulnerable repos, `REPO_LIST.txt` targets).
  `--add-dir` also exposes the parent dir. `--readonly` only edits the *prompt*; it does **not**
  remove Bash from the tool list — so "read-only" scans still hand the model Bash over
  attacker code. Highest-impact candidate (CWE-78/94 via agent). Same shape in
  `analyze_misses.py:262-280` (Bash allowlist + acceptEdits over repo_dir).
- **C-2 [external-repo→RCE] agent `runner.py:644-646`**: scan-mode SDK tool list strips Bash
  unless `--enable-bash` (paired with `--no-read-only`). Well-mitigated by design; verify mode
  is locked to a read-only envelope (`verify_runner.py:75-82`, no Bash). Confirm the CLI-only
  Bash gate cannot be bypassed via config/TOML (`config.py` has no Bash knob — verified).
- **C-3 [external-issue→CWE-22] `vulnhunter-fix/scripts/validate-verification.py:100`**:
  `p = worktree / file` where `file` is captured from a PR-body cell by
  `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")`. `file` permits `/` and `..`; a crafted PR
  cell `(../../etc/passwd:1)` yields an arbitrary-path existence + line-count oracle outside the
  worktree. Trace: who can author the PR body → which gate consumes it.
- **C-4 [external-issue→CWE-22] `vulnhunter-fix/scripts/issue_intake.py:41-42,82`**: `results_dir`
  marker captured as `([^\s<>]+)` — accepts `/`, `..`, `\`. This module only string-compares it
  for homogeneity, but the marker is designed to be joined to a work root downstream by the
  in-place fix phase. Differential: the hardened agent path
  (`agent/verify_extract.py:88-95` `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_…` + `..`/`/`/`\` rejection)
  proves the codebase knows the correct guard. Trace where the in-place flow consumes
  `results_dir` as a path.
- **C-5 [local-data→CWE-88] `harness/local_harness/clone.py:75,104`**: `git fetch --depth=1
  origin <commit_hash>` and `git checkout <commit_hash>` with **no `--` separator and no SHA
  validation**; `commit_hash = parts[-1]` of a ground-truth `source_code` URL
  (`parse_source_url:18`). A tampered ground-truth URL ending in `--upload-pack=…` is git option
  injection. Differential: `agent/clone.py` has `_COMMIT_SHA_RE` + `_reject_option_like` + `--`.
  Also `git clone <repo_url> <target_dir>` (`:96`) and `git clone --depth 1 <url> <target_dir>`
  (`:137`) accept `file://`/`ssh://` and unvalidated URLs with no `--`.
- **C-6 [local-data→CWE-22] `harness/local_harness/clone.py:23-25` + `batch/run.py:27-32,54`**:
  repo name derived from URL segment 4 / `basename` without sanitization; `target_dir =
  os.path.join(CLONE_BASE_DIR, key)` can traverse upward when the name is `..` or contains `/`.
  `shutil.rmtree(target_dir)` (`clone.py:57,91,130`) and `git clone … target_dir` then operate
  outside the base dir.
- **C-7 [external-repo→CWE-200/22] `harness/local_harness/batch/utils.py:68-73`**:
  `shutil.copytree(src, dst)` over `*_VULNHUNT_RESULTS_*` dirs inside cloned repos uses default
  `symlinks=False` → follows symlinks. An attacker-planted symlink in a results dir pointing at
  `/etc/passwd` is copied as a real file into `BATCH_UPLOAD_DIR` → local info disclosure. The
  `_VULNHUNT_RESULTS_` substring tag (`scan.py:57,82,105`) also gates `shutil.rmtree`, so a
  planted dir name can trigger deletion of an attacker-chosen path.
- **C-8 [external-report→CWE-88] `vulnhunter-fix/scripts/run-gates.py:85-88,293`**: spreads
  `result.files_modified` (external result JSON) into `check-scope.py` argv; an entry beginning
  with `-` is re-parsed as a flag by the child argparse (argument injection). Low severity
  (child fails closed on unknown flags) — confirm no child accepts a dangerous flag from
  `files_modified`.
- **C-9 [local→CWE-88] `vulnhunter-fix/scripts/clone_repo.sh:40,44`**: `FORK_TARGET="--org
  $FORK_ORG"` is expanded **unquoted** as `$FORK_TARGET` on `gh repo fork …`. A `--fork-org`
  value starting with `--` or containing whitespace injects extra flags into `gh repo fork`.
  Operator trust. Fix: pass `--org` and `$FORK_ORG` as separate quoted argv elements.
- **C-10 [local→CWE-22/88] `vulnhunter-fix/scripts/check-scope.py:23-25,57` +
  `worktree-reset.py:55-57,107`**: `_looks_like_sha_or_ref`/`_looks_like_ref` only reject
  `startswith("-")`; `check-scope`'s `..` check is logically broken
  (`".." not in value.split("..",1)[0]` inspects only the prefix). Refspecs flow into `git diff`
  /`git reset --hard <baseline> --`. Operator trust; `worktree-reset` has a strong mitigation in
  `_unsafe_worktree_reason` (`:60-86`) refusing non-linked-worktree roots.
- **C-11 [local→CWE-1333] `vulnhunter-fix/scripts/sweep-root-causes.py:254`**: runs raw regex
  strings loaded from `--patterns` over up to 1 MB of scanned-repo text (`MAX_SWEEP_FILE_BYTES`).
  A crafted patterns file can carry catastrophic-backtracking regex (ReDoS). Local-by-convention
  but `--patterns` accepts any path; scanned text is external. Mitigated by per-file byte cap +
  `re.error` swallow; consider a regex-complexity guard/timeout.
- **C-12 [local→CWE-22] `agent/publish.py:327-338,347`**: `source_owner, source_name =
  _parse_owner_repo(source_repo_url)` → `dest_clone / source_owner / source_name / …` (copytree
  target) + `git add -- rel_path`. `parse_owner_repo` (`_github.py:35-56`) does not reject `..`;
  a `source_repo_url` whose path yields owner/name = `..` can write the results dir outside the
  temp workdir. Operator trust (scan-mode `args.targets[0]`); low reachability but real CWE-22.
- **C-13 [external-issue→CWE-22] `agent/issues.py:1063,1088` + `_build_report_url`
  (`issues_render.py:68-89`)**: report URL built by joining `publish_destination_repo` +
  `src_owner`/`src_name` (from `parse_owner_repo(source_repo_url)`). Embedded in posted issue
  bodies and `build_report_url_for_remote_report` (`issues.py:1073-1088`) concatenates
  `rel_path_in_dest` (from a downloaded report) into a blob URL. Trace whether attacker-controlled
  `rel_path_in_dest` or owner/name can break the URL or embed path traversal.
- **C-14 [external-issue→prompt-injection] `agent/issues_extract.py:200-206`,
  `verify_refs.py:132-139`, `verify_extract.py:243-326`**: external text (report README,
  developer comments) is interpolated into LLM prompts. Mitigations exist (`BEGIN/END UNTRUSTED`
  markers, `_neutralize_markers`/`_neutralize_preflight_body` boundary substitution, skeptical
  R0-R7 rules). Phase 2 confirms the neutralization is exhaustive (all boundary tokens, both
  preflight and skill-side) and that no attacker text can terminate the untrusted region early.
- **C-15 [integrity] `harness/local_harness/clone.py:36`**: `is_at_commit` matches
  `commit_hash[:8]` via `startswith` on stdout — 8-hex prefix, no constant-time, no full-hash.
  A collision-suffixed/crafted hash can make the harness reuse a wrong-commit clone. Benchmark
  validity impact, not auth bypass.
- **C-16 [external/MITM→CWE-345/287] `agent/__main__.py:583,602` (`_preflight_standalone_tokens` /
  `_is_pat_on_app_endpoint`)**: the load-bearing preflight auth decision accepts a GitHub token
  as valid on `200`, `404`, OR a `401/403` whose **response body contains the substring**
  `_PAT_ON_APP_ENDPOINT_MARKER` ("authenticate with an installation access token"). Token
  validity is accepted **without cryptographic verification**, based on a substring of an HTTP
  response body. An intermediary (MITM/proxy/rewriting gateway) that can shape the 403 body can
  make a token GitHub would reject pass preflight (`PreflightError` is only raised when the
  marker is absent). Highest-reachability auth-adjacent candidate in the agent. Trace: who can
  influence the path between the agent and `api.github.com`/`api_base(host)` (proxy config,
  `tls.ssl_cert_path`, `no_proxy`).
- **C-17 [local→CWE-88] `agent/issues_remote_report.py:69,112-131,217-236`**: the `_run` git
  helper passes `authed_url` (`inject_token(publish.destination_repo, …)`) and
  `sparse_path` (`f"{source_owner}/{source_name}"` parsed from the source repo URL) into
  `git clone` / `git sparse-checkout set --no-cone` / `git fetch` argv **without** the
  `_reject_option_like` + `--` end-of-options guard that `agent/clone.py:109,119` applies.
  Inputs are operator-config/parsed-URL-derived (low reachability) but the hardening is
  inconsistent with `clone.py`. `sparse_path` with a leading `-` segment would be an option.
- **C-18 [privilege designation] `agent/_llm.py:275`**: the one-shot LLM call sets
  `permission_mode="bypassPermissions"` for the SDK subprocess. It is scoped to an empty-tool
  session (`tools=[]`, `allowed_tools=[]`, `cwd` = a `tempfile.TemporaryDirectory`), so the model
  has no tools to abuse — but the subprocess runs with full process privileges. Confirm the
  tempdir + empty tool list is enforced on every `_llm.call_json*` path and cannot be widened by
  config. Scan/verify sessions use `config.scan.permission_mode` (default `acceptEdits`,
  `runner.py:691` / `verify_runner.py:272`).

### Well-defended paths (Phase 2b to re-verify, not findings)
- `agent/clone.py` CWE-88 (SHA regex + `--` + `_reject_option_like`), `agent/_url.py`
  confused-deputy guard, `agent/verify_resolve.py` SSRF allow-list, `agent/verify_extract.py`
  marker regex + `_contained_run_dir` containment, `agent/issues_render.py` CWE-79 sanitization,
  `agent/_llm.py` typed transient classification, `vulnhunter-fix/scripts/worktree-reset.py`
  linked-worktree-root enforcement, `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:119`
  `re.escape` on grep patterns.

---

## Summary

**Input Inventory**: 40 inputs across 4 entry-point groups (scan, verify, harness, fix scripts).
The attacker-reachable surface is dominated by **external GitHub issue/PR bodies and comments
(verify + fix flows)**, **external scanned-repo contents (all scan flows)**, and **external
published reports / result-sidecar JSON**. Operator CLI/env/config is local-trust.

**Highest-priority Phase 2 targets** (external, lowest trust):
1. C-1 harness `scan_folder` — Bash+acceptEdits over attacker repos, `--readonly` doesn't strip Bash.
2. C-3/C-4 vulnhunter-fix PR-body cell + in-place `results_dir` marker — path traversal (CWE-22).
3. C-7 harness `copytree` symlink follow — info disclosure (CWE-200/22).

**Local-trust but real differentials** (Phase 2 secondary):
4. C-5/C-6 harness `clone.py` — missing CWE-88/CWE-22 guards the agent already has.
5. C-9/C-10/C-11 vulnhunter-fix shell/script ref/regex validation.
