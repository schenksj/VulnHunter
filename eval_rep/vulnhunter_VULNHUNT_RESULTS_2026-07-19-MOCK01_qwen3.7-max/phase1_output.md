# Phase 1: Reconnaissance — Attack Surface Report

## Languages
- **Python 3.12+** (primary, ~177 .py files)
- **Shell** (bash, ~8 .sh files)
- **Markdown** (prompt/skill definitions — not audited as code)
- **JSON/TOML** (configuration files)

## Frameworks
- **Claude Agent SDK** (`claude_agent_sdk`) — headless LLM orchestration runtime
- **httpx** — HTTP client for GitHub API and OAuth token endpoints
- **argparse** — CLI argument parsing
- **tomllib** — TOML config loading
- **jsonschema** — JSON schema validation (vulnhunter-fix)
- **graphifyy** — AST graph extraction (vulnhunter-fix)
- **tenacity** — retry/backoff for transient errors
- **subprocess** — git operations (clone, fetch, checkout, rev-parse)
- **Threading/concurrent.futures** — parallel scan execution (harness)

## Module Structure
| Component | Path | Purpose |
|---|---|---|
| vulnhunter-agent | `vulnhunter-agent/agent/` (~30 prod .py) | Headless scanner runtime: clone, scan, publish, issues |
| harness | `harness/local_harness/` (~13 prod .py) | Batch scanning and benchmarking developer tools |
| vulnhunter-fix | `vulnhunter-fix/vulnhunter_fix/` + `scripts/` (~30 prod .py) | Fix skill helpers: graph building, validation, delivery guards |

---

## Input Inventory

**Total: 60 inputs across 10 entry points**
(48 primary inputs listed below; 12 additional inputs from deep analysis listed in the Supplementary Findings section at the end)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional arg | vulnhunter-agent/agent/__main__.py:110 | `targets` (repo URL) | `python -m agent --mode=scan <repo-url>` | local/operator |
| 2 | CLI positional arg | vulnhunter-agent/agent/__main__.py:110 | `targets` (issue URLs) | `python -m agent --mode=verify <issue-url>...` | local/operator |
| 3 | CLI flag | vulnhunter-agent/agent/__main__.py:118-122 | `--config` | both modes | local/operator |
| 4 | CLI flag | vulnhunter-agent/agent/__main__.py:123-127 | `--model` | both modes | local/operator |
| 5 | CLI flag | vulnhunter-agent/agent/__main__.py:132-136 | `--clone-dir` | scan mode | local/operator |
| 6 | CLI flag | vulnhunter-agent/agent/__main__.py:254-261 | `--commit` | verify mode | local/operator |
| 7 | CLI flag | vulnhunter-agent/agent/__main__.py:262-267 | `--scratch-dir` | verify mode | local/operator |
| 8 | CLI flag (repeatable) | vulnhunter-agent/agent/__main__.py:365-372 | `--repo-property NAME=VALUE` | both modes | local/operator |
| 9 | CLI flag | vulnhunter-agent/agent/__main__.py:196-200 | `--issues-target-repo` | scan mode | local/operator |
| 10 | CLI flag | vulnhunter-agent/agent/__main__.py:182-195 | `--scan-id` | scan mode | local/operator |
| 11 | Env var | vulnhunter-agent/agent/config.py:8-18 | `VULNHUNT_*` (all config values) | config loading | local/operator |
| 12 | Env var | vulnhunter-agent/agent/config.py:9 | `VULNHUNT_GITHUB_SCAN_TOKEN` | config loading | privileged |
| 13 | Env var | vulnhunter-agent/agent/config.py:10 | `VULNHUNT_GITHUB_REPORTS_TOKEN` | config loading | privileged |
| 14 | Env var | vulnhunter-agent/agent/config.py:14 | `VULNHUNT_GITHUB_BROKER_TOKEN_DIR` | config loading | privileged |
| 15 | Env var | vulnhunter-agent/agent/config.py:7 | `VULNHUNT_OAUTH_CLIENT_SECRET` | config loading | privileged |
| 16 | Env var | vulnhunter-agent/agent/config.py:15 | `VULNHUNT_TLS_SSL_CERT_PATH` | config loading | local/operator |
| 17 | Config file (TOML) | vulnhunter-agent/agent/config.py:18 | all `[sections]` | config loading | local/operator |
| 18 | Broker token file (JSON) | vulnhunter-agent/agent/token_client.py:58-64 | `token`, `expires_at`, `app_id` | token_client.get_github_token() | internal (broker daemon) |
| 19 | Git repo URL (user-supplied) | vulnhunter-agent/agent/clone.py:56-57 | `repo_url` | shallow_clone() | local/operator |
| 20 | Git repo URL (from issue body) | vulnhunter-agent/agent/verify_resolve.py:* | `repo_hint` | verify mode cross-repo clone | authenticated (GitHub API) |
| 21 | Commit SHA (CLI or issue) | vulnhunter-agent/agent/clone.py:170-172 | `commit` | clone_at_commit() | local/operator |
| 22 | GitHub API response body | vulnhunter-agent/agent/issues_fetch.py:* | issue body, labels | issues stage | authenticated (GitHub API) |
| 23 | GitHub issue body (verify) | vulnhunter-agent/agent/verify.py:9-10 | `FetchedIssue.body` | verify mode | authenticated (GitHub API) |
| 24 | GitHub issue comments | vulnhunter-agent/agent/_github_verify.py:* | comment bodies | verify mode | authenticated (GitHub API) |
| 25 | GitHub webhooks/edit history | vulnhunter-agent/agent/_body_reconstruct.py:* | `userContentEdits`, diffs | verify mode body reconstruction | authenticated (GitHub GraphQL) |
| 26 | Cloned repo file contents | vulnhunter-agent/agent/runner.py:908-919 | entire repo tree | scan stage (read by /vulnhunt skill) | attacker-controlled (repo owner) |
| 27 | Cloned repo file paths | vulnhunter-agent/agent/runner.py:228-244 | directory entries | _find_results_dir() | attacker-controlled (repo owner) |
| 28 | Scan results README.md | vulnhunter-agent/agent/issues_extract.py:72-80 | parsed markdown | LLM-based finding extraction | attacker-influenced (scan output) |
| 29 | Published report dir contents | vulnhunter-agent/agent/issues_remote_report.py:* | downloaded files | report download (--no-scan path) | attacker-influenced (published data) |
| 30 | Config TOML ssl_cert_path | vulnhunter-agent/agent/config.py:59 | `ssl_cert_path` | TLS cert resolution | local/operator |
| 31 | Anthropic API key | vulnhunter-agent/agent/config.py:43 | `api_key` | config loading | privileged |
| 32 | OAuth token endpoint URL | vulnhunter-agent/agent/config.py:50 | `token_endpoint` | config loading | local/operator |
| 33 | Bedrock base URL | vulnhunter-agent/agent/config.py:44 | `bedrock_base_url` | config loading | local/operator |
| 34 | GitHub host | vulnhunter-agent/agent/config.py (github.host) | `host` | API base URL resolution | local/operator |
| 35 | Publish destination repo URL | vulnhunter-agent/agent/config.py (publish.destination_repo) | `destination_repo` | publish stage | local/operator |
| 36 | Batch repo list file | harness/local_harness/config.py:39 | REPO_LIST.txt lines | batch scanning | local/operator |
| 37 | CLI args (harness) | harness/local_harness/batch/run.py:* | argparse args | batch CLI commands | local/operator |
| 38 | Benchmark ground truth JSON | harness/local_harness/benchmark/run.py:* | ground truth entries | benchmark mode | local/operator |
| 39 | Source code URL (benchmark) | harness/local_harness/clone.py:11-20 | `source_code_url` | clone_at_commit() | local/operator |
| 40 | CLI args (vulnhunter-fix scripts) | vulnhunter-fix/scripts/build_graph.py:15 | `--repo-root`, `--work-dir`, `--findings` | build_graph CLI | local/operator |
| 41 | CLI args (various scripts) | vulnhunter-fix/scripts/*.py | argparse args | various CLI scripts | local/operator |
| 42 | Git repo URL (harness clone) | harness/local_harness/clone.py:41 | `repo_url` | clone_at_commit() | local/operator |
| 43 | Commit hash (harness) | harness/local_harness/clone.py:17 | `commit_hash` | clone_at_commit() | local/operator |
| 44 | Folder path (scan) | harness/local_harness/scan.py:177 | `folder_path` | scan_folder() | local/operator |
| 45 | Scan results JSON log | harness/local_harness/scan.py:138-174 | parsed JSON events | log parsing | local (scan output) |
| 46 | Finding history JSON | harness/local_harness/benchmark/finding_history.py:* | history entries | benchmark analysis | local/operator |
| 47 | Env var GRAPHIFY_PARALLEL | vulnhunter-fix/vulnhunter_fix/graph/build.py:49-56 | `GRAPHIFY_PARALLEL` | graph build | local/operator |
| 48 | Repo hint URL (cross-repo) | vulnhunter-agent/agent/verify_resolve.py:resolve_repo_hint | `hint_url` | verify preflight | authenticated (from issue comments) |

---

## Sink Inventory

### Subprocess / Command Execution Sinks
| # | Location | Sink Type | Expression |
|---|---|---|---|
| S1 | vulnhunter-agent/agent/clone.py:118 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "clone", ..., effective_url, str(target)]` |
| S2 | vulnhunter-agent/agent/clone.py:148 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "remote", "set-url", "origin", repo_url]` |
| S3 | vulnhunter-agent/agent/clone.py:224 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "rev-parse", "HEAD"]` |
| S4 | vulnhunter-agent/agent/clone.py:250 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "fetch", ..., effective_url, commit]` |
| S5 | vulnhunter-agent/agent/clone.py:275 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "checkout", "--detach", commit]` |
| S6 | vulnhunter-agent/agent/__main__.py:412 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "rev-parse", "--short", "HEAD"]` |
| S7 | vulnhunter-agent/agent/runner.py:* | subprocess.run (Claude SDK) | scan subprocess via SDK |
| S8 | vulnhunter-agent/agent/publish.py:* | subprocess.run (no shell=True) | git clone/push operations |
| S9 | harness/local_harness/scan.py:206 | subprocess.Popen (no shell=True) | `["claude", "-p", prompt, ...]` |
| S10 | harness/local_harness/clone.py:31-32 | subprocess.run (no shell=True) | `["git", "rev-parse", "HEAD"]` |
| S11 | harness/local_harness/clone.py:65-66 | subprocess.run (no shell=True) | `["git", "init"]` |
| S12 | harness/local_harness/clone.py:69-70 | subprocess.run (no shell=True) | `["git", "remote", "add", "origin", repo_url]` |
| S13 | harness/local_harness/clone.py:74-76 | subprocess.run (no shell=True) | `["git", "fetch", ..., repo_url, commit_hash]` |
| S14 | harness/local_harness/clone.py:95-97 | subprocess.run (no shell=True) | `["git", "clone", repo_url, target_dir]` |
| S15 | harness/local_harness/clone.py:136-137 | subprocess.run (no shell=True) | `["git", "clone", "--depth", "1", url, target_dir]` |

### HTTP Client Sinks (SSRF candidates)
| # | Location | Sink Type | Expression |
|---|---|---|---|
| H1 | vulnhunter-agent/agent/__main__.py:576 | httpx.Client.get | `client.get(f"{api}/installation/repositories")` |
| H2 | vulnhunter-agent/agent/auth.py:83 | httpx.Client.post | `client.post(self._oauth.token_endpoint, ...)` |
| H3 | vulnhunter-agent/agent/publish.py:91 | httpx.Client.get | `client.get(f"{api}/repos/{owner}/{name}")` |
| H4 | vulnhunter-agent/agent/issues.py:* | httpx via BrokerTokenAuth | GitHub API calls (issue creation, label management) |
| H5 | vulnhunter-agent/agent/_github_verify.py:* | httpx via BrokerTokenAuth | GitHub REST + GraphQL calls (verify mode) |
| H6 | vulnhunter-agent/agent/issues_remote_report.py:* | httpx | report download |
| H7 | vulnhunter-agent/agent/repo_properties.py:* | httpx | GitHub custom properties fetch |
| H8 | vulnhunter-agent/agent/verify_resolve.py:* | httpx | cross-repo clone/report staging |

### File I/O Sinks (path traversal candidates)
| # | Location | Sink Type | Expression |
|---|---|---|---|
| F1 | vulnhunter-agent/agent/clone.py:81 | Path / mkdir | `base / _derive_repo_name(repo_url)` |
| F2 | vulnhunter-agent/agent/publish.py:* | shutil.copytree | results dir copy |
| F3 | vulnhunter-agent/agent/verify.py:* | Path operations | scratch dir, comments file |
| F4 | vulnhunter-agent/agent/verify_resolve.py:* | clone operations | additional repo cloning |
| F5 | harness/local_harness/scan.py:44-45 | open(path, "rb") | `_tail_lines(path)` |
| F6 | harness/local_harness/scan.py:238 | open(log_file, "w") | scan log write |
| F7 | harness/local_harness/batch/utils.py:* | open/write | batch state files |
| F8 | vulnhunter-fix/vulnhunter_fix/graph/build.py:78 | p.read_bytes() | source file reading |

### Template/Rendering Sinks (injection candidates)
| # | Location | Sink Type | Expression |
|---|---|---|---|
| T1 | vulnhunter-agent/agent/issues_render.py:* | Markdown template rendering | Finding → GitHub issue body |
| T2 | vulnhunter-agent/agent/verify_extract.py:* | Markdown rendering | comments.md for verify skill |
| T3 | vulnhunter-agent/agent/audit.py:* | JSONL emission | audit event serialization |

### URL Construction Sinks
| # | Location | Sink Type | Expression |
|---|---|---|---|
| U1 | vulnhunter-agent/agent/_url.py:80-126 | URL token injection | `inject_token(repo_url, token, expected_host)` |
| U2 | vulnhunter-agent/agent/_github.py:24-32 | API base URL construction | `f"https://{host}/api/v3"` |
| U3 | vulnhunter-agent/agent/issues_render.py:68-80 | Report URL construction | blob URL from publish params |

---

## Application Call Graph

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| `python -m agent --mode=scan` | #1,#3-5,#8-10,#17 | load_config, _resolve_modes, _validate_modes, _preflight_standalone_tokens, shallow_clone, run_vulnhunt, _short_sha, publish_results, extract_findings, post_issues | S1-S2, H1-H7, F1-F2, U1-U3, T1-T3 | __main__.py, config.py, clone.py, runner.py, publish.py, issues.py, issues_extract.py, _url.py, auth.py, token_client.py |
| `python -m agent --mode=verify` | #2,#3-4,#6-7,#17 | load_config, run_verify, clone_at_commit, fetch_issues, reconstruct_original, extract_markers, run_verify_session, post_disposition | S1-S5, H1-H8, F3-F4, T2, U1 | __main__.py, verify.py, verify_extract.py, verify_resolve.py, verify_runner.py, verify_post.py, _github_verify.py, _body_reconstruct.py, clone.py |
| `batch.run scan` | #36-37 | scan_targets, scan_folder, scan_folder_with_retry | S9 | batch/run.py, scan.py, config.py |
| `batch.run status` | #37 | status checking | F5, F7 | batch/run.py, batch/utils.py |
| `batch.run collect` | #37 | finding collection | F5 | batch/run.py |
| `benchmark.run` | #38 | clone_at_commit, scan_folder, judge, tally | S10-S15, F5-F6 | benchmark/run.py, clone.py, scan.py, judge.py, tally.py |
| `build_graph.py` | #40 | build_or_load, GraphQuery | F8 | scripts/build_graph.py, graph/build.py, graph/query.py |
| Various vulnhunter-fix scripts | #41 | various validators/checkers | F8 | scripts/*.py |

---

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| config loader | configuration | vulnhunter-agent/agent/config.py |
| auth module | authentication (Anthropic API / OAuth) | vulnhunter-agent/agent/auth.py |
| token_client | GitHub token management | vulnhunter-agent/agent/token_client.py |
| _url helpers | URL manipulation + credential redaction | vulnhunter-agent/agent/_url.py |
| _github helpers | GitHub API utilities | vulnhunter-agent/agent/_github.py |
| audit writer | JSONL audit event emission | vulnhunter-agent/agent/audit.py, audit_extract.py |
| _stream_events | SDK event logging | vulnhunter-agent/agent/_stream_events.py |
| _transient | transient error classification | vulnhunter-agent/agent/_transient.py |
| build_settings | Claude Code settings builder | vulnhunter-agent/agent/build_settings.py |
| harness config | shared constants | harness/local_harness/config.py |
| graph module | AST graph building | vulnhunter-fix/vulnhunter_fix/graph/*.py |

---

## Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-1 (scan-mode agent) | #1,#3-5,#8-17,#19,#26-29,#31-35 | `python -m agent --mode=scan` | __main__.py, clone.py, runner.py, publish.py, issues.py, issues_extract.py, issues_render.py, issues_fetch.py, issues_dedup.py, issues_remote_report.py, repo_properties.py | config, auth, token_client, _url, _github, audit, _stream_events, build_settings |
| SG-2 (verify-mode agent) | #2,#3-4,#6-7,#17-18,#20-25,#48 | `python -m agent --mode=verify` | verify.py, verify_extract.py, verify_post.py, verify_refs.py, verify_resolve.py, verify_runner.py, _github_verify.py, _body_reconstruct.py, clone.py | config, auth, token_client, _url, _github, audit, build_settings |
| SG-3 (harness batch) | #36-37,#44 | `batch.run scan/status/collect` | batch/run.py, batch/utils.py, scan.py | harness config |
| SG-4 (harness benchmark) | #38-39,#42-43,#45-46 | `benchmark.run` | benchmark/run.py, benchmark/analyze_misses.py, benchmark/finding_history.py, benchmark/judge.py, benchmark/tally.py, clone.py, scan.py | harness config |
| SG-5 (vulnhunter-fix scripts) | #40-41,#47 | build_graph.py + various scripts | scripts/build_graph.py, graph/build.py, graph/query.py, graph/config.py, graph/fallback.py, graph/schema.py, delivery.py + various scripts/* | graph module |

### Production Reachability

All partitions are **PRODUCTION** — no environment gates found. Each entry point is reachable whenever the CLI is invoked.

- SG-1: All scan-mode code paths are unconditionally reachable from `main()`.
- SG-2: All verify-mode code paths are unconditionally reachable from `main()`.
- SG-3: Batch scan is reachable from `batch.run scan`.
- SG-4: Benchmark is reachable from `benchmark.run`.
- SG-5: Fix scripts are callable from CLI.

### Pathological Partition Check
- No oversized partitions (>20 inputs or >15 files).
- No single function connecting everything.
- No SEQUENTIAL-FALLBACK needed.
- SG-5 has many small scripts — retained as single partition due to shared graph infrastructure.

---

## Indirect Dispatch Patterns

### 1. SDK Session Dispatch (SG-1, SG-2)
- `vulnhunter-agent/agent/runner.py`: The `run_vulnhunt()` function launches a Claude SDK session that internally dispatches to subagents (Phase 2/3 of /vulnhunt). The model itself chooses tool calls dynamically based on prompt instructions.
- `vulnhunter-agent/agent/_llm.py`: `call_json()` and `call_json_with_fallback()` dispatch LLM calls with retry logic.

### 2. Issue Stage Pipeline (SG-1)
- `vulnhunter-agent/agent/issues.py`: `post_issues()` orchestrates a pipeline: extract → ensure labels → fetch existing → dedup → render → post. Each stage is a function call, not a dynamic dispatch.

### 3. Verify Mode Pipeline (SG-2)
- `vulnhunter-agent/agent/verify.py`: `run_verify()` orchestrates: fetch issues → validate homogeneity → reconstruct bodies → extract markers → clone repos → run verify session → post results. Sequential pipeline, no dynamic dispatch.

### 4. Token Provider Dispatch (cross-cutting)
- `vulnhunter-agent/agent/auth.py`: `make_token_manager()` factory dispatches between `ApiKeyTokenManager` and `OAuthTokenManager` based on `config.anthropic.auth_mode`. Both implement `get_valid_token()`.

### 5. GitHub Token Dispatch (cross-cutting)
- `vulnhunter-agent/agent/token_client.py`: `get_github_token()` dispatches between broker file reads and direct config reads based on `config.github.broker_token_dir`.

---

## Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| Scan-mode CLI (`--mode=scan`) | NONE | NONE | NONE |
| Verify-mode CLI (`--mode=verify`) | NONE | NONE | NONE |
| Harness batch CLI | NONE | NONE | NONE |
| Harness benchmark CLI | NONE | NONE | NONE |
| vulnhunter-fix scripts | NONE | NONE | NONE |

- **Attacker profile (all groups):** Any party that can invoke the CLI locally. These are all local/operator-facing tools with no network-exposed entry points. There is no HTTP server, no webhook listener, no gRPC endpoint — the entire codebase runs as a CLI consumer.
- **Attacker controls:** All CLI arguments, config file values, environment variables. When scanning a target repository, the entire repository contents (file paths, file contents, git metadata) are attacker-controlled since the repo owner controls what they publish.
- **Attacker does NOT control:** GitHub tokens (operator-configured), Anthropic API keys/OAuth secrets (operator-configured), the local filesystem outside cloned repos (sandbox-restricted).
- **Existing attacker capabilities (all groups):** Can invoke any CLI command on the local machine. The security boundary is not "who can run the tool" but "what the tool does with attacker-controlled input from scanned repos."

**Critical attacker-controlled data boundary:** The most dangerous data entering this system is the **contents of cloned repositories** (input #26). When the agent scans a repository, every file in that repo — including file names, file contents, directory structure, and git metadata — is controlled by the repository owner. This data flows through:
1. The /vulnhunt skill (LLM reads and analyzes files)
2. Finding extraction (LLM parses scan results)
3. Issue rendering (finding text is placed into GitHub issue bodies)
4. Audit JSONL emission (finding text is serialized)
5. Result publication (entire results directory is copied and pushed to a git repo)

---

## Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| Repository URL → git clone | vulnhunter-agent/agent/clone.py:107-123 | CLI arg `targets[0]` | CWE-88 guard: `_reject_option_like()`, `--` end-of-options separator |
| Token → URL injection | vulnhunter-agent/agent/_url.py:80-126 | config/env tokens | Host matching + optional path prefix scoping |
| Repo contents → scan analysis | vulnhunter-agent/agent/runner.py:908-919 | cloned repo files | Sandbox restricts filesystem reads to clone dir |
| Scan results → issue text | vulnhunter-agent/agent/issues_extract.py + issues_render.py | parsed markdown + LLM extraction | LLM JSON parsing, HTML escaping via `html.escape()` |
| Issue body → verify data | vulnhunter-agent/agent/verify_extract.py | GitHub API response | LLM marker extraction, JSON parsing |
| Body reconstruction | vulnhunter-agent/agent/_body_reconstruct.py | GitHub GraphQL diffs | Diff apply with error handling |
| Config → runtime behavior | vulnhunter-agent/agent/config.py | TOML file + env vars | Env takes precedence; type-safe dataclass |
| OAuth token exchange | vulnhunter-agent/agent/auth.py:80-96 | token endpoint response | TLS (configurable cert), status code check |
| Broker token files | vulnhunter-agent/agent/token_client.py:96-108 | JSON files in broker dir | 50ms retry on FILE_NOT_FOUND, JSON parsing |
| Credential redaction | vulnhunter-agent/agent/_url.py:28-48 | free-form text | Pattern-based regex redaction (4 passes) |

---

## Authorization & Classification Gate Audit

No authorization gates found (`.contains()`, `.includes()` in auth helpers). This codebase has no server-side authorization logic — it is a CLI tool, not a server. The closest analogues are:

- **Token scope validation** (`_url.py:_path_is_authorized`): Uses prefix matching on repo paths. This is correct prefix matching (not substring), anchored by `/` separator.
- **Host matching** (`_url.py:inject_token`): Case-insensitive hostname comparison. Not a substring match.

No CANDIDATE authorization bypasses identified.

## Authentication Path Enumeration

### Anthropic Authentication
- **Path 1: API Key** (`auth.py:ApiKeyTokenManager`): Direct key from config. No cryptographic verification needed — key is used as-is.
- **Path 2: OAuth Client Credentials** (`auth.py:OAuthTokenManager`): Client ID + secret exchanged for bearer token via token endpoint. Token is verified by the token endpoint's HTTP 200 response.

### GitHub Authentication
- **Path 1: Standalone tokens** (`token_client.py:60-63`): Direct PAT/fine-grained token from config. No cryptographic verification in the agent — GitHub verifies on API calls.
- **Path 2: Broker tokens** (`token_client.py:58-59`): JSON files from broker daemon directory. Token authenticity is established by the broker process, not verified by the agent.

No auth bypass paths found. No comments containing "bypass", "skip auth", "without auth", or "no token" in production code.

## Build-Time Code Swapping Detection

**No build-time code swapping detected.**

- `install.sh` copies skill directories to `~/.claude/skills/` using `cp -R` (not symlinks). This is installation, not build-time swapping.
- No `Makefile`, `Dockerfile`, or build scripts with production/mock directory structures.
- No `rsync` or `ln -s` commands in build paths.
- `vulnhunter-fix/scripts/_skill_bootstrap.py` sets up a `.venv` path — standard Python virtual environment, not code swapping.

## Partition Coverage Check

| Component | Covered by Partition | Status |
|---|---|---|
| vulnhunter-agent | SG-1, SG-2 | PASS |
| harness | SG-3, SG-4 | PASS |
| vulnhunter-fix | SG-5 | PASS |

All production apps have at least one partition with coverage.

---

## Supplementary Findings from Deep Analysis

### Additional Sinks Identified

#### subprocess / Command Execution (Harness & Fix Scripts)

| # | Location | Sink Type | Expression | Notes |
|---|---|---|---|---|
| S16 | harness/local_harness/benchmark/judge.py:92 | subprocess.run (via SDK) | `[claude, -p, prompt, ...]` | Scan report README + benchmark finding descriptions interpolated into LLM prompt |
| S17 | harness/local_harness/benchmark/analyze_misses.py:278 | subprocess.run (via SDK) | `[claude, -p, prompt, ...]` | Finding descriptions + file paths in prompt and `--add-dir` args |
| S18 | vulnhunter-fix/scripts/_skill_bootstrap.py:57 | os.execv | `os.execv(_VENV_PY, [_VENV_PY, *sys.argv])` | Re-executes process under venv Python; path from script's own directory |
| S19 | vulnhunter-fix/scripts/check-scope.py:55-58 | subprocess.run | git diff `f"{base_ref}...{args.branch}"` | `--branch` CLI arg interpolated; guarded by `_looks_like_ref()` |
| S20 | vulnhunter-fix/scripts/run-gates.py:237 | subprocess.run | `[sys.executable, str(script), *argv_tail]` | Gate routing table drives script dispatch; argv_tail has paths from CLI + JSON |
| S21 | vulnhunter-fix/scripts/worktree-reset.py:41 | subprocess.run | git operations with `cwd` from CLI `--worktree` arg | |
| S22 | vulnhunter-fix/scripts/preflight.py:71-199 | subprocess.check_output | `git --version`, `gh --version`, hardcoded commands | |
| S23 | vulnhunter-fix/scripts/preflight.py:154-248 | subprocess.run | `check_git_clone_writable()`, `check_in_place_mode()` | Writes to tempdir under cwd; uses modified GIT_TEMPLATE_DIR |

#### File I/O (Harness & Fix Scripts)

| # | Location | Sink Type | Expression |
|---|---|---|---|
| F9 | harness/local_harness/batch/utils.py:72-73 | shutil.copytree/rmtree | `collect_results()` — src from `os.listdir()`, dst from config |
| F10 | vulnhunter-fix/vulnhunter_fix/graph/build.py:78 | Path.read_bytes() | Content hashing over source files during graph build |

#### Indirect Dispatch Patterns (Harness & Fix)

| # | Pattern | Location | Mechanism |
|---|---|---|---|
| D1 | **Gate routing table** | vulnhunter-fix/scripts/run-gates.py:162-192 | `GATE_ROUTING` dict maps gate names → `{script, build_invocations}`; builder functions construct per-invocation argv |
| D2 | **CWE class routing** | vulnhunter-fix/scripts/sweep-root-causes.py:34-44 | `CWE_CLASS_ROUTING` dict maps CWE integers to class names |
| D3 | **Phase-to-prompt map** | harness/local_harness/benchmark/analyze_misses.py:31-37 | `PHASE_TO_PROMPT` dict maps phase keys to prompt file lists |
| D4 | **Type-to-agent map** | harness/local_harness/benchmark/analyze_misses.py:212-222 | `_type_to_class()` maps vuln types to agent classes via `type_map` dict |
| D5 | **os.execv re-exec** | vulnhunter-fix/scripts/_skill_bootstrap.py:57 | Replaces process image with venv Python + original argv (loop-guarded by `VULNFIX_SKILL_REEXEC` env) |
| D6 | **Dynamic graph backend** | vulnhunter-fix/scripts/sweep-root-causes.py:169-178 | `if graph["backend"] == "grep":` → imports `grep_callers_of` dynamically |
| D7 | **Regex from reference file** | vulnhunter-fix/scripts/sweep-root-causes.py:254 | Patterns from `sweep-patterns.md` used in `re.finditer()` against source files |

### Shell Script Attack Surface

| # | Finding | File:Line | Severity | Details |
|---|---|---|---|---|
| SH-1 | Unquoted `$FORK_TARGET` enables argument injection via `--fork-org` | vulnhunter-fix/scripts/clone_repo.sh:44 | Medium | `$FORK_TARGET` is intentionally unquoted for word-splitting (`--org ORGNAME`), but `FORK_ORG` value is not sanitized — spaces or shell metacharacters escape |
| SH-2 | JSON output with unsanitized user input | vulnhunter-fix/scripts/clone_repo.sh:96-108, check_repo_access.sh:23 | Medium | `TARGET_DIR`, `FORK_REPO_NAME`, `OWNER_REPO` interpolated into JSON strings without escaping |
| SH-3 | Shell-expanded path inside inline Python string | install.sh:65-70 | Low-Medium | `$skill_dir` expanded into Python string literal; a path with `'` would break Python context |
| SH-4 | Unsanitized `BASE_BRANCH` in `git fetch` | vulnhunter-fix/scripts/setup_worktree.sh:107 | Low | `BASE_BRANCH` from `$3` argument passed directly to `git fetch` without sanitization (though guarded by `|| true`) |

### Additional User-Controllable Inputs

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 49 | CLI arg `--fork-org` | vulnhunter-fix/scripts/clone_repo.sh:20 | `FORK_ORG` | `clone_repo.sh --fork-org` | local/operator |
| 50 | File: REPO_LIST.txt | harness/local_harness/batch/utils.py:25 | URLs | batch scan mode | local/operator |
| 51 | File: Benchmark JSON entries | harness/local_harness/benchmark/run.py | `source_code` URLs | benchmark mode | local/operator |
| 52 | File: state.json | harness/local_harness/benchmark/run.py | state entries | benchmark resume | local (scan output) |
| 53 | File: Scan README.md | harness/local_harness/benchmark/judge.py:92 | report markdown | LLM judge prompt | attacker-influenced |
| 54 | File: PR body markdown | vulnhunter-fix/scripts/check-body-completeness.py et al. | body text | gate scripts | local/operator |
| 55 | File: result.json | vulnhunter-fix/scripts/run-gates.py | parsed JSON | gate runner | local (scan output) |
| 56 | File: Unified diff | vulnhunter-fix/scripts/compute-completeness-tier.py, crypto-trust-chain-checkers.py | diff text | gate scripts | local/operator |
| 57 | File: sweep-patterns.md | vulnhunter-fix/scripts/sweep-root-causes.py:254 | regex patterns | sweep analysis | local/operator |
| 58 | CLI arg `--branch` | vulnhunter-fix/scripts/check-scope.py:39 | `args.branch` | scope check | local/operator |
| 59 | Env: `VULNFIX_SKILL_REEXEC` | vulnhunter-fix/scripts/_skill_bootstrap.py:52 | env var | bootstrap re-exec guard | local/operator |
| 60 | Env: API key env vars | vulnhunter-fix/scripts/preflight.py:254-259 | `ANTHROPIC_API_KEY` et al. | preflight backend isolation | privileged |

### Cross-Component Shared Infrastructure Note

**Idempotency key computation** exists in 3 separate implementations across `parse_results.py`, `delivery.py`, and `issue_intake.py` (all computing SHA-256 prefix of `location|primary_cwe|root_cause`). These must stay byte-identical — any divergence creates a dedup failure.

---

## Defense Audit (Pre-Existing Controls)

**These defenses are already in place. Phase 2 MUST evaluate candidates against these — do not re-report something these already mitigate.**

| CWE | Defense | Location | Scope |
|---|---|---|---|
| CWE-88 (argv injection) | `_reject_option_like()` + `--` end-of-options separator + `_COMMIT_SHA_RE` hex validation | `clone.py:27-41, 109, 205, 249` | All git subprocess calls in agent |
| CWE-918 (SSRF) | `allowed_clone_hosts` allowlist at `resolve_repo_hint()` | `verify_resolve.py` | Cross-repo verify clones |
| CWE-441 (confused deputy) | `_url.inject_token()` host + path prefix matching | `_url.py:80-126` | Token attachment to URLs |
| CWE-22 (path traversal) | `_RE_RESULTS_DIR` character class + forbidden tokens | `verify_extract.py` | `results_dir_name` from issue markers |
| CWE-400 (resource bounds) | Pagination + cumulative body size caps | `_github_verify.py` | GitHub API response handling |
| CWE-532 (credential leak) | 4-pass `redact()` over audit/logs + `0o600`/`0o700` file perms | `_url.py:28-48`, `audit.py` | Credential masking in outputs |
| CWE-79 (XSS) | HTML + markdown backslash escaping via `_sanitize_for_issue_body()` | `issues_render.py` | Finding fields → GitHub issue body |
| CWE-1427 (prompt injection) | Nonce-delimited `<untrusted-data>` envelopes + `_neutralize_markers` + `_neutralize_preflight_body` | `issues_dedup.py`, `verify_extract.py` | LLM prompt boundaries |
| CWE-732 (permissions) | Audit files `0o600`, parent dir `0o700` | `audit.py:339` | Audit file write |
| All subprocess | List-form argv (no `shell=True`), `_GIT_EXECUTABLE` resolved at module load via `shutil.which()` | All subprocess call sites | Command injection surface |

### Residual Risks Acknowledged in Code Comments

| ID | CWE | Risk | File | Notes |
|---|---|---|---|---|
| VULN-012 | CWE-532 | Pattern-based redaction may miss novel token formats | `_url.py:44-48` | Unknown/novel secret formats pass through |
| VULN-009 | CWE-1427 | Delimiter framing reduces but cannot fully eliminate semantic prompt injection | `issues_dedup.py`, `verify_extract.py` | LLM can still be influenced by payload |
| VULN-008 | CWE-290 | Verdict narrative derived from developer-supplied fix story | `verify_post.py` | Banner frames narrative as user input |
| VULN-005/006 | CWE-290 | `results_dir_name` and markers from issue body lack authenticity binding to finding under review | `verify_extract.py` | Issue markers are not cryptographically signed |

### Attacker-Controlled Data Boundaries (Critical for Phase 2)

**Highest-risk data flows** entering this codebase from attackers:

1. **Cloned repository contents** (input #26) — entire repo files fed to LLM scanner; repo owner controls what's published. A malicious repo could craft file contents attempting prompt injection during scan analysis.
2. **Scan results README.md** (input #28 / sink S-13) — parsed by Haiku→Sonnet LLM extraction into structured `Finding`s that then flow to GitHub issue posting.
3. **GitHub issue bodies & comments** (input #23-24 / sinks S-30..S-35 from verify mode) — attacker-authored GitHub content parsed, reconstructed, fed to LLM narrative builder, and eventually re-posted as agent-authored comments on GitHub.
4. **Verify `verify_disposition.json`** (from sink S-15) — written by the LLM skill, read back, and posted to GitHub under the agent's identity. Agent identity makes this a high-leverage data path.
5. **LLM semantic dedup JSON** (from sink in `issues_dedup.py`) — controls which findings get posted as duplicate-skips vs. new issues. Attack could suppress reporting of real findings or allow duplicate issues.
