# Phase 1 — Reconnaissance / Attack Surface Report

**Target codebase:** `/Users/schenksj/tmp/x/vulnhunter` (the vulnhunter tooling repo — meta-audit)
**Mode:** READ-ONLY / static. Sources: `vulnhunter-agent/agent/` (Python), `harness/local_harness/` (Python). Tests, build/config, vendored, generated, docs, and the `vulnhunt*/` SKILL markdown trees excluded per Production Code rules.

---

## Languages & Frameworks

- **Languages:** Python 3.12+ (only production language).
- **Frameworks / libs:** `httpx` (sync + async HTTP to GitHub REST/GraphQL), `claude-agent-sdk` (drives the `/vulnhunt` Claude Code skill via `ClaudeSDKClient`), `tenacity` (retry), `jsonschema` (manifest validation), `tomllib` (config). No web framework, no ORM, no SQL, no template engine. The agent is a **CLI + SDK orchestrator**, not a network service.
- **Module structure:**
  - `vulnhunter-agent/agent/` — the production agent: CLI (`__main__.py`), config loader, clone/publish/issues/verify stages, runner that drives the Claude SDK, audit JSONL emitter, token client, LLM helper.
  - `harness/local_harness/` — batch/benchmark driver (`scan.py`, `clone.py`, `batch/`, `benchmark/`). Self-described in `harness/pyproject.toml` as "Dev-only harness"; `config.py` docstring calls it a "test harness."
- **External integrations:** GitHub REST + GraphQL APIs (clone, publish, issues, verify), Anthropic API / AWS Bedrock proxy (via SDK), optional OTLP telemetry, optional file-based token broker.

---

## Step 1a — Sink Inventory (pre-pass)

`subprocess` / shell sinks (all argv are list-form; **no `shell=True`** anywhere):

| File:line | Sink | Notes |
|---|---|---|
| `agent/clone.py:118` | `subprocess.run([git,"clone",...,"--",effective_url,target])` | `effective_url` = operator repo URL + token injection; `--` sep + `_reject_option_like` (CWE-88) |
| `agent/clone.py:148` | `subprocess.run([git,"remote","set-url","origin",repo_url])` | token scrub from `.git/config` |
| `agent/clone.py:224,250,275` | `git rev-parse` / `git fetch --depth 1 -- <url> <commit>` / `git checkout --detach <commit>` | `commit` validated by `_COMMIT_SHA_RE` (CWE-88/CQ-1) |
| `agent/__main__.py:412` | `subprocess.run([git,"rev-parse","--short","HEAD"])` | static argv |
| `agent/runner.py:375` | `subprocess.run([_GIT_EXECUTABLE,*args])` (`_run_git`) | args static; clone_dir agent-owned |
| `agent/publish.py:170,298` | `_run([git,...])` + inline `git fetch --depth=1 origin <branch>` | branch from config; argv static |
| `agent/issues_remote_report.py:69` | `subprocess.run([git,"clone",...,"--branch",publish.branch,authed_url,workdir])` + `sparse-checkout set --no-cone /<sparse_path>/*` (line 128/233) | `sparse_path` = `{source_owner}/{source_name}` from `parse_owner_repo(source_repo_url)` — operator-supplied URL |
| `harness/local_harness/clone.py:31,65,69,74,79,95,103,136` | `subprocess.run([git,...])` | `repo_url`/`commit_hash` from benchmark `source_code_url`; **no `--` separator, no SHA regex, no `_reject_option_like`** (contrast with agent) → **CWE-88 git argument injection** (e.g. `--upload-pack=`/`--config`) on `repo_url`/`commit_hash`/`url`; `target_dir` from `repo_name`/`url`-derived `key` → **path traversal** |
| `harness/local_harness/scan.py:206-224` | `subprocess.Popen(["claude","-p",prompt,"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode","acceptEdits","--add-dir",folder_path,...], cwd=folder_path)` | **HIGHEST-SEVERITY sink**: auto-approved (`acceptEdits`) agent with Bash+Write+Edit+Agent over a **cloned untrusted repo** + its parent dir; `folder_path` interpolated into prompt → scanned-repo prompt injection → arbitrary Bash/file writes on host with zero confirmation |
| `harness/local_harness/scan.py:88,108` | `shutil.rmtree(full_path)` / `os.remove(log_file)` | iterates `os.listdir(clone_dir)` rmtree-ing `*_VULNHUNT_RESULTS_*` entries; clone_dir holds attacker-controlled filenames → **symlink-to-dir rmtree** hazard |
| `harness/local_harness/batch/utils.py:72-73` | `shutil.rmtree(dst)` / `shutil.copytree(src,dst)` | `dst`/`src` from `os.listdir(untrusted clone)` entries matching `*_VULNHUNT_RESULTS_*` → symlink/path-traversal rmtree+copy |
| `harness/local_harness/benchmark/judge.py:92-98` | `subprocess.run(["claude","-p",prompt,...])` | `prompt` interpolates `results_report` (LOW-trust scanner README from untrusted repo) → judge prompt-injection; **no `--allowedTools`/`acceptEdits`** (impact limited to skewed judgment) |
| `harness/local_harness/benchmark/analyze_misses.py:262-280` | `subprocess.run(["claude","-p",prompt,"--allowedTools","Read","Bash(grep/wc/ls/find/head/tail/cat)","--permission-mode","acceptEdits","--add-dir",repo_dir,"--add-dir",results_dir,...])` | `prompt` interpolates `evidence[:500]` from LOW-trust scanner artifacts → diagnostic-agent prompt injection; `acceptEdits` + Bash subcommands over untrusted `repo_dir`/`results_dir` |

HTTP / URL-interpolation sinks (SSRF / path-construction):

| File:line | Sink | Interpolated value |
|---|---|---|
| `agent/__main__.py:577` | `client.get(f"{api}/installation/repositories")` | `api` from `api_base(config.github.host)` |
| `agent/publish.py:91,102,119,122,128` | `client.get/post(f"{api}/repos/{owner}/{name}"...)` | `owner/name` from `parse_owner_repo(publish.destination_repo)` (config) |
| `agent/repo_properties.py:129` | `client.get(f"{api}/repos/{owner}/{name}/properties/values")` | `owner/name` from CLI repo URL |
| `agent/issues_fetch.py:92` | `client.get(f"{api}/repos/{owner}/{name}/issues")` | `owner/name` from target repo URL |
| `agent/issues.py:241,256,268,336,382,424` | `client.get/post/patch(f"{api}/repos/{owner}/{name}/...")` | `owner/name` from target repo; `number` from issue; `body`/`title` from scan findings |
| `agent/_github_verify.py:246,285,348,460,554,578` | `client.request(f"{api_base(host)}/repos/{ref.owner}/{ref.repo}/issues/{ref.number}/...")` + GraphQL at `:460` | `ref` from CLI issue URL; host from issue URL |
| `agent/auth.py:82` | `httpx.Client(...).post(token_endpoint, ...)` | OAuth token endpoint from config |
| `agent/verify.py:647` | `f"https://{host}/{owner}/{repo}.git"` | host/owner/repo from issue URL |
| `agent/_github_verify.py:311,329,384-395` | pagination follows `Link: rel="next"` URL from GitHub response (`_next_link`) | next_url from response header over TLS — SSRF-adjacent; GitHub is the producer, TLS mitigates, but no host re-validation of the followed URL |
| `agent/verify_post.py:150-157,168-170,192` | `httpx` POST verdict comment / POST archival comment (`_ARCHIVAL_HEADER + original_body`) / PATCH reopen | `original_body` is **attacker-controllable** reconstructed issue body posted raw under agent identity (no sanitization); reopen triggered by LLM `verdict` derived from attacker comments (CWE-290, VULN-008) |

Filesystem sinks:

| File:line | Sink | Notes |
|---|---|---|
| `agent/clone.py:79,88,126,133` | `Path(clone_base_dir).resolve()`; `shutil.rmtree(target)` | clone_base from config/CLI; target derived from repo URL `_derive_repo_name` (regex-sanitized) |
| `agent/publish.py:266,341,343,391` | `tempfile.mkdtemp`; `shutil.rmtree(target)`; `shutil.copytree(results_dir,target)` | target path built from `source_owner/source_name/timestamp/commit/results_dir.name` |
| `agent/verify_resolve.py:249-252` | `shutil.rmtree(target)`; `shutil.copytree(downloaded.path, destination_dir/results_dir_name)` | `results_dir_name` from issue body marker — **regex-constrained** (`verify_extract._RE_RESULTS_DIR`) + `..`/`/`/`\` forbidden (CWE-22) |
| `agent/issues_remote_report.py:110,165,215,283` | `tempfile.mkdtemp`; `shutil.rmtree(workdir)` | workdir temp |
| `agent/audit.py:339,347` | `os.open(path,O_WRONLY|O_APPEND|O_CREAT,0o600)`; `os.fdopen` | audit JSONL path from config — mode 0o600 (VULN-013 umask hardening) |
| `agent/verify_runner.py:290` | `log_path.open("a")` | verify log path |
| `agent/manifest.py:115`, `verify_runner.py:196,206` | `json.loads(Path(...).read_text())` | schema file + kickoff payload file (agent-owned, not attacker-controlled) |
| `agent/token_client.py:97,106` | `json.loads(path.read_text())` | broker token file `{broker_token_dir}/{role}.json` |
| `agent/_llm.py:450` | `json.loads(block)` | LLM response JSON block (semi-trusted: model output) |

**No** `eval`/`exec`/`os.system`/`pickle`/`yaml.load`/SQL/template-rendering sinks anywhere in production source.

### URL-path-concatenation sweep (MANDATORY)
All `f"{api}/repos/{owner}/{name}/..."` interpolations listed above. `api`/`api_base(host)` is always derived from configured `github.host` (operator config) — never attacker-controlled. `owner`/`name` originate from operator-supplied repo/issue URLs except in **verify mode**, where `ref.owner`/`ref.repo` come from the CLI issue URL (operator-supplied) and the *contents* fetched from those repos (issue bodies/comments) are the attacker-controlled vector — see input inventory #19-23.

### Completeness cross-check (per app/module)
- `agent/clone.py` — sinks ✓ (subprocess, rmtree)
- `agent/__main__.py` — sinks ✓ (subprocess, httpx)
- `agent/runner.py` — sinks ✓ (subprocess)
- `agent/publish.py` — sinks ✓ (subprocess, httpx, rmtree, copytree)
- `agent/issues*.py` — sinks ✓ (httpx interpolation; issues_remote_report subprocess+sparse-checkout)
- `agent/verify*.py` + `_github_verify.py` — sinks ✓ (httpx interpolation; verify_resolve rmtree/copytree)
- `agent/audit.py`/`audit_extract.py` — sinks ✓ (os.open file write)
- `agent/token_client.py` — sinks ✓ (json.loads broker file)
- `agent/_llm.py` — sinks ✓ (json.loads model output)
- `agent/repo_properties.py` — sinks ✓ (httpx)
- `agent/auth.py` — sinks ✓ (httpx token endpoint)
- `harness/local_harness/clone.py`,`scan.py`,`benchmark/*` — sinks ✓ (subprocess)
- `agent/_body_reconstruct.py`,`_transient.py`,`_stream_events.py`,`manifest.py`,`skill_version.py`,`build_settings.py`,`issues_render.py`,`issues_dedup.py`,`verify_post.py`,`verify_runner.py` — no dangerous sinks (pure data transformation / SDK event rendering / JSON serialization). ✓

---

## Step 1b — Input Inventory (CRITICAL)

Trust levels: **local** = operator at the CLI (holds GitHub + Anthropic credentials); **attacker** = any party who can author/edit comments on a GitHub issue being verified (unauthenticated w.r.t. the agent); **internal** = file broker / server-side; **external** = third-party API response.

### Scan-mode inputs (`--mode=scan`) — entry point: `python -m agent --mode=scan <repo_url>` (trust: local)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 1 | CLI positional | `__main__.py:797` | `repo_url` (`args.targets[0]`) | scan flow | local |
| 2 | CLI `--config` | `config.py:319` | config path | config load | local |
| 3 | CLI `--model` | `__main__.py:551` | `model_override` | scan/publish | local |
| 4 | CLI `--clone-dir` | `__main__.py:901` | `clone_base` | clone stage | local |
| 5 | CLI `--re-clone` | `__main__.py:906` | `re_clone` | clone stage | local |
| 6 | CLI `--scan-id` | `__main__.py:914` | `scan_id` | SDK settings (OTEL attr) | local |
| 7 | CLI `--read-only`/`--no-read-only` | `__main__.py:846` | `effective_read_only` | scan prompt + tool list | local |
| 8 | CLI `--enable-bash` | `__main__.py:916` | `enable_bash` | SDK tool allow-list | local |
| 9 | CLI `--issues-target-repo` | `__main__.py:1053` | `target_repo_url` | issues stage | local |
| 10 | CLI `--app-id` | `__main__.py:679` | `audit.app_id` | audit stream | local |
| 11 | CLI `--audit-actor` | `__main__.py:681` | `audit.actor` | audit stream | local |
| 12 | CLI `--audit-events-path`/`--audit-findings-path` | `__main__.py:673-676` | audit paths | audit file write | local |
| 13 | CLI `--repo-property NAME=VALUE` | `__main__.py:712` | repo props | findings stream | local |
| 14 | Env vars `VULNHUNT_*` | `config.py:371` | config fields | config load | local |
| 15 | Env `ANTHROPIC_API_KEY` | `config.py:426` | `api_key` | SDK auth | local |
| 16 | Config TOML file | `config.py:401` | `raw` dict | config load | local |
| 17 | GitHub API response (repo custom properties) | `repo_properties.py:129` | property values | findings metadata | external |
| 18 | Scan results dir contents (LLM-generated findings) | `issues_extract.py` / `audit_extract.py` | findings | issues posting + audit | second-order (model output from scanned code) |
| 19 | Broker token file (`{broker_token_dir}/scan.json`,`reports.json`) | `token_client.py:97` | token JSON | auth | internal |

### Verify-mode inputs (`--mode=verify`) — entry point: `python -m agent --mode=verify <issue-url>...` (trust: local operator, BUT fetched issue content is attacker-controllable)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 20 | CLI positional(s) | `__main__.py:1135` | `issue_urls` (`args.targets`) | verify flow | local |
| 21 | CLI `--commit` | `__main__.py:1136` | `commit` | target clone | local |
| 22 | CLI `--scratch-dir` | `__main__.py:1111` | `scratch_dir` | verify staging | local |
| 23 | CLI `--no-post`/`--no-reopen` | `__main__.py:1138-1139` | bools | verify post stage | local |
| 24 | Issue URL → IssueRef | `_github_verify.py:174` | `ref.owner/repo/number` | REST/GraphQL fetch | local (parsed from CLI) |
| 25 | **GitHub issue body** | `_github_verify.py:259` | `FetchedIssue.body` | marker extraction + comments.md | **attacker** |
| 26 | **GitHub issue comments** | `_github_verify.py:268` (`list_comments`) | `IssueComment.body` | comments.md → verify skill | **attacker** |
| 27 | **GitHub issue events / userContentEdits** | `_github_verify.py:334` (`list_events`) + GraphQL edits | `IssueEvent`/`UserContentEdit` | body reconstruction + tamper detection | **attacker** |
| 28 | Issue-body marker `vulnfix-key` | `verify_extract.py:117` | `vulnfix_key` (16 hex) | finding identity | attacker (from issue body) |
| 29 | Issue-body marker `vulnhunt-finding-id` | `verify_extract.py:118` | `finding_id` (VULN-NNN) | finding identity | attacker |
| 30 | Issue-body marker `vulnhunt-results-dir` | `verify_extract.py:119` | `results_dir` | named-report download (`verify_resolve.stage_report`) | attacker (regex-constrained; CWE-22 guarded) |
| 31 | **Cross-repo references in comments** | `verify_refs.py` (LLM-extracted) | `repo_hint` strings | `resolve_repo_hint` → `clone_additional_repo` | **attacker** |
| 32 | GitHub verify API responses (issue/comment/event JSON) | `_github_verify.py:253,268,334` | parsed dicts | verify flow | external (attacker-shapeable) |

### Harness inputs (`harness/local_harness/`) — local CLI, trust: local

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 33 | Benchmark `source_code_url` | `harness/clone.py:10` (`parse_source_url`) | `repo_url`,`commit_hash` | clone_at_commit | local |
| 34 | Batch repo list file | `harness/config.py:39` (`BATCH_REPO_LIST_FILE`) | repo URLs | batch scan | local |
| 35 | Ground-truth / state files | `harness/config.py:13,44` | JSON state/history | benchmark tally | local |
| 36 | Harness env (model, timeouts) | `harness/config.py:21-32` | constants | scan/judge | local |

**Completeness check:** Every entry point (scan CLI, verify CLI, harness batch/benchmark CLIs) has ≥1 input. No zero-input endpoint exists. The verify-mode fetched-issue-content inputs (#25-31) are the highest-attacker-accessibility surface and are traced first in Phase 2.

---

## Step 1c — Indirect Dispatch Detection

Searched for function maps, `getattr` dispatch, callback registries, factory/builder patterns. **No security-relevant indirect dispatch found.** All `getattr(...)` hits are SDK event-object attribute access (`message.data`, `block.text`, `event.status`, etc.) for rendering/logging — not function invocation. No plugin architecture, no strategy maps keyed by user input, no `handlers[type](req)` patterns. The SDK's own `Task`/`Agent` dispatch is framework-internal (the model picks subagents; the agent code only consumes their results).

---

## Step 1d — Adjacency Map & Subgraph Partitioning

### Application Call Graph (2-level)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| scan CLI (`_amain`→`_run_scan_flow`) | #1-19 | `load_config`, `shallow_clone`, `run_vulnhunt`, `_git_context`, `publish_results`, `extract_findings`, `post_issues`, `download_latest_report`, `write_manifest` | subprocess (clone, git rev-parse), httpx (publish/issues/properties), os.open (audit) | `__main__.py`,`config.py`,`clone.py`,`runner.py`,`publish.py`,`issues*.py`,`audit.py` |
| verify CLI (`_amain_verify`→`verify.run_verify`) | #20-32 | `run_verify`, `get_issue`/`list_comments`/`list_events` (ghv), `extract_markers`, `build_narrative`, `resolve_repo_hint`, `clone_target_repo`/`clone_additional_repo`, `stage_report`/`download_named_report`, `run_verify_session`, `post_disposition` | httpx (ghv REST/GraphQL), subprocess (clone, sparse-checkout, git fetch/checkout), rmtree/copytree (stage_report) | `verify.py`,`_github_verify.py`,`verify_extract.py`,`verify_refs.py`,`verify_resolve.py`,`verify_runner.py`,`verify_post.py`,`clone.py`,`issues_remote_report.py`,`_llm.py` |
| harness batch/benchmark | #33-36 | `clone_at_commit`, `shallow_clone`, `run_scan`, `judge` | subprocess (git, agent CLI) | `harness/local_harness/clone.py`,`scan.py`,`batch/*`,`benchmark/*` |

### Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| config loader | configuration | `agent/config.py` |
| URL helpers | token injection + redaction | `agent/_url.py` |
| GitHub shared helpers | API base, owner/repo parse | `agent/_github.py` |
| auth / token client | OAuth + broker tokens | `agent/auth.py`, `agent/token_client.py` |
| audit writer | JSONL emission | `agent/audit.py`, `agent/audit_extract.py` |
| SDK settings builder | sandbox/env config | `agent/build_settings.py` |
| LLM helper | constrained SDK call (dedup/refs) | `agent/_llm.py` |
| stream events | SDK event rendering | `agent/_stream_events.py`,`_transient.py` |
| manifest writer | scan_manifest.json | `agent/manifest.py` |

### Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-1 (scan) | #1-19 | `--mode=scan` | `__main__.py`(scan path),`clone.py`,`runner.py`,`publish.py`,`issues.py`,`issues_fetch.py`,`issues_extract.py`,`issues_render.py`,`issues_dedup.py`,`issues_remote_report.py`,`repo_properties.py` | config,_url,_github,auth,token_client,audit,build_settings,manifest |
| SG-2 (verify) | #20-32 | `--mode=verify` | `verify.py`,`_github_verify.py`,`verify_extract.py`,`verify_refs.py`,`verify_resolve.py`,`verify_runner.py`,`verify_post.py`,`_body_reconstruct.py`,`clone.py`,`issues_remote_report.py`,`_llm.py` | config,_url,_github,auth,token_client,audit,build_settings |
| SG-3 (harness) | #33-36 | harness batch/benchmark | `harness/local_harness/clone.py`,`scan.py`,`batch/run.py`,`batch/utils.py`,`benchmark/*.py` | (none shared with agent) |

SG-1 and SG-2 share `clone.py` + `issues_remote_report.py` (app-specific, not shared-infra) — they could be merged, but the attacker profile differs fundamentally (scan=local-only inputs; verify=attacker-controllable fetched content), so they are kept separate for Phase 2 tracing clarity. No partition exceeds 20 inputs / 15 files. No pathological partitions.

### Production Reachability Annotation

- **SG-1 (scan):** `PRODUCTION` — reached via `python -m agent --mode=scan`; no env gate. Route mount: `__main__.py:1219` `main()` → `asyncio.run(_amain(args))` (`__main__.py:1298`).
- **SG-2 (verify):** `PRODUCTION` — reached via `python -m agent --mode=verify`; no env gate. Route mount: `__main__.py:1296` → `asyncio.run(_amain_verify(args))`.
- **SG-3 (harness):** Self-described "Dev-only harness" (`harness/pyproject.toml:8`) / "test harness" (`harness/config.py:1`). It is a local operator-run CLI (not a network service). Per the run clarification it is in-scope as first-party source. Annotated `PRODUCTION (local dev tooling)` — reachable by an operator invoking `harness/local_harness/batch/run.py` or `benchmark/run.py`; no auth boundary of its own. **Dominant risk is not "dev-only" in impact:** `scan.py:206` launches a `claude` agent with `Read/Write/Edit/Bash/Agent` + `--permission-mode acceptEdits` over cloned untrusted repos, so any scanned repo's author is an attacker via prompt injection (see SG-3 attacker profile below).

### Partition coverage check (per app)
- `vulnhunter-agent/agent/` → covered by SG-1 + SG-2. ✓
- `harness/local_harness/` → covered by SG-3. ✓
- `vulnhunter-agent/vulnhunter/app.py` — stub `main()` printing "Hello" (`vulnhunter/__init__.py` version only); no inputs, no sinks. Synthetic no-input entry point; not partitioned (package metadata only). ✓

---

## Step 1e — Authorization & Classification Gate Audit

Searched `.contains(`/`includes(`/`indexOf(`/`has(` in auth/access-control modules. The codebase has **no application-level authorization layer** of its own — it is a CLI that authenticates to GitHub/Anthropic using operator-supplied tokens. Relevant gate logic found:

- `agent/_url.py:63` `_path_is_authorized` — prefix-membership check for token-path scoping (confused-deputy guard). Uses normalized path `==` or `startswith(prefix + "/")` — **correctly anchored**, not substring. Not a bypass candidate.
- `agent/verify_resolve.py:89-100` `resolve_repo_hint` — host allow-list check (`host in allowed`) using a `set` membership test, not substring. Correct.
- `agent/__main__.py:602` `_is_pat_on_app_endpoint` — substring `in` test on GitHub response body, but classifies a *response*, not an attacker input. Not a gate.
- No `.contains`-on-String allowlist loading, no reversed `input.contains(allowlistValue)`, no ambiguous tenant/category classification. **No CANDIDATE gate-logic entries.**

---

## Step 1f — Authentication Path Enumeration

- **Scan mode auth:** `agent/auth.py:82` posts to OAuth `token_endpoint` (bedrock_oauth mode) → bearer token forwarded to SDK (`build_settings.py:98` `ANTHROPIC_AUTH_TOKEN`). In `api_key` mode, `ANTHROPIC_API_KEY` from config/env (`build_settings.py:110`). GitHub auth via `scan_token`/`reports_token` injected as basic-auth by `inject_token` (`_url.py:80`) only when host matches. No unverified-identity branch.
- **Verify mode auth:** same token manager; GitHub REST/GraphQL auth via `BrokerTokenAuth`/bearer. The *issue content* fetched after auth is attacker-controllable but the auth itself is always token-bound.
- **`bypass`/`skip auth`/`no token` comment search:** only hits are prose comments (`__main__.py:843` "bypass main()" re: programmatic callers; `config.py:97` proxy bypass; `verify_resolve.py:144` "attaches no token"; `_llm.py:275` `permission_mode="bypassPermissions"`). The `_llm.py` bypass is **safe**: `tools=[]`, `allowed_tools=[]`, `skills=[]`, `setting_sources=[]`, temp cwd — no tools available to bypass. **No auth-bypass path candidates.**

---

## Step 2 — Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=scan` (SG-1) | NONE (CLI; operator invokes locally with tokens) | NONE (no inbound credential verified by audited code) | NONE |
| `--mode=verify` (SG-2) | NONE (CLI; operator invokes locally) | NONE (GitHub token authenticates *to GitHub*, but does not bind a verified caller identity for the agent's decisions) | NONE |
| harness (SG-3) | NONE | NONE | NONE |

- **Attacker profile (per row):** all three fields NONE → any party that can reach the entry point. For scan that is the local operator. For **verify**, "reach" = ability to influence the GitHub issue content fetched by the operator's run → **any commenter/author on the targeted GitHub issue** is an attacker w.r.t. inputs #25-31. For **harness (SG-3)**, "reach" = any author of a repo the operator points the harness at — the cloned repo's content is the attack input (prompt-injection into the `claude` agent that runs with `acceptEdits` + Bash/Write/Edit).
- **Attacker controls (verify):** issue body, comments, events/edits (#25-27); the three markers (#28-30); cross-repo reference hints embedded in comments (#31). These flow into: the verify skill's `comments.md` (prompt-injection vector into the LLM verifier — `verify_extract.py` wraps in `BEGIN/END UNTRUSTED` + nonce-less for `issues_extract.py`'s report prompt), `results_dir_name` (path to download — CWE-22 guarded by `verify_extract._RE_RESULTS_DIR`), `repo_hint` (clone target — CWE-918 SSRF guarded by host allow-list, CWE-441 confused-deputy guarded by token path prefixes). Additional verify-side sinks: `_github_verify.py:311` follows GitHub's `Link: rel="next"` URL without host re-validation; `verify_post.py:168-170` posts raw attacker `original_body` as an archival comment under the agent's GitHub identity; `verify_post.py:192` reopens issues on LLM `verdict` shaped by attacker comments (CWE-290, VULN-008).
- **Attacker controls (harness):** the scanned repo's source + any `*_VULNHUNT_RESULTS_*` filenames it emits; `REPO_LIST.txt`/benchmark-JSON `source_code` URLs (MEDIUM, disk-tamperable). These reach: the `claude` agent prompt + `cwd`/`--add-dir` (scan.py:206), `shutil.rmtree`/`copytree` over `os.listdir(clone_dir)` entries (scan.py:88, utils.py:72), and git argv (`clone.py:69,74,95,103,136` — no `--` separator).
- **Attacker does NOT control:** `api_base`/`github.host`, token values, configured `destination_repo`/`branch`, `repo_aliases`, `allowed_clone_hosts`, `token_path_prefixes`, OAuth client credentials, sandbox paths, hardcoded harness constants.
- **Existing attacker capabilities (Gate 3 baseline):** For verify, a binding-accepted caller (i.e. an allowed commenter) can already post arbitrary prose and markers on the issue, which the operator's verify run will fetch and feed to the LLM. The documented contract does not authenticate issue authorship (`verify_resolve.py:218-232` accepted-risk note, CWE-345): the verdict is advisory unless a wrapping layer constrains issue authorship. No capability is pre-derived from missing auth.

---

## Step 3 — Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI → process | `__main__.py:1219` `main()` | argv, env, TOML | argparse validation; `_validate_modes`; SHA regex for `--commit` |
| Operator config → agent | `config.py:load_config` | TOML + env | required-field checks; host/path validation in `_validate_token_compatibility` |
| GitHub API → agent (scan) | `repo_properties.py:129`, `issues_fetch.py:92` | REST JSON | best-effort; property fetch failures downgrade to blank |
| **GitHub issue → agent (verify)** | `_github_verify.py:240-348` | issue body/comments/events | markers regex-constrained; `..`/`/`/`\` forbidden; host allow-list for clone hints; token path-prefix scoping |
| **Comment text → LLM verifier** | `verify_extract.py` (comments.md), `verify_refs.py`, `issues_extract.py` | attacker prose | `issues_dedup.py:147-162` uses nonce `<untrusted-data>` envelope (strong); `verify_refs.py:132` uses literal `BEGIN/END COMMENTS` (neutralized upstream); **`issues_extract.py:200-206` uses only literal `BEGIN/END REPORT` markers with no untrusted-data envelope and no explicit "treat as data" system-prompt instruction — weakest boundary, prompt-injection candidate** |
| Agent → git (clone/fetch) | `clone.py:118`, `verify_resolve.py:148` | URL+token | `--` end-of-options; `_reject_option_like`; `_COMMIT_SHA_RE`; absolute git path — **these guards are absent in `harness/local_harness/clone.py`** (no `--`, no SHA regex) |
| **Scanned repo → claude agent (harness)** | `harness/local_harness/scan.py:206-224` | untrusted repo content + `*_VULNHUNT_RESULTS_*` filenames | `--permission-mode acceptEdits` auto-approves; `--add-dir folder_path`+parent grants fs access; **no sandbox, no content validation** → prompt-injection-to-Bash surface |
| Agent → filesystem (results/audit) | `audit.py:339`, `publish.py:343`, `verify_resolve.py:252` | paths from config/markers | mode 0o600 audit; regex on results_dir_name; temp workdirs |
| Token broker → agent | `token_client.py:97` | JSON files | read from configured dir; never logged (`redact`) |
| Operator → GitHub (push) | `publish.py:283-379` | results dir + config | token compatibility check; `inject_token` host-match |

---

## Step 4 — Build-Time Code Swapping Detection

Checked `install.sh`, `Makefile`, `Dockerfile`, `pyproject.toml`. `install.sh` copies skill markdown directories (`vulnhunt`, `vulnhunt-fix-verify`, `vulnhunter-fix`) into `~/.claude/skills/` — these are **skill definitions (documentation/prompt), not production Python source under audit**. No `cp`/`rsync`/`ln -s` swaps production Python between prod/mock variants. No parallel `prod-impl`/`mock-impl` directory structures. **No build-time code swapping.** The Python source read during this audit is the production variant.

---

## Summary for Phase 2

- **Highest-priority trace surface (SG-3, harness):** `harness/local_harness/scan.py:206-224` — `claude` agent with `Read/Write/Edit/Bash/Agent` + `--permission-mode acceptEdits` over a **cloned untrusted repo** and its parent. Any scanned-repo author is an attacker via prompt injection → arbitrary Bash execution / host file writes with zero human confirmation. Companion sinks in the same partition: `clone.py:69,74,95,103,136` git **argument injection** (no `--` separator, no SHA regex) and `shutil.rmtree(target_dir)`/`os.path.join(BASE,name)` **path traversal** via unsanitized `repo_name`/`commit_hash` (clone.py:10-25, run.py:84, batch/run.py:54); `scan.py:88,108` + `batch/utils.py:72-73` `shutil.rmtree`/`copytree` over `os.listdir(clone_dir)` entries (symlink-to-dir hazard). `analyze_misses.py:262-280` is a weaker variant (Read + Bash subcommands, still `acceptEdits`, `evidence` from untrusted artifacts in the prompt).
- **High-priority trace surface (SG-2, verify):** attacker-controllable GitHub issue content (#25-31) flowing to (a) LLM verifier (prompt injection — note `issues_extract.py`'s weaker boundary vs `issues_dedup.py`'s nonce envelope), (b) `results_dir_name` path download (CWE-22, guarded by `verify_extract._RE_RESULTS_DIR` — but validation lives in a different module from the `shutil.rmtree`/`rglob` consumers), (c) `repo_hint` clone resolution (CWE-918 SSRF + CWE-441, guarded), (d) `verify_post.py:168-170` raw `original_body` archival comment under agent identity, (e) `verify_post.py:192` reopen-on-LLM-verdict (CWE-290/VULN-008), (f) `_github_verify.py:311` `Link: rel="next"` pagination URL followed without host re-validation.
- **Secondary (SG-1, scan):** subprocess argv construction (CWE-88 guards present — `--` + `_reject_option_like` + `_COMMIT_SHA_RE`), publish path construction, audit file permissions (CWE-732, mode 0o600 present), token redaction (CWE-532, pattern-based residual VULN-012).
- **Consistency gap:** the agent layer (`agent/clone.py`) hardens git argv with `--` + SHA regex; the harness layer (`harness/local_harness/clone.py`) does not, despite handling the same attacker-influenceable clone inputs. Phase 2 should confirm whether the harness gaps are reachable by a non-operator attacker (repo-name/`source_code` crafting).
- **Notable accepted risks (documented in-code):** CWE-345 (verify verdict authenticity not enforced in-process — `verify_resolve.py:218-232`); CWE-532 residual (redaction pattern-based — `_url.py:46`); CWE-290 verdict-to-reopen (VULN-008, `verify_post.py`).
