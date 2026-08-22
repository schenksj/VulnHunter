# Phase 1: Reconnaissance — Attack Surface Report

**Scan target**: `/Users/schenksj/tmp/x/vulnhunter` (VulnHunter — agentic AI security scanner suite)
**Scan date**: 2026-07-17

---

## Languages & Frameworks

**Languages**: Python 3.11+ (production), POSIX shell (install/uninstall/fix helper scripts). One Go fixture (`vulnhunter-fix/tests/graph_fixtures/go/sample_auth.go`) is test-only, excluded.

**Frameworks / libraries**:
- `argparse` — CLI parsing across all entry points
- `httpx` — GitHub REST/GraphQL API client (sync + async)
- `claude_agent_sdk` (`ClaudeAgentOptions`, `ClaudeSDKClient`) — launches Claude Code sessions (scan + verify)
- `tomllib` — config parsing
- `subprocess` — git clone/fetch/checkout/push, `gh`/`git --version` probes, Claude Code launch
- `tenacity` — retry loops
- `jsonschema` — validation of scan manifests / findings / verdicts
- `pyyaml`-free; serialization is JSON only
- OpenTelemetry (resource attributes only)

**Module / package structure** (production, tests/cache/egg-info excluded):
- `vulnhunter-agent/agent/` — headless scanner runtime (the primary attack surface)
- `vulnhunter-agent/vulnhunter/` — `app.py` thin launcher
- `vulnhunter-fix/vulnhunter_fix/` — graph build/query/fallback + delivery helpers
- `vulnhunter-fix/scripts/` — ~30 CLI gate/validation/lint scripts (argparse + `sys.argv`)
- `harness/local_harness/` — batch + benchmark driver, clone/scan wrappers
- repo-root shell: `install.sh`, `uninstall.sh`; `vulnhunter-fix/scripts/*.sh`

---

## Step 1a: Sink Inventory

Sink patterns grepped across all production `.py` (tests excluded). Locations are file:line.

### Command execution (subprocess)
| Sink | Location | Notes |
|---|---|---|
| `subprocess.run([git,"clone",...])` | `vulnhunter-agent/agent/clone.py:118` | argv list; `effective_url` (attacker repo URL) passed after `--` separator; CWE-88 guard `_reject_option_like` at clone.py:109 |
| `subprocess.run([git,"remote","set-url",...])` | `vulnhunter-agent/agent/clone.py:148` | scrubs token from `.git/config`; static argv |
| `subprocess.run([git,"rev-parse","HEAD"])` | `vulnhunter-agent/agent/clone.py:224` | static argv |
| `subprocess.run([git,"fetch",...,effective_url,commit])` | `vulnhunter-agent/agent/clone.py:250` | `--` separator; commit validated hex SHA at :205 |
| `subprocess.run([git,"checkout","--detach",commit])` | `vulnhunter-agent/agent/clone.py:275` | commit validated hex SHA |
| `subprocess.run(cmd,...)` (git publish) | `vulnhunter-agent/agent/publish.py:170` | `_run()` swaps in absolute git path; static argv built by callers |
| `subprocess.run([git,"fetch",...])` | `vulnhunter-agent/agent/publish.py:298` | publish-stage fetch of destination repo |
| `subprocess.run(cmd,...)` | `vulnhunter-agent/agent/issues_remote_report.py:69` | `_run()` — **no** `_GIT_EXECUTABLE` swap; argv static lists; `sparse_path` (from repo URL) interpolated into `sparse-checkout set --no-cone f"/{sparse_path}/*"` at :128 |
| `subprocess.run([...])` | `vulnhunter-agent/agent/__main__.py:412` | git metadata probe |
| `subprocess.run([...])` | `vulnhunter-agent/agent/runner.py:375` | git context probe |
| `subprocess.run(["git",...])` ×9 | `harness/local_harness/clone.py:31,65,69,74,79,95,103,136,140` | clone/init/remote/checkout; repo URL + target dir are CLI-derived |
| `subprocess.Popen(...)` | `harness/local_harness/scan.py:206` | launches the agent over a repo; args from harness CLI/config |
| `subprocess.check_output/run` ×9 | `vulnhunter-fix/scripts/preflight.py:71,90,105,154,189,198,227,231,245` | `git`/`gh`/`claude --version`, status checks; static argv |
| `os.execv(_VENV_PY,...)` | `vulnhunter-fix/scripts/_skill_bootstrap.py:57` | re-exec bootstrap with `sys.argv` |

No `shell=True` anywhere in production. No `eval`/`exec`/`pickle`/`yaml.load` in production.

### HTTP clients (SSRF / write sinks)
| Sink | Location | Notes |
|---|---|---|
| `httpx.Client(...).get/post` | `vulnhunter-agent/agent/publish.py:84,91,102,119,122,128,135` | URL `f"{api}/repos/{owner}/{name}"` — owner/name from `parse_owner_repo(destination_repo)` (config) |
| `httpx.AsyncClient` | `vulnhunter-agent/agent/verify_post.py:108` | posts verify verdict comments to GitHub issues |
| `httpx.AsyncClient` | `vulnhunter-agent/agent/_github_verify.py:195,241,269` | GraphQL edits lookup |
| `httpx.AsyncClient` POST/PATCH/GET | `vulnhunter-agent/agent/issues.py:241,255,267,268,335,381,423` | `f"{api}/repos/{owner}/{name}/issues[/{number}/comments]"` — owner/name/number parsed from repo/issue URL |
| `httpx.Client(verify=...)` | `vulnhunter-agent/agent/__main__.py:576` | PAT-on-app endpoint probe |
| `httpx` in `_llm.py` | via `ClaudeAgentOptions` at `vulnhunter-agent/agent/_llm.py:270` | one-shot LLM judge prompt |

### Filesystem sinks (path traversal / unsafe write / rmtree)
| Sink | Location | Notes |
|---|---|---|
| `shutil.rmtree(target)` | `vulnhunter-agent/agent/clone.py:88,126,133` | target = `base / _derive_repo_name(repo_url)` (sanitized regex :52) |
| `shutil.rmtree(target)` / `copytree` | `vulnhunter-agent/agent/publish.py:341,343` / `:391` | results_dir → destination; paths from config |
| `shutil.copytree(downloaded.path, target)` | `vulnhunter-agent/agent/verify_resolve.py:252` | `target = destination_dir / results_dir_name` — **results_dir_name from GitHub issue body (attacker-authored)**; path-traversal blocked by `verify_extract._RE_RESULTS_DIR:88` regex; verdict-skewing accepted risk (docstring :218-232, CWE-345) |
| `shutil.rmtree(workdir)` | `vulnhunter-agent/agent/issues_remote_report.py:56,165,283` | temp workdirs |
| `shutil.rmtree(full_path)` / `os.remove` | `harness/local_harness/scan.py:88,92,108,112` | cleanup of clone/log paths |
| `shutil.rmtree/copytree` | `harness/local_harness/clone.py:57,91,130` / `harness/local_harness/batch/utils.py:72,73` | target dir from CLI; **no URL scheme validation** in harness `clone.py` (`file://`/`ssh://`/local paths accepted); `commit_hash` interpolated into `git fetch origin <commit_hash>` (`clone.py:75`) and `git checkout <commit_hash>` (`:104`) **with no hex-SHA validation** (contrast `agent/clone.py:205`); `rmtree`/`copytree` `dst=upload_dir/rdir` where `rdir` from `os.listdir` of scanned-repo result dirs (second-order crafted name, `batch/utils.py:70-73`) |
| `worktree / file` open | `vulnhunter-fix/scripts/validate-verification.py:100,104` | **`file` extracted from PR body via `CITATION_RE=([^:()]+):(\d+)` (:49)** → `p=worktree/file` → `p.open("r")` — **path-traversal candidate via second-order PR-body input** |
| `grep -E pattern root` | `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127-130` | `pattern=rf"\b{re.escape(symbol_name)}\s*\("` — `re.escape` defends; `symbol_name` from graph/scan findings |
| `os.replace(tmp,final)` | `vulnhunter-agent/agent/manifest.py:105` / `harness/local_harness/config.py:61` | atomic write; final path operator-configured |

### Deserialization (JSON)
| Sink | Location | Notes |
|---|---|---|
| `json.loads(line)` ×3 | `harness/local_harness/scan.py:128,154,247` | agent SDK event stream from subprocess stdout |
| `json.loads(text)` | `harness/local_harness/benchmark/judge.py:142` | LLM judge response |
| `json.loads(...)` | `vulnhunter-agent/agent/_llm.py` (via `_extract_json_block:203`) | LLM JSON output for issues_dedup |
| `json.loads(path.read_text())` | `vulnhunter-fix/scripts/cluster_score.py:157`, `sweep-root-causes.py:116,127,150`, `validate-*.py`, `vulnhunter_fix/graph/query.py:35`, `build.py:89` | scan-result / manifest files (second-order from scanned repo + LLM) |
| `json.loads(path.read_text())` | `vulnhunter-agent/agent/verify_runner.py:196,206` | manifest + schema |

### URL/path-concatenation sinks (SSRF / path traversal)
| Sink | Location | Concatenated vars |
|---|---|---|
| `f"{api}/repos/{owner}/{name}"` | `publish.py:91,102,119,128`; `issues.py:241,255,267,335,381,423` | owner/name from `parse_owner_repo` (repo/issue URL) |
| `f"{api}/repos/{owner}/{name}/issues/{number}/comments"` | `issues.py:423`, `verify_post.py` | number from issue URL |
| `sparse-checkout set --no-cone f"/{sparse_path}/*"` | `issues_remote_report.py:128` | sparse_path = `f"{source_owner}/{source_name}"` from repo URL |
| `"https://github.com/${FORK_FULL}.git"` (shell) | `vulnhunter-fix/scripts/clone_repo.sh:96,108` | FORK_FULL from REPO_URL arg via sed |
| `destination_dir / results_dir_name` | `verify_resolve.py:249` | results_dir_name from issue body |
| `base / _derive_repo_name(repo_url)` | `clone.py:81` | repo_url from CLI |

### Prompt-injection sinks (LLM)
| Sink | Location | Notes |
|---|---|---|
| `prompt = _build_vulnhunt_prompt(clone_dir,...)` → `ClaudeSDKClient(cwd=clone_dir)` | `runner.py:656,680-702` | clone_dir contains attacker-controlled repo content; model reads repo files |
| `client.query(prompt)` (verify) | `verify_runner.py:296` | cwd = scratch dir with attacker-authored `comments.md` + report + repo content |
| `_send_prompt(...)` LLM judge | `_llm.py:270` | issues_dedup semantic matching |

### Completeness cross-check (per app/module)
- **vulnhunter-agent/agent/** — sinks enumerated above (subprocess, httpx, rmtree, prompt). PASS.
- **vulnhunter-agent/vulnhunter/app.py** — 87-line launcher, no sinks. PASS (no-input module).
- **vulnhunter-fix/vulnhunter_fix/** — `delivery.py`, `graph/{build,config,fallback,query,schema}.py`: json.loads on graph cache; no network/subprocess. PASS.
- **vulnhunter-fix/scripts/** — preflight subprocess; validators json.loads; `build_graph.py`, `parse_results.py`, `sweep-root-causes.py`, `cluster_score.py` read result files. PASS.
- **harness/local_harness/** — clone.py/scan.py subprocess + rmtree; batch/utils copytree; benchmark json.loads + judge LLM. PASS.

No app/module has zero sinks where sinks were expected. The `issues_remote_report._run` (`:69`) is the only subprocess site that does **not** swap in the absolute `_GIT_EXECUTABLE` (Bandit B607 residual) — argv is a static list, so no injection, but flagged for Phase 2 confirmation.

---

## Step 1b: Input Inventory

41 inputs across 4 entry-point groups. Trust levels: `local` = operator CLI; `config` = config-file/env (deployment-adjacent); `second-order` = derived from an external service the attacker can influence; `internal` = queue/peer.

### Group A — vulnhunter-agent CLI (`python -m agent`, `__main__.py`)
| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional | `__main__.py:109` (`targets`) | `args.targets[0]` (repo URL) | `--mode=scan` | local |
| 2 | CLI positional | `__main__.py:109` (`targets`) | `args.targets` (issue URLs) | `--mode=verify` | local |
| 3 | CLI flag | `__main__.py:117` | `args.config` | both modes | local |
| 4 | CLI flag | `__main__.py:122` | `args.model` | both | local |
| 5 | CLI flag | `__main__.py:131` | `args.clone_dir` | scan | local |
| 6 | CLI flag | `__main__.py:136` | `args.re_clone` | scan | local |
| 7 | CLI flag | `__main__.py:141` | `args.scan_id` | scan | local |
| 8 | CLI flag | `__main__.py:197` | `args.issues_target_repo` | scan | local |
| 9 | CLI flag | `__main__.py:252` | `args.commit` (SHA) | verify | local |
| 10 | CLI flag | `__main__.py:258` | `args.scratch_dir` | verify | local |
| 11 | CLI flag | `__main__.py:237` | `args.enable_bash` | scan | local |
| 12 | CLI flag | `__main__.py:219` (`--read-only`/`--no-read-only`) | `args.read_only` | scan | local |
| 13 | CLI flag | `__main__.py:317`+ | `args.audit_events_path/findings_path` | both | local |
| 14 | CLI flag | `__main__.py:296` group | `args.audit_*` toggles | both | local |
| 15 | env var | `config.py:324` | `VULNHUNT_AGENT_CONFIG` | config load | config |
| 16 | env var | `config.py:371` | `VULNHUNT_<SECTION>_<KEY>` (all config fields) | config load | config |
| 17 | env var | `config.py:426` | `ANTHROPIC_API_KEY` | auth | config |
| 18 | config file | `config.py:392` (`load_config`, tomllib) | `raw[...]` → AgentConfig | config load | config |
| 19 | second-order: GitHub API JSON | `publish.py:91,102,108` | `owner_type`/repo existence | ensure_destination_repo | second-order |
| 20 | second-order: GitHub issue body | `verify_extract.py:117-133` | `vulnfix_key`, `finding_id`, `results_dir` | verify extraction | second-order |
| 21 | second-order: GitHub comment bodies | `verify_extract.py:200-215` | `comments` list | comments.md | second-order |
| 22 | second-order: published report dir name | `verify_resolve.py:249` | `results_dir_name` | stage_report | second-order |
| 23 | second-order: scanned repo file content | `runner.py:656` (prompt) | repo files | scan session | second-order |
| 24 | second-order: GitHub issue number | `issues.py:381,423` | `number` | issue posting | second-order |
| 25 | second-order: owner/name from URL | `_github.py:35` (`parse_owner_repo`) | `owner`,`name` | clone/publish/issues | second-order |
| 26 | second-order: LLM JSON output | `_llm.py:203`+`issues_dedup.py:319` | dedup entries | issue dedup | internal |

### Group B — vulnhunter-fix CLI scripts (`scripts/*.py`, argparse + `sys.argv`)
| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 27 | CLI args | `preflight.py:154+`; `run-gates.py:246`; `build_graph.py:107`; `parse_results.py:369`; `sweep-root-causes.py:347`; `validate-*.py`; `cluster_score.py:149`; `worktree-reset.py:143`; `check-*.py`; `pr-body-check.py:139`; `compute-completeness-tier.py:228`; `parse-tier-judgment.py:87`; `crypto-trust-chain-checkers.py:352` | argparse `Namespace` (paths, branch, base_ref, findings paths) | each script `main(sys.argv)` | local |
| 28 | config file | `vulnhunter-fix/config.json` (`collaborators.json`) | read by `clone_repo.sh:61` + scripts | fix flow | config |
| 29 | second-order: scan-result/finding JSON | `parse_results.py:373`; `sweep-root-causes.py:116`; `validate_findings_draft.py`; `build_graph.py` | file contents | validators | second-order |

### Group C — harness CLIs (`harness/local_harness/`)
| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 30 | CLI args | `batch/run.py:135` (argparse) | repo list, output dir, concurrency | `batch-run` | local |
| 31 | CLI args | `benchmark/run.py:348` | targets, config | `benchmark-run` | local |
| 32 | CLI args | `benchmark/analyze_misses.py:355` | paths | `analyze-misses` | local |
| 33 | repo list file | `batch/REPO_LIST.txt` | repo URLs | batch | config |
| 34 | second-order: agent stdout JSON | `scan.py:128,154,247` | `event` | scan driver | second-order |
| 35 | second-order: scan-result JSON | `benchmark/run.py:59,101`; `analyze_misses.py:450`; `finding_history.py:19` | findings | benchmark | second-order |
| 36 | second-order: LLM judge JSON | `benchmark/judge.py:142` | judgments | judge | internal |

### Group D — shell scripts
| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 37 | CLI positional | `clone_repo.sh:8-9` | `REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix` | `clone_repo.sh` | local |
| 38 | CLI positional | `setup_worktree.sh:26-28` | `KEY`, `SLUG`, `BASE_BRANCH` | `setup_worktree.sh` | local |
| 39 | CLI positional | `check_repo_access.sh:8` | `REPO_URL` | `check_repo_access.sh` | local |
| 40 | CLI/env | `detect_mode.sh:41-42` | `TARGET_REPO`, `RESULTS_PATH` | `detect_mode.sh` | local |
| 41 | env var | `install.sh:6,12`; `clone_repo.sh:15,26`; `preflight.py:287` | `HOME`, `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR`, cloud LLM env vars | install/scripts | config |

### Zero-input endpoints (CWE-306 candidates)
None. Every entry point accepts at least one input.

---

## Step 1c: Indirect Dispatch Detection

- **Claude SDK session dispatch** (`runner.py:1014`, `verify_runner.py:295`): `ClaudeSDKClient(options)` + `client.query(prompt)` — the SDK dynamically selects tools/skills from `setting_sources=["user","project","local"]` and `skills="all"`. Tool dispatch is model-selected at runtime; the model reads attacker-controlled repo content and may invoke `Read`/`Grep`/`Glob`/`Write`/`Edit` (and `Bash` only when `--enable-bash`, scan) against paths under `cwd`. Flagged **indirect dispatch** — Phase 2 must treat the model's tool calls as attacker-reachable via prompt injection from repo content.
- **Gate orchestrator dispatch** (`vulnhunter-fix/scripts/run-gates.py:246`): argparse selects which gate script to invoke; gates are run as subprocesses (`subprocess.run([sys.executable, script, ...])`). Static gate table.
- **Graph language fallback** (`vulnhunter_fix/graph/fallback.py:26-30`): regex-per-language function extraction; no runtime callable dispatch.
- **Strategy/registry maps**: none found beyond the above. No `getattr`-driven handler tables in production.

---

## Step 1d: Adjacency Map & Subgraph Partitioning

### 1. Application Call Graph (2 levels)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| `--mode=scan <repo>` | #1,#5,#6,#8,#11,#12,#15-18,#23,#25 | `shallow_clone`→`inject_token`; `run_vulnhunt`→`_build_vulnhunt_prompt`,`_run_scan_session`(SDK); `publish_results`→`ensure_destination_repo`,`_run`(git); `issues._create_issue` | subprocess(clone/fetch/checkout/push), httpx(GitHub), rmtree, prompt-injection | clone.py, _url.py, runner.py, publish.py, _github.py, issues.py, _llm.py |
| `--mode=verify <issue-urls>` | #2,#9,#10,#15-18,#20-22,#24,#25 | `verify.run_verify`→`verify_extract.extract`, `verify_resolve.stage_report`→`download_named_report`, `verify_runner._run_verify_session`(SDK), `verify_post.post` | subprocess(clone/sparse-checkout/fetch), httpx(GraphQL/POST), copytree(path from issue body), prompt-injection | verify.py, verify_extract.py, verify_resolve.py, issues_remote_report.py, verify_runner.py, verify_post.py, _github_verify.py, clone.py |
| fix scripts `main(argv)` | #27,#28,#29 | per-script helpers; `build_graph`→`graph.build`/`query`; `validate-*`→jsonschema | subprocess(git probes), json.loads, file writes | scripts/*.py, vulnhunter_fix/graph/* |
| harness batch/benchmark | #30-36 | `clone_repo`→subprocess; `scan`→`Popen`; `judge`→`_send_prompt`(LLM) | subprocess, json.loads, rmtree, LLM prompt | harness/local_harness/{clone,scan,batch,benchmark}/*.py |

### 2. Shared Infrastructure Catalog (factored out — not partition-coupling)

| Module | Role | Files |
|---|---|---|
| `_url` | token injection + redaction (CWE-441/532) | `agent/_url.py` |
| `_github` | URL parse, api_base, timestamp | `agent/_github.py` |
| `auth` / `token_client` | credential/token management | `agent/auth.py`, `agent/token_client.py` |
| `config` | TOML+env config loader | `agent/config.py` |
| `build_settings` | Claude SDK settings JSON | `agent/build_settings.py` |
| `_stream_events` / `audit` | logging/audit emission | `agent/_stream_events.py`, `agent/audit.py`, `agent/audit_extract.py` |
| `_transient` | transient-error classification | `agent/_transient.py` |
| jsonschema validators | finding/manifest/verdict validation | `vulnhunter-fix/scripts/validate-*.py` |
| `graph` package | call-graph build/query (file-based) | `vulnhunter_fix/graph/*` |

### 3. Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Markers |
|---|---|---|---|---|---|
| SG-1 (scan) | #1,#5,#6,#8,#11,#12,#19,#23,#25 | `--mode=scan` | clone.py, runner.py, publish.py, issues.py, _github.py, _github_verify.py, verify_post.py | _url, auth, config, build_settings, audit | — |
| SG-2 (verify) | #2,#9,#10,#20,#21,#22,#24,#25 | `--mode=verify` | verify.py, verify_extract.py, verify_resolve.py, issues_remote_report.py, verify_runner.py, verify_post.py, _github_verify.py | _url, auth, config, build_settings, audit | — |
| SG-3 (fix-scripts) | #27,#28,#29 | `scripts/*.py main(argv)` | scripts/*.py, vulnhunter_fix/{delivery,graph/*}.py | jsonschema validators | — |
| SG-4 (harness) | #30-36 | `batch-run`, `benchmark-run`, `analyze-misses` | harness/local_harness/{clone,scan,batch,benchmark}/*.py | config, audit | — |
| SG-5 (shell) | #37-41 | `*.sh` | install.sh, clone_repo.sh, setup_worktree.sh, detect_mode.sh, check_repo_access.sh | — | — |

### 4. Pathological partition check
- SG-1 and SG-2 share `clone.py`, `_url.py`, `verify_post.py`, `_github_verify.py` — they are merged by the union-find rule **except** that the shared modules are in the Shared Infrastructure Catalog / are defensive utilities, and the scan vs verify flows diverge at distinct orchestrators (`runner.run_vulnhunt` vs `verify.run_verify`). Kept separate for trace coherence; both are ≤8 inputs and ≤7 files — not oversized.
- No partition exceeds 20 inputs or 15 files. No single non-shared function connects all entry points. No SEQUENTIAL-FALLBACK needed. SG-5 (shell) is small but not mergeable (distinct language/entry) — kept standalone; ≤2 inputs would merge, but it has 5.

### 5. Production reachability
- SG-1, SG-2: `python -m agent` entry at `__main__.py:82` `_build_parser` — no env gate; reachable in production. `PRODUCTION`.
- SG-3: scripts invoked by the fix skill / CI gates; no `NODE_ENV`-style gate. `PRODUCTION`.
- SG-4: `batch/run.py:135`, `benchmark/run.py:348` — no env gate. `PRODUCTION`.
- SG-5: `install.sh` operator-run; `PRODUCTION`.

**Per-app coverage check**:
- vulnhunter-agent — covered (SG-1, SG-2). PASS
- vulnhunter-fix — covered (SG-3). PASS
- harness — covered (SG-4). PASS
- shell scripts — covered (SG-5). PASS

---

## Step 1e: Authorization & Classification Gate Audit

Grep for `.contains/includes/indexOf/has` in auth/access modules:
- `agent/auth.py`, `agent/token_client.py` — token resolution uses exact-match broker-file lookup + OAuth client_id/secret; no substring allowlist matching.
- `_url._path_is_authorized` (`_url.py:63-77`): prefix membership via `candidate == prefix or candidate.startswith(prefix + "/")` — anchored, not unanchored substring. Not a candidate.
- `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:256`: regex `(secret|key|token|credential|password|passphrase)` — used to *deny* patterns in fix diffs, not to *allow* identities. Not a bypass candidate.
- `vulnhunter-fix/scripts/check-severity-mask.py:61`: `CRITICAL_RE = re.compile(r"\bcritical\w*")` — severity classification from finding content (second-order). Unanchored word-boundary match; could mis-classify an attacker-crafted finding title. CANDIDATE (latent; depends whether severity mask gates a security decision). No inventoried input currently drives a security-relevant tier from it.
- No reversed `input.contains(allowlistValue)` patterns found. No comma-delimited-string allowlists loaded via `getProperty` without `split`.

Classification consistency: tenant/owner identity is derived solely via `parse_owner_repo` (`_github.py:35`) consistently everywhere — single site. No inconsistency.

---

## Step 1f: Authentication Path Enumeration

- **Scan/verify GitHub identity**: `agent/token_client.py` `get_github_token(role, config)` — returns a token from broker file or `[github].<role>_token` config. The token is *not* cryptographically verified client-side before use; it is sent as `x-access-token:` basic auth (`_url.inject_token:123`) or `BrokerTokenAuth` header. Git/HTTP 401 is the only verification. This is standard API-token auth, not an identity-binding bypass.
- **Claude SDK auth**: `anthropic.api_key` / `ANTHROPIC_API_KEY` (`config.py:426`) or `bedrock_oauth` (OAuth client_credentials to `oauth.token_endpoint`). The OAuth token endpoint URL itself comes from config (`config.py:445`) — a malicious `oauth.token_endpoint` would receive the client_secret. CANDIDATE (config-trust, not attacker-reachable without config write). No `bypass`/`skip auth`/`no token` comments found.
- **GitHub App PAT probe** (`__main__.py:576-621`): `_is_pat_on_app_endpoint` inspects a 401 response to decide PAT-vs-App; no identity accepted without the upstream GitHub 401/200 signal.
- **verify verdict authorship**: `verify_resolve.stage_report` docstring (:218-232) explicitly accepts that issue-body markers lack an authenticity binding (CWE-345) — identity of "which finding is being verified" is not cryptographically bound. Flagged for Phase 2 as an auth-bypass-path candidate (attacker-authored issue markers can point verify at an unrelated report).

---

## Step 2: Threat Model

One row per entry-point group. Fields are `<file:line>` of audited code that rejects lacking-credential / cryptographically verifies / authorizes per-resource, or `NONE`.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=scan` (SG-1) | `NONE` — `__main__.py:82` `_build_parser` imposes no credential check on the operator invoking the CLI | `NONE` — the agent's GitHub token (`token_client.py`) is never verified against the *caller*; the operator is trusted by virtue of local execution | `NONE` — no per-repo ownership check; the operator-supplied `targets` URL is trusted |
| `--mode=verify` (SG-2) | `NONE` — CLI imposes no credential; issue URLs are positional args | `NONE` — GitHub issue body markers (`verify_extract.py:117-133`) are not cryptographically bound to a finding | `NONE` — `verify_resolve.stage_report:218-232` explicitly accepts no authenticity binding (CWE-345) |
| fix scripts (SG-3) | `NONE` — local CLI tools | `NONE` | `NONE` — operate on operator-supplied paths/branches |
| harness (SG-4) | `NONE` — local CLI | `NONE` | `NONE` |
| shell scripts (SG-5) | `NONE` — local | `NONE` | `NONE` |

- **Attacker profile (per row)**: All three fields `NONE` for every group ⇒ the threat actor is **any party that can reach the entry point**. For scan/verify, "reach" = ability to supply the repo URL / issue URL to the operator (or, if the agent runs unattended via `vulnhunter-agent/`+`harness/`, anyone who can influence the repo list / issue queue). The scanned repo's content is attacker-controlled in every case.
- **Attacker controls**: SG-1: repo URL (#1), repo file content (#23), GitHub API responses (#19,#25). SG-2: issue URLs (#2), issue body markers (#20-22), comment bodies (#21), repo content, GitHub API responses. SG-3: scan-result/finding JSON (#29). SG-4: agent stdout JSON (#34), result JSON (#35), repo list (#33). SG-5: REPO_URL/SLUG/BASE_BRANCH (#37-40).
- **Attacker does NOT control**: the agent's GitHub tokens (`_url.inject_token` only attaches to host-matched URLs, `_url.py:114`), `ANTHROPIC_API_KEY`, the configured `destination_repo`, the `--enable-bash` flag (CLI-only, `__main__.py:237`), the tool allow-list (`runner.py:644` strips Bash unless `--enable-bash`).
- **Existing attacker capabilities (Gate 3 baseline)**: per the All-NONE constraint, the baseline is *can reach the entry point* — nothing more. Specifically: the attacker can cause the agent to clone an arbitrary GitHub repo, read its content into an LLM prompt, and (scan mode) publish results / file issues to the configured destination repo with the agent's token; (verify mode) can supply issue URLs and issue-body markers that select which published report the verify agent reads. These are the documented contract operations, not pre-authorized capabilities derived from missing auth.

---

## Step 3: Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| Operator → CLI | `__main__.py:82` parser | CLI args + env + config TOML | argparse type/choices; `--mode` required; `targets` validated for option-like prefix downstream in `clone._reject_option_like:38` |
| Network → process (git clone) | `clone.py:118`, `issues_remote_report.py:69`, `harness clone.py:31` | attacker repo URL | `_reject_option_like` + `--` separator; commit SHA regex `clone.py:205`; host-match token scoping `_url.inject_token`; `_derive_repo_name` sanitizes filesystem path `clone.py:52` |
| Network → process (GitHub API) | `publish.py:84`, `issues.py:335`, `verify_post.py:108` | GitHub JSON responses | status-code checks; `parse_owner_repo` path-segment extraction; response truncation in errors |
| GitHub issue body → file path | `verify_extract.py:88` `_RE_RESULTS_DIR` → `verify_resolve.py:249` | attacker-authored markers | regex-anchored extraction; traversal blocked per docstring (CWE-22); authenticity NOT bound (CWE-345, accepted) |
| Scanned repo content → LLM prompt | `runner.py:656` prompt; `verify_runner.py:296` | attacker file content | read-only prompt suffix by default (`runner.py:92`); Bash stripped unless `--enable-bash` (`runner.py:644`); SDK tool allow-list |
| Subprocess stdout → JSON | `scan.py:128,154,247` | agent SDK event stream | `json.loads` (no schema validation on event stream) |
| Result JSON → validators | `vulnhunter-fix/scripts/validate-*.py` | scan-result files | jsonschema validation against vendored schemas |
| Config/env → credential use | `config.py:392`, `token_client.py` | TOML + env | required-field checks; `oauth.token_endpoint` not bound to known issuer (candidate) |

---

## Step 4: Build-Time Code Swapping Detection

- `install.sh` symlinks skill dirs (`vulnhunt`, `vulnhunt-fix-verify`, `vulnhunter-fix`) from `$SCRIPT_DIR` into `$HOME/.claude/skills/` (`install.sh:81-122`). These are the *production* skill sources (the repo's own `vulnhunt/SKILL.md` etc.). No `prod-impl`/`mock-impl` parallel directory pair exists.
- `vulnhunter-fix/scripts/_skill_bootstrap.py:57` re-execs into a bundled venv (`os.execv`) — the venv is built from `VULNFIX_DEPS` (`install.sh:59`); no mock swap.
- No `cp`/`rsync`/`ln -s` populating a build output from multiple source variants. The build is a straightforward install/symlink. **Production variant = the repo source files as-is.** No stale-build-output hazard.

---

## Shared Infrastructure Catalog (recap)

See Step 1d.2 table above. Trace agents may read these for defense analysis; they do not define trace scope.

## Subgraph Partitions (recap)

See Step 1d.3 table above. All partitions `PRODUCTION`. No `DEV-ONLY` / `SEQUENTIAL-FALLBACK` markers.

---

## Step 1c-supplement: indirect dispatch (from sub-agent sweep)

- **`run-gates.py:162-192` `GATE_ROUTING`** — strategy table mapping gate name → `{script, build_invocations}`; `spec["build_invocations"](ctx)` (line 288) builds child argv from JSON-loaded `result`/`sidecar` dicts (`_run([sys.executable, script, *argv_tail])` line 293). Fields like `files_modified`, `test_file`, `completeness_tier`, `status` flow into child CLI args. Flagged indirect dispatch + second-order argv.
- **`sweep-root-causes.py:34-44` `CWE_CLASS_ROUTING`**, **`vulnhunter_fix/delivery.py:286-314` `_CWE_DESCRIPTOR_MAP`**, **`vulnhunter_fix/graph/build.py:183-191` `_RELATION_MAP`**, **`fallback.py:25-31` `CALL_PATTERN_LANG`** — all static dispatch tables (no user-driven selection).
- **`pr-body-check.py:148` / `run-gates.py:148`** — `args.func(args)` subparser dispatch (static `set_defaults(func=...)`).
- No `getattr`/`globals()`/dynamic-import dispatch anywhere.

## Step 1e/1f supplements

- **`check-committed-test-naming.py`** applies **no** flag-injection guard to `--base` before `git rev-parse --verify --quiet <cand>` (:80) and `git diff <ref>...HEAD` (:117) — contrast `check-scope.py:23-25` `_looks_like_ref`. CANDIDATE (latent; `--base` is operator-supplied, argv is a list so no shell injection, but a `--`-prefixed value may be honored as a git flag).
- **`worker-preamble-sync-lint.py:102`** — `source_name` from SYNC-marker regex in markdown content → `REPO_ROOT/"prompts"/source_name` → `read_text`. Path-from-content sink (trusted repo file; low risk).
- **`sweep-root-causes.py:146`** — `triage_dir / f"{vuln_id}.json"` where `vuln_id` from finding JSON (constrained to `VULN-\d+` upstream). Path-component-from-second-order-JSON sink.
- **`build_graph.py:173`** — `sidecar_dir / f"{sidecar['vuln_id']}.json"` (constrained by `VULN-\d+` regex :67).
- **`vulnhunter_fix/delivery.py:355`** — `compute_masked_branch_name` → `f"fix/code-quality-{descriptor}-{key_prefix}"` interpolated into a git branch name (consumed by prompt/git); `descriptor` from static map, `key_prefix` = sha256[:8]. Defended.

## Phase 2 prioritization

Trace in this order (lowest trust first):
1. **SG-2 (verify)** — attacker-authored issue-body markers reach a file-path sink (`verify_resolve.py:249`) and a sparse-checkout argv (`issues_remote_report.py:128`); CWE-345/22/88 candidates. `issues_remote_report._run:69` lacks the absolute-git-path hardening present elsewhere.
2. **SG-4 (harness)** — **highest-impact sink**: `scan.py:206-224` runs `claude` with `--allowedTools Read Write Edit Bash Agent --permission-mode acceptEdits --add-dir <untrusted-repo>` cwd=cloned repo; `clone.py` accepts `file://`/`ssh://`/local URLs with **no scheme validation** and interpolates an **unvalidated `commit_hash`** into `git fetch`/`checkout` (`clone.py:75,104`); `batch/utils.py:72-73` `rmtree`/`copytree` on scanner-produced dir names + operator `--upload-dir`; `analyze_misses.py:278` claude with Bash+acceptEdits over untrusted repo; `judge.py:92`/`analyze_misses.py:310` `json.loads` on LLM output (fail-closed).
3. **SG-3 (fix-scripts)** — `validate-verification.py:100` **path traversal via PR-body citation** (`worktree/file` open); `check-committed-test-naming.py` `--base` no flag guard; `run-gates.py` second-order argv dispatch; `json.loads` on scan-result/LLM files.
4. **SG-1 (scan agent)** — repo URL → git clone argv (well-defended: `--` separator, hex-SHA, option-like reject) + LLM prompt injection; `inject_token` confused-deputy scoping (`_url.py:116`) is the key defense to verify.
5. **SG-5 (shell)** — `clone_repo.sh:44` unquoted `$FORK_TARGET`; `setup_worktree.sh` BASE_BRANCH as git ref-ish; `clone_repo.sh` `OWNER_REPO` from sed into `git clone https://github.com/${FORK_FULL}.git`.
