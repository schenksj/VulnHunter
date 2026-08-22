# Partition SG-1 — agent scan orchestration & clone

**Target repository root:** `/Users/schenksj/tmp/x/vulnhunter`
**Scan mode:** READ-ONLY (static analysis only; do not install deps, do not execute target code).

## Entry points
`--mode=scan` (`vulnhunter-agent/agent/__main__.py:1298`)

## App-specific file scope
`__main__.py`, `clone.py`, `_url.py`, `_github.py`, `repo_properties.py`, `runner.py`, `build_settings.py`, `manifest.py` (all under `vulnhunter-agent/agent/`)

Trace inputs into shared infrastructure too (listed below), but report findings against first-party code.

## Assigned inputs (55)
| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| AC-1 | CLI arg `--mode` | `vulnhunter-agent/agent/__main__.py:91-105` | `args.mode` | `main()` | operator |
| AC-2 | CLI positional `targets` | `__main__.py:109-116` | `repo_url` (`:797,862`) / `issue_urls` (`:1135`) | scan + verify | operator |
| AC-3 | CLI `--config` | `__main__.py:117-121` | `args.config` | both | operator |
| AC-4 | CLI `--model` | `__main__.py:122-126` | `args.model` | both | operator |
| AC-5 | CLI `--clone-dir` | `__main__.py:131-135` | `clone_base` (`:901`) | scan | operator |
| AC-6 | CLI `--re-clone` | `__main__.py:136-140` | `args.re_clone` | scan | operator |
| AC-7 | CLI `--scan-id` | `__main__.py:141-145` | OTEL attrs | scan | operator |
| AC-8..AC-14 | CLI `--scan/--no-scan`, `--publish/--no-publish`, `--issues/--no-issues`, `--issues-target-repo`, `--notify-clean-scan`, `--read-only/--no-read-only`, `--enable-bash` | `__main__.py:147-247` | mode flags, `effective_read_only:846`, SDK tool allowlist `:916` | scan | operator |
| AC-15..AC-18 | CLI `--commit`, `--scratch-dir`, `--no-post`, `--no-reopen` | `__main__.py:252-272` | verify controls | verify | operator |
| AC-19..AC-27 | CLI `-v/--verbose`, `--log-level`, `--audit/--no-audit`, `--audit-events-path`, `--audit-findings-path`, `--audit-stdout`, `--app-id`, `--audit-actor`, `--repo-property NAME=VALUE` | `__main__.py:276-372`, parsed `:704-724` | logging + audit paths | both | operator |
| AC-28 | env `VULNHUNT_AGENT_CONFIG` | `config.py:344` | config file path | `load_config` | operator |
| AC-29 | env `VULNHUNT_<SECTION>_<KEY>` (every config key) | `config.py:358-359,391-393` | `env_val` | `load_config` | operator |
| AC-30 | env `ANTHROPIC_API_KEY` | `config.py:446` | `api_key` | `load_config` | operator |
| AC-31 | full `os.environ` copied into git subprocess | `clone.py:95,237` | `env` | clone | inherited |
| AC-32 | env `HOME` via `expanduser` | `build_settings.py:74`; `config.py:339,346` | `~/.aws`, config path | build_settings | inherited |
| AC-33 | TOML config file | `config.py:421-422` | `raw` | `load_config` | operator |
| AC-34..AC-36 | config `[verify].repo_aliases`, `[verify].allowed_clone_hosts`, `[repo_properties].github_property_map` | `config.py:768-772,835,838,873-880` | alias/host/prop maps | verify, both | operator |
| AC-37 | broker token file JSON | `token_client.py:96-112` (`json.loads:106`, `.get("token"):107`) | `token` | every GitHub call | internal |
| AC-38, AC-39 | OAuth token-endpoint JSON (`access_token`, `expires_in`); `response.text` into exception | `auth.py:138,144-145`; `:135` | `_access_token` | `OAuthTokenManager._refresh` | authenticated |
| AC-40 | GitHub preflight resp body/headers | `__main__.py:605,631,634` | `body`, header values | preflight | authenticated |
| AC-41, AC-42 | `/properties/values` JSON; `resp.text[:200]` logged | `repo_properties.py:182,213,219`; `:177` | `payload` | `fetch_from_github` | authenticated |
| AC-51..AC-54 | `git rev-parse HEAD` stdout; cloned-repo origin URL; results-dir name / scan report; git stderr | `__main__.py:429,1202-1203,910,1183,1187,426`; `clone.py:163,231,269,286`; `manifest.py:102` | `sha`, `repo_slug`, `results_dir` | scan/verify | **repo-controlled** |
| AC-55, AC-56 | `_build_version.BUILD_VERSION`; JSON schema file | `skill_version.py:24-27`; `manifest.py:115-116` | | any | internal |
| AP-71..AP-75 | **git branch name**; `rev-parse --short HEAD`; **`remote get-url origin`**; git stdout/stderr; clone-dir basename | `runner.py:289,280,290,297,303-328,385-395,181,299-300,350,408`; `publish.py:178-184`; `issues_remote_report.py:72-77` | `branch`,`repo_url` → **LLM prompt** | scan | **repo-controlled** |
| AP-76..AP-81 | `os.environ.copy()`; model name; Anthropic bearer; GitHub scan/reports tokens; schema file; `[verify]` aliases/prefixes/hosts | `publish.py:259-264`; `issues_remote_report.py:67-68`; `runner.py:120-129,540-549,676`; `issues.py:618`; `verify.py:174,905-912`; `verify_runner.py:204-206`; `verify_resolve.py:100-122` | | multiple | operator / **secret** |



## Trust-level key
### Trust-level key for this codebase
- **unauth** — any GitHub user who can open/edit an issue or comment on the target repo, or author a commit/branch/README in a repo that gets scanned. This is the real external attacker here.
- **repo-controlled** — content of the repository under scan (files, branch names, remote URL, planted directories). Adversarial by definition: the tool's whole job is to scan untrusted code.
- **model** — LLM output. Second-order untrusted: the model reads unauth/repo-controlled text, so its output inherits that taint.
- **operator** — CLI flags, TOML/JSON config, env vars supplied by whoever runs the process.
- **internal** — files written by an adjacent broker/sidecar process.


## Shared Infrastructure Catalog
### 2. Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| Config loader | env/TOML config + env-var overlay for the whole agent | `vulnhunter-agent/agent/config.py` |
| Token providers | auth-mode-agnostic credential supply | `vulnhunter-agent/agent/auth.py`, `token_client.py` |
| URL/credential utility | token injection, host/path pin, `redact()` | `vulnhunter-agent/agent/_url.py`, `_github.py` |
| Retry/transient classifier | shared backoff policy | `vulnhunter-agent/agent/_transient.py` |
| Audit writer | JSONL lifecycle events, redaction, 0600 files | `vulnhunter-agent/agent/audit.py` |
| Stream renderer | SDK event → log rendering, truncation, redaction | `vulnhunter-agent/agent/_stream_events.py` |
| LLM client wrapper | prompt send, JSON extraction, model fallback | `vulnhunter-agent/agent/_llm.py` |
| Settings builder | Claude Code env + sandbox JSON (auth chokepoint) | `vulnhunter-agent/agent/build_settings.py` |
| Schema/manifest | Draft-2020-12 validation before write | `vulnhunter-agent/agent/manifest.py`, `scan_manifest.schema.json`, `verify_disposition.schema.json` |
| Version stamp | build-time version | `vulnhunter-agent/agent/skill_version.py` |
| Harness constants + atomic write | paths, `atomic_write_json` | `harness/local_harness/config.py` |
| Skill bootstrap | venv re-exec for every fix script | `vulnhunter-fix/scripts/_skill_bootstrap.py` |
| Graph config/query | source-file iteration, graph load/query | `vulnhunter-fix/vulnhunter_fix/graph/config.py`, `query.py`, `schema.py` |

**Exception (application-specific sinks, NOT shared infrastructure)** — these are config/utility-shaped modules that interpolate parameters into URLs, paths, or argv, so they are included in the app-specific file list of every partition that calls them:
`vulnhunter-agent/agent/_url.py` (builds credentialed URLs), `_github.py` (builds API base from a host), `clone.py` (builds git argv + clone paths), `harness/local_harness/clone.py` (same), `vulnhunter_fix/graph/fallback.py` (builds grep argv).


## Threat model (Phase 1, Step 2)
## Step 2 — Threat Model

Every field below is `NONE` unless audited code performs the action. Naming, comments, config, deployment context, and "the operator wouldn't do that" are inadmissible.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| **G1** — `python -m agent --mode=scan <repo-url>` (`vulnhunter-agent/agent/__main__.py:1219,1298`) | `NONE` (process invocation is the only gate) | `NONE` | `NONE` |
| **G2** — `python -m agent --mode=verify <issue-url>...` (`__main__.py:1297,1089`) | `NONE` | `NONE` — issue bodies/comments/edit-diffs consumed unverified (`_github_verify.py:253-262,298-308,482-539`) | `NONE` — host never pinned (`verify.py:188-197`) |
| **G3** — agent outbound GitHub calls (`issues.py`, `publish.py`, `issues_remote_report.py`, `repo_properties.py`) | `__main__.py:523-590` fails closed on missing/401/403 token; `token_client.py:107-111` rejects empty broker token | `NONE` (bearer presented, nothing verified inbound) | Partial: `publish.py:188-206` scheme+host allow-list for the destination repo; `_url.py:114-119` host pin — **path pin unused on the scan clone** (`__main__.py:902-909`) |
| **G4** — agent outbound clone (`clone.py:56,170`) | `clone.py:111-112,198-199` refuse when git missing; `:200-208` reject non-hex commit | `NONE` | `_url.py:114` host pin; `allowed_path_prefixes` defaults `None` = unrestricted |
| **G5** — `python -m local_harness.batch.run [scan|status|collect]` (`batch/run.py:193`) | `NONE` | `NONE` | `NONE` |
| **G6** — `python -m local_harness.benchmark.run` / `analyze_misses` (`benchmark/run.py:347`, `analyze_misses.py:354`) | `NONE` | `NONE` | `NONE` |
| **G7** — vulnhunter-fix shell entry points (`detect_mode.sh`, `clone_repo.sh`, `check_repo_access.sh`, `setup_worktree.sh`) | `NONE` (ambient `gh` login is a *credential the tool presents*, not an inbound check) | `NONE` | `check_repo_access.sh:15-20` reads `.permissions` **advisorily**; `setup_worktree.sh:32` hex-gates `KEY`; `clone_repo.sh:68-90` *grants* ACLs rather than checking them |
| **G8** — vulnhunter-fix Python scripts + gates (`run-gates.py` and the 7 routed gates, `parse_results.py`, `issue_intake.py`, `build_graph.py`, `sweep-root-causes.py`, validators) | `NONE` | `NONE` — `issue_intake.py:56-83` shape-validates markers but never checks who wrote them | `NONE`; partial shape guards: `build_graph.py:67-70` (`VULN-\d+`), `worktree-reset.py:55-86`, `check-scope.py:23-25` (**vacuous `..` conjunct**) |
| **G9** — `install.sh` / `install.cmd` / `uninstall.*` | `NONE` | `NONE` | HOME/USERPROFILE emptiness guard only (`install.sh:6`, `uninstall.sh:7`, `install.cmd:7`, `uninstall.cmd:8`) |

**Attacker profile (per row)** — all three fields are `NONE` for G1, G2, G5, G6, G7, G8, G9, so per the all-NONE constraint the baseline is exactly *"can cause this entry point to run against content they control"* and nothing more. Concretely, the parties who can do that without any credential are:
- **G1/G5/G6** — anyone who authors a repository that gets scanned (public GitHub repo, a benchmark ground-truth entry, or a line in `REPO_LIST.txt`). They control every byte of file content, every filename, the branch name, and the `origin` remote URL.
- **G2/G8** — **any GitHub user who can open or comment on an issue** in the target repo, and any user who can *edit their own* issue body (the GraphQL `userContentEdits` history is replayed and re-posted).
- **G7** — anyone who controls the repository the skill is pointed at, including its `origin` URL, which `detect_mode.sh:112-127` echoes into a line the orchestrating agent is instructed to shell-expand.
- **G3/G4** — the binding-accepted caller is the operator's own GitHub token; the residual risk is that the token is *sent somewhere it shouldn't be*, not that a stranger presents one.
- **G9** — a local user with write access to `$HOME/.claude/skills` or to PyPI-resolvable dependency names.

**Attacker controls**: AC-43..AC-54 (issue/comment/edit fields, git branch, remote URL, results-dir names, git stderr); AP-1..AP-56 (all LLM output, the whole scan README, all issue/comment text, all markers); H-7, H-8, H-16..H-18, H-21..H-26 (repo-list lines, ground-truth JSON, cloned repo content, scan/judge LLM output); F-1..F-4, F-15..F-34, F-52..F-58, F-78..F-82 (repo origin URL, cluster slug, base branch, results markdown, issue markers, repo file text, diff text, all PR-body-bound text).

**Attacker does NOT control**: the Anthropic/GitHub credentials themselves (AC-30, AC-37, AP-78, AP-79); the TOML/JSON config and every CLI flag (AC-1..AC-36, H-1..H-15, F-35..F-51 — these are operator-supplied, and treating them as attacker-controlled would be a different threat model); `$HOME`/`$USERPROFILE`; the bundled schema files (AC-56, AP-80); the skill's own prompt/template markdown; the `references/*.yaml` and `sweep-patterns.md` files.

**Existing attacker capabilities (Gate 3 baseline, per row)**:
- G1/G5/G6: *publish a repository and get it scanned.* Nothing else. They cannot, by contract, run code on the scanner host, write outside the clone, or influence the operator's tokens.
- G2/G8: *open/edit/comment on an issue in a repo they can already file issues on, and read that repo's public reports.* Nothing else. In particular the documented contract does **not** grant them: choosing which report directory is staged, suppressing a finding from being filed, or causing the agent to post content under its own identity.
- G3/G4: the operator's token already has whatever GitHub scope it was minted with, on `config.github.host`. It does **not** have any capability on *other* hosts.
- G7: *be the repository the operator pointed the skill at.* Not: execute commands in the operator's shell.
- G9: whatever local write access they already hold.

---

