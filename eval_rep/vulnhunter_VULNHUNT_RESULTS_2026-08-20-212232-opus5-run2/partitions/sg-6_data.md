# Partition SG-6 — harness benchmark

**Target repository root:** `/Users/schenksj/tmp/x/vulnhunter`
**Scan mode:** READ-ONLY (static analysis only; do not install deps, do not execute target code).

## Entry points
`python -m local_harness.benchmark.run`

## App-specific file scope
`harness/local_harness/benchmark/run.py`, `judge.py`, `tally.py`, `finding_history.py`, `clone.py`, `scan.py`

Trace inputs into shared infrastructure too (listed below), but report findings against first-party code.

## Assigned inputs (17)
| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| H-10..H-15 | CLI `--scan-only`,`--judge-only`,`--tally-only`,`--force-rescan`,`--force-rejudge`,`--repos`,`--findings`,`--max-workers`,`--skip-stable` | `benchmark/run.py:349-365` | | `benchmark.run` | operator |
| H-16..H-18 | **Ground-truth JSON**: file glob; `finding["source_code"]` → `repo_url`,`repo_name`,`commit_hash` (**no scheme/host/charset validation**); `finding_id`,`type`,`description` → judge prompt | `benchmark/run.py:56-61,88-91`; `clone.py:15-20` | | `benchmark.run` | **untrusted data file** |
| H-19, H-20 | State JSON (`results_dir`,`clone_dir` reused as paths); history JSON | `benchmark/run.py:98-104`; `finding_history.py:17-19` | `state` | benchmark | semi (LLM-influenced) |
| H-21, H-22 | **Cloned repo content**: dirs matching `_VULNHUNT_RESULTS_`; `README.md` size gate | `scan.py:56-60,69-70,81-89,104-113` | | `scan_targets` | **repo-controlled** |
| H-23..H-26 | **LLM output**: `benchmark_scan.log` JSONL (`total_cost_usd`,`modelUsage`,`api_error_status`); last log line; scanner `README.md` → judge prompt; judge JSON → state → tally markdown | `scan.py:44-49,122-169`; `batch/utils.py:130-154`; `judge.py:49-53,74-86,122-146`; `tally.py:218` | | scan/judge/tally | **model** |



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

