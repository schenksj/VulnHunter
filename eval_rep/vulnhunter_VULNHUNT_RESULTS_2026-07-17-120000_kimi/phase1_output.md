# Phase 1 Reconnaissance Report

**Scan directory:** `/Users/schenksj/tmp/x/vulnhunter/vulnhunter_VULNHUNT_RESULTS_2026-07-17-120000`
**Target repository:** `github.com/capitalone/vulnhunter`
**Branch:** `main [82153a0]`
**Mode:** read-only / static analysis

---

## Languages & Frameworks

- **Languages:** Python 3.12+, shell scripts, Go fixtures-only.
- **Primary frameworks / libraries:**
  - `httpx` (GitHub REST/GraphQL clients)
  - `claude_agent_sdk` (orchestrates the `/vulnhunt` scan session)
  - `tenacity` (retry logic)
  - `argparse` (CLI parsing)
  - `pathlib` / `os` / `shutil` / `subprocess` (file system and external command sinks)
  - `tomllib` / `tomli` (config parsing)
  - `json` (audit/event serialization)
- **Project layout:**
  - `vulnhunt/` — prompt-only Claude Code skill (not executable source)
  - `vulnhunter-agent/agent/` — runtime CLI/agent (`--mode=scan` and `--mode=verify`)
  - `vulnhunter-agent/vulnhunter/` — minimal FastAPI-style wrapper (`app.py`)
  - `harness/local_harness/` — developer benchmarking/batch-scan harness
  - `vulnhunter-fix/` — remediation skill plus Python helper scripts (build/config-time tooling)
  - `vulnhunt-fix-verify/` — prompt-only verification skill

---

## Step 1a — Sink Inventory (production code only)

| Sink category | API / pattern | Locations (file:line) | Notes |
|---|---|---|---|
| Subprocess (git) | `subprocess.run([...])` with git argv | `vulnhunter-agent/agent/clone.py:118`, `vulnhunter-agent/agent/clone.py:148`, `vulnhunter-agent/agent/clone.py:224`, `vulnhunter-agent/agent/clone.py:250`, `vulnhunter-agent/agent/clone.py:275`, `vulnhunter-agent/agent/runner.py:375`, `vulnhunter-agent/agent/publish.py:170`, `vulnhunter-agent/agent/publish.py:298`, `vulnhunter-agent/agent/__main__.py:412`, `harness/local_harness/clone.py:31`, `harness/local_harness/clone.py:65`, `harness/local_harness/clone.py:69`, `harness/local_harness/clone.py:74`, `harness/local_harness/clone.py:79`, `harness/local_harness/clone.py:95`, `harness/local_harness/clone.py:103`, `harness/local_harness/clone.py:136` | Most argv are static except the URL/ref/path operands. Scanner/harness defenses exist for argv-option injection (`--` separator, hex-SHA validation). |
| External CLI (Claude Code) | `subprocess.Popen(["claude", "-p", prompt, ...])` | `harness/local_harness/scan.py:206` | Prompt embeds `folder_path` directly. |
| HTTP client | `httpx.Client` / `httpx.AsyncClient` requests | `vulnhunter-agent/agent/__main__.py:576`, `vulnhunter-agent/agent/auth.py:82`, `vulnhunter-agent/agent/publish.py:84`, `vulnhunter-agent/agent/repo_properties.py:137`, `vulnhunter-agent/agent/issues_fetch.py:85`, `vulnhunter-agent/agent/issues.py:297`, `vulnhunter-agent/agent/_github_verify.py:591`, etc. | URLs built from config (`github.host`, `publish.destination_repo`) and parsed repo slugs. |
| Filesystem writes | `shutil.copytree`, `shutil.rmtree`, `os.makedirs`, `path.open("w")` | `vulnhunter-agent/agent/publish.py:341`, `vulnhunter-agent/agent/publish.py:343`, `vulnhunter-agent/agent/verify_resolve.py:251`, `vulnhunter-agent/agent/clone.py:88`, `vulnhunter-agent/agent/clone.py:126`, `vulnhunter-agent/agent/audit.py:335`, `vulnhunter-agent/agent/audit.py:339`, `harness/local_harness/clone.py:57`, `harness/local_harness/scan.py:88`, etc. | Path operands mix agent-owned directories with values derived from user/repo URLs. |
| Audit file append | `os.open(... O_APPEND | O_CREAT)` | `vulnhunter-agent/agent/audit.py:339` | Creates files with restricted mode `0o600` / dirs `0o700`. |
| JSON deserialization | `json.loads` | `vulnhunter-agent/agent/verify_runner.py:196`, `harness/local_harness/scan.py:128`, `harness/local_harness/scan.py:154`, `harness/local_harness/scan.py:247`, `harness/local_harness/batch/utils.py:139`, etc. | Operates on locally-generated JSONL; not a pickle-equivalent sink. |
| Template rendering (text substitution) | `body.replace("{" + key + "}", value)` | `vulnhunter-agent/agent/issues_render.py:163`, `vulnhunter-agent/agent/issues_render.py:256` | Values from `Finding` (README-derived) are escaped; report/clean-scan fields are not. |
| Template rendering (LLM prompt) | f-string interpolation into `/vulnhunt` prompt | `vulnhunter-agent/agent/runner.py:171`, `vulnhunter-agent/agent/runner.py:207`, `vulnhunter-agent/agent/runner.py:209`, `vulnhunter-agent/agent/runner.py:211` | `clone_path`, `results_dir`, `repo_url`, `bash_line` are embedded verbatim in model instructions. |

### Cross-check: every production app/module has at least one sink

| App/module | Sink present? | Example sink |
|---|---|---|
| `vulnhunter-agent/agent/` (scan mode) | yes | `shallow_clone`, `run_vulnhunt`, `publish_results` |
| `vulnhunter-agent/agent/` (verify mode) | yes | `clone_target_repo`, `stage_report`, verify session |
| `vulnhunter-agent/vulnhunter/app.py` | no sinks found | wrapper; no file/CLI/HTTP execution |
| `harness/local_harness/batch/` | yes | `subprocess.run` wrappers, `shutil.copytree` |
| `harness/local_harness/benchmark/` | yes | `subprocess.run`, `json.loads`, `open` |
| `vulnhunter-fix/scripts/` | yes | many `subprocess.run`, `shutil.rmtree`, `open` (validator/linter tooling) |
| `vulnhunt/` and `vulnhunt-fix-verify/` (skills) | N/A | prompt-only Markdown; no code is executed directly from these files |

### URL-path-concatenation sink sweep

| Location | Pattern | Notes |
|---|---|---|
| `vulnhunter-agent/agent/_github.py:32` | `f"https://{host}/api/v3"` | `host` from config; not user-controlled per entry point. |
| `vulnhunter-agent/agent/publish.py:91` | `f"{api}/repos/{owner}/{name}"` | `api` config-driven; `owner/name` parsed from `destination_repo`. |
| `vulnhunter-agent/agent/publish.py:119` | `f"{api}/orgs/{owner}/repos"` | Same. |
| `vulnhunter-agent/agent/repo_properties.py` | `f"{api}/repos/{owner}/{repo}/properties/values"` | `owner/repo` parsed from CLI repo URL. |
| `vulnhunter-agent/agent/issues_fetch.py`, `agent/issues.py`, `agent/_github_verify.py` | Similar REST/GraphQL URL interpolation | Resource identifiers from parsed issue/repo URLs. |
| `vulnhunter-agent/agent/_url.py` | Token injection into user-supplied URL | URL rewriting sink; scoped by host and optional path prefixes. |

---

## Step 1b — Input Inventory

| # | Source type | Location | Variable | Entry point | Trust level | Notes |
|---|---|---|---|---|---|---|
| 1 | CLI positional repo URL | `vulnhunter-agent/agent/__main__.py:110` | `args.targets[0]` | `python -m agent --mode=scan <repo-url>` | unauthenticated* | Drives `shallow_clone`, `publish_results`, issues posting, audit repo slug. |
| 2 | CLI positional issue URLs | `vulnhunter-agent/agent/__main__.py:110` | `args.targets` | `python -m agent --mode=verify <issue-url> ...` | unauthenticated* | Parsed by `ghv.parse_issue_url`; drive verify flow. |
| 3 | CLI `--config` path | `vulnhunter-agent/agent/__main__.py:118` | `args.config` | both modes | privileged | Loaded by `load_config`; controls tokens, allowed hosts, tool lists, verify aliases. |
| 4 | CLI `--model` | `vulnhunter-agent/agent/__main__.py:123` | `args.model` | both modes | privileged | Flows to SDK model selection and `_model_tag`. |
| 5 | CLI `--clone-dir` | `vulnhunter-agent/agent/__main__.py:132` | `args.clone_dir` | scan mode | privileged | Overrides `scan.clone_base_dir`. |
| 6 | CLI `--scratch-dir` | `vulnhunter-agent/agent/__main__.py:260` | `args.scratch_dir` | verify mode | privileged | Overrides `verify.scratch_base_dir`. |
| 7 | CLI `--scan-id` | `vulnhunter-agent/agent/__main__.py:142` | `args.scan_id` | scan mode | privileged | Embedded in OTEL/SDK resource attributes. |
| 8 | CLI `--issues-target-repo` | `vulnhunter-agent/agent/__main__.py:197` | `args.issues_target_repo` | scan mode | privileged | Overrides issue-posting target repo URL. |
| 9 | CLI `--audit-events-path` | `vulnhunter-agent/agent/__main__.py:318` | `args.audit_events_path` | both modes | privileged | Audit file path override. |
| 10 | CLI `--audit-findings-path` | `vulnhunter-agent/agent/__main__.py:324` | `args.audit_findings_path` | both modes | privileged | Audit file path override. |
| 11 | CLI `--app-id`, `--audit-actor` | `vulnhunter-agent/agent/__main__.py:343`, `349` | `args.app_id`, `args.audit_actor` | both modes | privileged | Audit metadata fields. |
| 12 | CLI `--repo-property NAME=VALUE` | `vulnhunter-agent/agent/__main__.py:364` | `args.repo_property` | both modes | privileged | Arbitrary key/value pairs injected into findings stream. |
| 13 | TOML config values | `vulnhunter-agent/agent/config.py` | `AgentConfig.*` | both modes | privileged | Controls tokens, `publish.destination_repo`, `verify.allowed_hosts`, `verify.repo_aliases`, `scan.allowed_tools`, TLS verify mode. |
| 14 | Environment variables | `vulnhunter-agent/agent/config.py` | `VULNHUNT_*` | both modes | privileged | Override config values. |
| 15 | Broker token files | `vulnhunter-agent/agent/token_client.py` | token files | both modes | privileged | Read from `github.broker_token_dir`. |
| 16 | GitHub issue body markers | `vulnhunter-agent/agent/verify_extract.py` | `results_dir`, `finding_id`, `vulnfix_key` | `--mode=verify` | unauthenticated* | Parsed from issue body; used to download report, build kickoff prompt. |
| 17 | GitHub issue comments | `vulnhunter-agent/agent/verify.py` | `comments`, `events` | `--mode=verify` | unauthenticated* | Fed to cross-repo reference extractor and to the verifier skill. |
| 18 | Developer `repo_hint` in comments | `vulnhunter-agent/agent/verify_refs.py`, `verify_resolve.py` | `hint` | `--mode=verify` pre-flight | unauthenticated* | Resolved against `verify.allowed_hosts` / `verify.repo_aliases`; drives additional clones. |
| 19 | Batch repo list file lines | `harness/local_harness/batch/utils.py:25` | `raw_url` | `python -m local_harness.batch.run scan` | privileged | Lines from `REPO_LIST.txt` become clone targets. |
| 20 | Benchmark `source_code_url` JSON | `harness/local_harness/benchmark/run.py`, `clone.py` | `source_code_url` | benchmark mode | privileged | Parsed into repo URL + commit hash; drives harness clone. |
| 21 | Scan result JSON README/files | `vulnhunter-agent/agent/issues_extract.py` | `Finding.*` | issues stage | unauthenticated* | README-derived fields rendered into GitHub issue bodies. |
| 22 | Clean-scan metadata fields | `vulnhunter-agent/agent/issues_render.py` | `CleanScanContext.*` | issues stage | privileged | Mostly agent-computed; `repo_slug`/`report_url` derived from CLI/config. |

**Trust level note:** `unauthenticated*` indicates values that are attacker-controllable at the CLI surface if an attacker can invoke the agent or supply an issue URL. The project is intended to be invoked by a privileged operator; from the code's perspective these are inputs, not cryptographically bound identities.

### Completeness check

- Every network-facing entry point (`--mode=scan`, `--mode=verify`, issues fetching/posting, GitHub preflight, batch scanning, benchmark clone) has at least one inventoried input.
- `vulnhunter-agent/vulnhunter/app.py` is an HTTP wrapper but appears to call the orchestrator with operator-supplied values; no additional attacker inputs beyond those in the CLI entry points were found.
- No zero-input production endpoints were identified.

---

## Step 1c — Indirect Dispatch Detection

| Dispatch pattern | Location | Dispatch targets | Notes |
|---|---|---|---|
| SDK tool allow-list dispatch | `vulnhunter-agent/agent/runner.py:689` | `tools=list(effective_tools)`, `allowed_tools=list(effective_tools)` | The LLM chooses among the allow-listed tools (`Read`, `Write`, `Edit`, `Bash`, etc.). `Bash` is stripped unless `--enable-bash` is passed and paired with `--no-read-only`. |
| Claude Code skill dispatch | `vulnhunter-agent/agent/runner.py:1016` | The `/vulnhunt` skill's internal Phase 1–4 orchestration | The prompt tells the SDK to run `/vulnhunt`; the skill itself dispatches subagents for recon/hunt/verify. |
| `claude -p` skill invocation | `harness/local_harness/scan.py:207` | The installed `vulnhunt` skill via the CLI | No dynamic function table, but the prompt becomes the model's instruction. |
| Fixer worker-agent dispatch | `vulnhunter-fix/prompts/*.md` | `worker_agent_injection.md`, `worker_agent_config.md`, etc. | Prompt-driven; no code dispatch table found in production Python. |

No conventional `handlers[type](req)` or plugin-map dispatch patterns were found in the runtime agent or harness.

---

## Step 1d — Subgraph Partitions

### Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| Config loader / `AgentConfig` | Central config & env parsing | `vulnhunter-agent/agent/config.py`, `harness/local_harness/config.py` |
| Auth / token manager | GitHub token acquisition & refresh | `vulnhunter-agent/agent/auth.py`, `vulnhunter-agent/agent/token_client.py` |
| URL helpers | Token injection, redaction, normalization | `vulnhunter-agent/agent/_url.py`, `vulnhunter-agent/agent/_github.py` |
| Audit writer | JSONL audit/findings emission | `vulnhunter-agent/agent/audit.py`, `vulnhunter-agent/agent/audit_extract.py` |
| Logging/verbosity | Console/log verbosity helpers | `vulnhunter-agent/agent/_stream_events.py` |
| TLS verify resolver | Maps config to httpx verify value | `vulnhunter-agent/agent/auth.py:resolve_verify` |
| Serialization | `json.loads`/`json.dumps` wrappers | Throughout; no dedicated shared module. |

### Application Call Graph (abbreviated)

| Entry point | Inputs | App functions called | Sinks reached | Files touched |
|---|---|---|---|---|
| `__main__._amain` (scan) | #1, #3, #4, #5, #6, #7, #9–#14 | `load_config`, `_resolve_repo_properties`, `_preflight_standalone_tokens`, `shallow_clone`, `run_vulnhunt`, `publish_results`, `download_latest_report`, `issues_extract.extract_findings`, `issues_stage.post_issues` | subprocess, httpx, shutil, file write | `__main__.py`, `clone.py`, `runner.py`, `publish.py`, `issues_remote_report.py`, `issues_extract.py`, `issues.py`, `repo_properties.py` |
| `__main__._amain_verify` (verify) | #2, #3, #4, #6, #13–#18 | `load_config`, `verify.run_verify` | subprocess, httpx, shutil, file write | `__main__.py`, `verify.py`, `verify_resolve.py`, `verify_extract.py`, `verify_runner.py`, `_github_verify.py`, `clone.py` |
| `harness scan_folder` | #19, #20 | `subprocess.Popen(["claude", ...])`, `find_results_dir`, `clean_*_results` | subprocess, file write/read | `harness/local_harness/scan.py`, `harness/local_harness/clone.py` |
| `harness batch scan` | #19 | `clone.shallow_clone`, `scan.scan_folder_with_retry`, `collect` | subprocess, file write | `harness/local_harness/batch/run.py`, `harness/local_harness/batch/utils.py`, `harness/local_harness/scan.py`, `harness/local_harness/clone.py` |
| `harness benchmark run` | #20 | `clone_at_commit`, `scan_folder_with_retry`, `judge`, etc. | subprocess, file write | `harness/local_harness/benchmark/run.py`, `harness/local_harness/clone.py`, `harness/local_harness/scan.py` |
| `vulnhunter-fix/scripts/*.py` | various CLI files/paths | git helpers, validators, graph builders | subprocess, shutil, file write | ~30 scripts under `vulnhunter-fix/scripts/` |

### Subgraph Partition Table

| Partition | Inputs | Entry points | App-specific files | Shared nodes used |
|---|---|---|---|---|
| SG-1: Agent scan mode | #1, #3, #4, #5, #7, #9–#14 | `python -m agent --mode=scan` | `agent/__main__.py`, `agent/clone.py`, `agent/runner.py`, `agent/publish.py`, `agent/issues_extract.py`, `agent/issues.py`, `agent/issues_remote_report.py`, `agent/repo_properties.py`, `agent/issues_render.py`, `agent/manifest.py` | config, auth/token_client, _url, _github, audit, _stream_events |
| SG-2: Agent verify mode | #2, #3, #4, #6, #13–#18 | `python -m agent --mode=verify` | `agent/__main__.py`, `agent/verify.py`, `agent/verify_extract.py`, `agent/verify_resolve.py`, `agent/verify_runner.py`, `agent/verify_post.py`, `agent/_github_verify.py`, `agent/_body_reconstruct.py`, `agent/clone.py`, `agent/verify_refs.py` | config, auth/token_client, _url, _github, audit, _stream_events |
| SG-3: Harness batch/benchmark | #19, #20 | `python -m local_harness.batch.run scan`, `python -m local_harness.benchmark.run` | `harness/local_harness/scan.py`, `harness/local_harness/clone.py`, `harness/local_harness/batch/run.py`, `harness/local_harness/batch/utils.py`, `harness/local_harness/benchmark/run.py`, `harness/local_harness/benchmark/judge.py`, `harness/local_harness/benchmark/analyze_misses.py`, `harness/local_harness/benchmark/tally.py` | harness config, _url helpers (if shared) |
| SG-4: Fixer helper scripts | (script-specific CLI flags/files) | individual `vulnhunter-fix/scripts/*.py` invocations | `vulnhunter-fix/scripts/*.py`, `vulnhunter-fix/vulnhunter_fix/graph/*.py` | N/A |

### Pathological partition check

- No partition exceeds 20 inputs or 15 app-specific files.
- No single non-shared function connects all entry points.
- `vulnhunter-fix/scripts/` is treated as a single partition of tooling scripts; the scripts are mostly independent validators, so this partition could be further split, but the count is acceptable.
- All partitions are `PRODUCTION`:
  - SG-1 and SG-2 are the main `python -m agent` workflows.
  - SG-3 is the developer harness; files under `harness/` are production tooling.
  - SG-4 is the `/vulnhunter-fix` helper package; invoked by the fix skill in production workflows.
  - No entry point is gated behind `env != 'production'` or similar.

---

## Step 1e — Authorization & Classification Gate Audit

Grep for `.contains(`, `includes(`, `indexOf(`, `has(` in authorization helpers did not return meaningful hits (none of these string methods are used for ACL checks in the audited production code).

Project-specific authorization checks:
- `vulnhunter-agent/agent/_url.py:inject_token` uses host matching + optional `allowed_path_prefixes` to decide whether to attach a GitHub token.
- `vulnhunter-agent/agent/verify_resolve.py:resolve_repo_hint` uses `_URL_LIKE_RE` and an `allowed_hosts` set to decide whether a comment-supplied repo hint may be cloned.
- `vulnhunter-agent/agent/publish.py:_validate_token_compatibility` compares the publish destination host to `config.github.host`.
- `vulnhunter-agent/agent/auth.py` and `token_client.py` handle token acquisition.

No `String.contains`/substring-style allowlist bypass candidates were found. The classification/dispatch based on regexes appears consistent (host/path matching via `urlparse`, `.lower()` normalization).

---

## Step 1f — Authentication Path Enumeration

| Entry point group | Credential required | Cryptographic binding | Identity source | Notes |
|---|---|---|---|---|
| `--mode=scan` (scan-only, no publish/issues) | none for public repos; `scan_token` for issues, `reports_token` for publish | Token verified by GitHub REST preflight (`_preflight_standalone_tokens`) and per-request Bearer header | `[github].scan_token` / `[github].reports_token` / broker token files | Broker mode delegates minting to broker daemon. |
| `--mode=scan` with `--publish` | `reports_token` + host compatibility check | Token verified against `api_base` `/installation/repositories` | config/env token | URL host must match `github.host`. |
| `--mode=scan` with `--issues` | `scan_token` | Token verified against `api_base` `/installation/repositories` | config/env token | `issues_target_repo` can diverge from `repo_url`. |
| `--mode=verify` | `scan_token` | Token verified in `_preflight_standalone_tokens` and all REST/GraphQL calls | config/env token | Clone + issue fetch + comment post all reuse the same token. |
| HTTP app (`vulnhunter-agent/vulnhunter/app.py`) | operator-supplied key/header | no audited cryptographic binding | request header/key | Lightweight wrapper; auth delegated to caller/environment. |

No branches that accept identity without cryptographic verification were identified; the CLI requires a token file or env value, and the tokens are exercised against GitHub before use.

No `bypass` / `skip auth` / `without token` comments were found in production source.

---

## Step 2 — Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization | Attacker profile (derived) |
|---|---|---|---|---|
| `python -m agent --mode=scan <repo-url>` | `agent/__main__.py:808` — `_preflight_standalone_tokens` validates required tokens | `agent/__main__.py:523` — GitHub token checked against `/installation/repositories` | NONE | Any party with CLI access; if tokens are valid, they are the GitHub identity the tokens represent. |
| `python -m agent --mode=verify <issue-url>...` | `agent/__main__.py:1097` → `verify.run_verify` | GitHub token checked during issue fetch and clone | NONE — all issues supplied on CLI are processed | Any party with CLI access and a valid scan token. |
| `python -m local_harness.batch.run scan` | NONE (reads local `REPO_LIST.txt`, local tokens) | Tokens used for clone/issues, validated by GitHub | NONE | Operator / anyone who can place entries in `REPO_LIST.txt`. |
| `python -m local_harness.benchmark.run` | NONE | Tokens used for clone, validated by GitHub | NONE — benchmark clones arbitrary public URLs by design | Operator. |
| `vulnhunter-fix/scripts/*.py` | NONE | NONE | NONE | Operator / CI runner. |

| Entry-point group | Attacker controls | Attacker does NOT control | Existing attacker capabilities (Gate 3 baseline) |
|---|---|---|---|
| `--mode=scan` | #1 repo URL, #3–#14 config/CLI overrides, #13 TOML values, #14 env values | GitHub token secrets, broker private key, model host endpoint (unless `--model` used) | Can clone arbitrary git URLs, run the scanner, publish results, post issues. |
| `--mode=verify` | #2 issue URLs, #16–#18 issue body markers/comments, #3–#14 config/CLI | Token secrets, broker key, target repo commit unless `--commit` specified | Can trigger clone of target repo + arbitrary additional repos if aliased/allow-listed, and can influence the verifier prompt via comments. |
| Harness batch/benchmark | #19 repo list lines, #20 benchmark source-code URLs | Token secrets, harness config path | Can cause the harness to clone and scan arbitrary repo URLs. |
| Fixer scripts | script CLI args and config files | git binary itself, GitHub tokens (indirectly via env) | Can run validation/gating scripts against chosen repo paths. |

### Anti-pattern check

No evidence of the following being used as the *sole* basis for authentication/authorization:
- route/path naming ("internal", "admin")
- comments asserting upstream protection
- skip-auth flags
- optional TLS client auth
- deployment-context inference
- upstream proxy header claims without cryptographic binding

---

## Step 3 — Trust Boundaries

| Boundary | Location | Input source | Validation |
|---|---|---|---|
| CLI surface | `vulnhunter-agent/agent/__main__.py:_build_parser` | User/operator args | argparse type/range checks; mode-specific flag validation; repo URL count. |
| Config file | `vulnhunter-agent/agent/config.py:load_config` | `args.config`, env `VULNHUNT_AGENT_CONFIG` | TOML schema validation via dataclasses. |
| GitHub API boundary | `vulnhunter-agent/agent/__main__.py:_preflight_standalone_tokens` | `[github]` tokens | REST preflight to `/installation/repositories`. |
| Repo clone boundary | `vulnhunter-agent/agent/clone.py:shallow_clone`, `clone_at_commit` | CLI `repo_url`, verify `target_repo_url`, resolved `repo_hint` | argv-option rejection, `--` separator, hex-SHA validation, host/path-scoped token injection. |
| Results dir boundary | `vulnhunter-agent/agent/runner.py:_compute_results_dir` | Agent-computed name | Created under clone dir; `_check_no_prior_results` guards. |
| Publish boundary | `vulnhunter-agent/agent/publish.py:publish_results` | `source_repo_url` (CLI), `results_dir` (agent-computed) | Token/host compatibility check; `parse_owner_repo` extracts owner/repo; no path-traversal guard on parsed segments. |
| Issue body marker boundary | `vulnhunter-agent/agent/verify_extract.py:extract_markers` | GitHub issue body | Regex validation rejects `/`, `\\`, and `..` in `results_dir`. |
| Verify scratch boundary | `vulnhunter-agent/agent/verify.py:_contained_run_dir` | Agent-computed `run_id` from issue markers | `.resolve()` + `is_relative_to` guard. |
| Report download boundary | `vulnhunter-agent/agent/issues_remote_report.py:download_named_report` | `results_dir_name` from issue marker | validated by marker extraction; used in sparse-checkout path. |
| Issue rendering boundary | `vulnhunter-agent/agent/issues_render.py:render_body` | `Finding` fields from README | HTML-escape + markdown metacharacter escaping for attacker-influenced fields. |
| LLM prompt boundary | `vulnhunter-agent/agent/runner.py:_build_vulnhunt_prompt` | `repo_url`, `results_dir`, `clone_path` | Inserted verbatim; no template-level escaping of braces (plain f-string chosen). |
| External network boundary | All `httpx` clients | Config-derived hosts + parsed repo URLs | TLS verify controlled by `[tls] verify = ...`; no certificate pinning. |

---

## Step 4 — Build-Time Code Swapping Detection

- No build script copies files from `prod-impl/` vs `mock-impl/` directories.
- `install.sh` copies skill files to `~/.claude/skills/`, but it copies the same set of source files regardless of environment.
- `Makefile` not present.
- `vulnhunter-fix/scripts/` contain build-time linters/validators that operate on the source tree and prompt files; there is no evidence that a production vs. mock source directory is substituted.
- The audited production code is the code in the checked-out working tree; no additional indirection detected.

---

## Prominent Candidates for Phase 2 Tracing

These candidates are derived from the sink-vs-input mapping above. Phase 2 agents should confirm/disprove each with a concrete data-flow proof.

| ID (candidate) | Likely CWE | Input → Sink | Why candidate |
|---|---|---|---|
| C-001 | CWE-22 | `repo_url` (#1) → `_derive_repo_name(repo_url)` → `target = base / name` → `shutil.rmtree(target)` / git clone | `_derive_repo_name` preserves `..` as a valid filename segment because its regex allows `.`; a URL ending in `..` resolves the clone target outside `clone_base_dir`. |
| C-002 | CWE-22 | `source_repo_url` (#1) → `parse_owner_repo` → `rel_path = f"{source_owner}/{source_name}/..."` → `shutil.copytree(results_dir, dest_clone / ...)` | Owner/repo segments are not validated for `/` or `..`; malicious URL can escape the destination clone directory or overlap existing paths. |
| C-003 | CWE-22 / deletion | `--clone-dir` / config `scan.clone_base_dir` (#5) + `repo_url` (#1) → `shallow_clone` | `--re-clone` calls `shutil.rmtree(target);` combined with C-001 can delete directories outside the intended clone base. |
| C-004 | CWE-77 / CWE-78 (argv) | `repo_url` (#1) → `inject_token` → git clone/fetch argv | Already guarded by `_reject_option_like` and `--`; trace to confirm guard is complete for all code paths (target clone, additional repo clone, verify clone). |
| C-005 | CWE-918 | `repo_hint` / issue comments (#18) → `resolve_repo_hint` → `clone_additional_repo` | Allow-list hosts + aliases exist; verify bypass paths (case, IDN, scp-like ssh form, alias squatting). |
| C-006 | CWE-441 | `repo_url` (#1) → `inject_token` with `allowed_token_path_prefixes` | Verify that token scoping is applied consistently for `--mode=verify` additional repos and not accidentally relaxed. |
| C-007 | CWE-79 / markdown injection | `Finding.*` fields (#21) → `render_body` | Sanitization (`html.escape` + backslash escape) exists; verify it covers every interpolated field and cannot be bypassed via HTML entities or nested braces. |
| C-008 | CWE-20 / CWE-74 | `repo_url` (#1) / issue markers (#16) → `_build_vulnhunt_prompt` f-string interpolation | LLM prompt injection via malicious repo URL or issue content could influence model behavior despite tool allow-list. |
| C-009 | CWE-22 / CWE-73 | `--clone-dir` (#5), `--scratch-dir` (#6), audit paths (#9–#10) → `os.makedirs` / `Path(...).mkdir` | Verify these path overrides are resolved and contained (e.g., no symlink escapes). |
| C-010 | CWE-200 / information disclosure | `VULNHUNT_*` env / config values | Verify secrets (tokens) are redacted before logging/audit; `_format_preflight_failure` already masks token; check other paths. |

---

## Production Reachability Summary

| Partition | Reachability | Gating code |
|---|---|---|
| SG-1 scan mode | PRODUCTION | `vulnhunter-agent/agent/__main__.py:main()` → `_amain` |
| SG-2 verify mode | PRODUCTION | `vulnhunter-agent/agent/__main__.py:main()` → `_amain_verify` |
| SG-3 harness | PRODUCTION | `harness/local_harness/batch/run.py`, `harness/local_harness/benchmark/run.py` |
| SG-4 fixer scripts | PRODUCTION | invoked by `/vulnhunter-fix` skill and CI |

---

## Notes for Phase 2 Dispatch

- Begin with **C-001** / **C-002** (path traversal) and **C-004** (argv injection) because they are unauthenticated, high-impact, and have clear sink data flows.
- Trace **C-005** / **C-006** in the verify-mode pre-flight path next.
- Treat **C-007** / **C-008** as lower-priority NAV candidates; they rely on output-sink behavior rather than direct code execution.
- `vulnhunter-fix/scripts/` should be assigned at least one trace agent to confirm no exploitable argv/path sinks in the fixer helper scripts.
