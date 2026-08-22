# Phase 1 — Reconnaissance / Attack Surface Report

**Target**: `/Users/schenksj/tmp/x/vulnhunter` @ `main` (4042d34)
**Mode**: READ-ONLY (no dependency install, no code execution)
**Results dir**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter_VULNHUNT_RESULTS_2026-08-20-212232`

---

## Step 1 — Structural Overview

**Languages**: Python 3.11/3.12 (~16k LoC production), Bash, Windows `.cmd`, Markdown (skill prompts — these are *data consumed by an LLM*, treated as a sink/prompt surface, not as executable source).

**Frameworks / libraries**:
- `claude-agent-sdk` (drives Claude Code CLI as a subprocess; the CLI is the primary "engine")
- `httpx` (all HTTP; GitHub REST + GraphQL, OAuth token endpoint)
- `jsonschema` (Draft 2020-12) for `scan_manifest.schema.json`, `verify_disposition.schema.json`, finding/result/plan/triage artifacts
- `tenacity`, `certifi`
- `graphifyy`/`graphify` (optional third-party AST graph backend for `vulnhunter-fix`, with a grep fallback)
- stdlib only otherwise: `subprocess`, `tomllib`, `json`, `re`, `shutil`, `pathlib`
- **No web server, no inbound listener, no webhook receiver anywhere in the repo.** Every component is an outbound CLI process.

**Module / package structure** (production code; `tests/`, `evals/`, `__pycache__`, `eval_rep/`, `.vulnhunter-fix/`, `*.egg-info` excluded):

| App / module | Path | Role |
|---|---|---|
| **AGENT** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/` (46 files) | Headless runtime: clone target repo → run `/vulnhunt` via SDK → publish results → file GitHub issues; `--mode=verify` drives `/vulnhunt-fix-verify` |
| **HARNESS** | `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/` (12 files) | Batch scanner over a repo list + detection-accuracy benchmark (clone → scan → LLM judge → tally) |
| **FIX** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/` (`vulnhunter_fix/`, `scripts/`, `config.json`, `collaborators.json`) | Remediation skill: parse findings → build call graph → worktree → fix → gates → PR/issue delivery |
| **INSTALL** | `/Users/schenksj/tmp/x/vulnhunter/install.sh`, `install.cmd`, `uninstall.sh`, `uninstall.cmd` | Copies the three skills into `~/.claude/skills`, builds a bundled venv, installs deps from PyPI |
| **SKILLS (data)** | `vulnhunt/`, `vulnhunt-fix-verify/`, `vulnhunter-fix/prompts/`, `templates/` | Markdown prompt/template files — LLM-consumed instructions; relevant as prompt-injection *targets* and as body templates |

### Step 4 — Build-Time Code Swapping Detection
- **No mock-vs-prod parallel trees.** `find . -iname '*mock*' -type d` → 0 hits.
- `install.sh:122` `cp -R "$src" "$dst"` copies skill dirs verbatim into `~/.claude/skills/<name>` — a copy, not a variant swap. `install.sh:126` stamps `.installed-from` with the source SHA.
- **Build-time injected module**: `vulnhunter-agent/agent/skill_version.py:20-28` imports `agent._build_version.BUILD_VERSION`, written by a `scripts/write-build-version.sh` that **does not exist in this checkout**; `resolve()` silently returns `"unknown"`. Supply-chain surface, no prod/mock ambiguity.
- **Dual deployment layout**: `vulnhunter-agent/agent/manifest.py:109-116` resolves the schema by `Path(__file__).parent.parent`, documented as working for both editable-install and the Docker `/app` layout; `build_settings.py:27` denies `/app` reads in the sandbox, confirming `/app` is the production root.
- **Config-source ambiguity** (functional equivalent of a swap): `config.py:332-355` — `--config` → `$VULNHUNT_AGENT_CONFIG` → `agent/config.toml`. The env var silently redirects every credential and `broker_token_dir`.
- **Conclusion**: analysis targets the source tree as-is; no build-output redirection required.

---

## Step 1a — Sink Inventory (pre-pass)

### S-A. Process execution (`subprocess`) — no `shell=True`, no `os.system`, no `eval`/`exec`/`pickle`/`yaml.load` anywhere in the repo
| # | file:line | Sink | argv user-derived? |
|---|---|---|---|
| S1 | `vulnhunter-agent/agent/clone.py:118-123` | `git clone --progress --depth 1 -- <url> <target>` | yes (repo URL); `--` separator + `_reject_option_like:109` |
| S2 | `vulnhunter-agent/agent/clone.py:148-155` | `git remote set-url origin <repo_url>` | yes |
| S3 | `vulnhunter-agent/agent/clone.py:224-230,250-265,275-282` | `git rev-parse HEAD`, `git fetch --depth 1 -- <url> <commit>`, `git checkout --detach <commit>` | commit hex-gated `clone.py:28,200-208` |
| S4 | `vulnhunter-agent/agent/runner.py:375-381` | `subprocess.run([_GIT_EXECUTABLE,*args], cwd=clone_dir)` | static args |
| S5 | `vulnhunter-agent/agent/publish.py:170-177,298-305` | git push/fetch with `authed_url` (**token in argv**), config branch, `rel_path`, commit msg | partly |
| S6 | `vulnhunter-agent/agent/issues_remote_report.py:69-71,112-131,217-236` | `git clone --branch <b> <authed_url>`, `sparse-checkout set --no-cone /<sparse_path>/*` | yes; uses bare `"git"` (PATH) unlike S4/S5 |
| S7 | `vulnhunter-agent/agent/_llm.py:269-282`, `runner.py:1016` | Claude Agent SDK spawns the Claude Code CLI | prompt is user/repo-derived |
| S8 | `harness/local_harness/clone.py:65-106,136-139` | `git init/remote add/fetch/checkout/clone` | **yes — raw ground-truth JSON + REPO_LIST lines** |
| S9 | `harness/local_harness/scan.py:206-224` | `claude -p <prompt> --allowedTools Read Write Edit **Bash** Agent --permission-mode acceptEdits --add-dir <clone parent>` | **highest-value sink** |
| S10 | `harness/local_harness/benchmark/judge.py:92-98` | `claude -p <README-derived prompt>` (no tools) | yes |
| S11 | `harness/local_harness/benchmark/analyze_misses.py:262-280` | `claude ... Bash(grep:*) --permission-mode acceptEdits --add-dir <state-derived>` | yes |
| S12 | `vulnhunter-fix/scripts/clone_repo.sh:44,50,55,58,80-88,96,108` | `gh repo fork`, `gh api user`, `gh repo edit`, `gh api repos/{fork}/collaborators/{user} -X PUT`, `git clone` | **yes; `$FORK_TARGET` unquoted at :44** |
| S13 | `vulnhunter-fix/scripts/check_repo_access.sh:15` | `gh api "repos/${OWNER_REPO}"` | yes, no shape validation |
| S14 | `vulnhunter-fix/scripts/setup_worktree.sh:90,101-109` | `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"`, `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` | **`BASE_BRANCH` unvalidated** |
| S15 | `vulnhunter-fix/scripts/detect_mode.sh:44,50` | `git rev-parse`, `git remote get-url origin` | output re-emitted for shell parsing |
| S16 | `vulnhunter-fix/scripts/check-scope.py:55-59`, `check-committed-test-naming.py:55-58`, `worktree-reset.py:41-44` (`reset --hard`, `clean -fdx`) | git via list argv | ref guards present/partial |
| S17 | `vulnhunter-fix/scripts/run-gates.py:237-239,293` | `subprocess.run([sys.executable, <gate script>, *argv_tail])` | argv_tail from result/sidecar JSON |
| S18 | `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127-131` | `grep -rIin --include=... -E <re.escape(symbol)> <root>` | escaped |
| S19 | `vulnhunter-fix/scripts/preflight.py:71,90,105-107,209-214` | `git/gh/claude --version` (PATH-resolved), `git init` in `mkdtemp(dir=".")` | writes into CWD |
| S20 | `vulnhunter-fix/scripts/_skill_bootstrap.py:76,78` | `subprocess.run`/`os.execv(<skill>/.venv/bin/python3, sys.argv)` | re-exec from skill dir |
| S21 | `vulnhunter-fix/scripts/pr-body-check.py:55-63` | `pytest` in skill root | dev-only |
| S22 | `install.sh:57-70`, `install.cmd:106-131` | `python -m venv`, `pip install`, `python -c` importing `_skill_bootstrap` | **download-and-execute from PyPI** |

### S-B. Filesystem write / delete / path construction
`vulnhunter-agent/agent/clone.py:79-88,126,133` (`base / _derive_repo_name(url)`, `shutil.rmtree(target)`) · `runner.py:398-408,618` · `manifest.py:102-105` · `audit.py:272-286,333-347` (0600/0700) · `publish.py:266,327-343` (`rmtree`+`copytree`) · `issues_remote_report.py:110,133,215,238,247` (`rglob(<issue-body-derived name>)`) · `verify.py:298-301,751-764,814-815,995,1011,1036-1063` · `verify_extract.py:340` · `verify_resolve.py:234,249-252` · `verify_runner.py:282,290-325` · `audit_extract.py:157` — vs — `harness/local_harness/clone.py:57,59,64,91,130,132` (`rmtree`/`makedirs` on GT-derived paths) · `benchmark/run.py:84` (`join(CLONE_BASE_DIR, key)`) · `scan.py:88,92,107,112,238` · `batch/utils.py:41,47,70-73` (`rmtree`+`copytree` into `--upload-dir`) · `benchmark/analyze_misses.py:321,327,349,369` · `config.py:56-61` — vs — `vulnhunter-fix/scripts/build_graph.py:123-125,161-174` · `sweep-root-causes.py:143-146,358` · `worktree-reset.py:132-136` · `parse-tier-judgment.py:119-121` · `validate-verification.py:102-112` · `vulnhunter_fix/graph/build.py:89-101,282` · `setup_worktree.sh:41,56-60,86` · `clone_repo.sh:96,108` · `preflight.py:209,223-234` — vs — `install.sh:55,118,122,126`, `uninstall.sh:22,26`, `install.cmd:58,62,71,100`, `uninstall.cmd:20` (HOME-guarded `rm -rf`).

### S-C. URL construction / interpolation into HTTP clients (SSRF & path-traversal sweep — MANDATORY)
| file:line | Construction | Note |
|---|---|---|
| `vulnhunter-agent/agent/_github.py:32` | `f"https://{host}/api/v3"` | `host` unvalidated |
| `vulnhunter-agent/agent/_github_verify.py:246,285,348,460,553-555,578` | `f"{api_base(host)}/repos/{owner}/{repo}/issues/{n}..."`, `/graphql` | owner/repo/number un-encoded |
| `vulnhunter-agent/agent/_github_verify.py:311-312,329,370-371,380` | **follows `Link: rel="next"` URL verbatim** on a client carrying the Bearer token (`:595-599`) | server-directed request |
| `vulnhunter-agent/agent/verify.py:188-197,643-647` | API host taken from the **CLI issue URL**, never compared to `config.github.host` | token sent to that host |
| `vulnhunter-agent/agent/_url.py:80-126` | `netloc = f"x-access-token:{token}@{host}"`; host pin `:114`; path-prefix guard `:116-119` only when `allowed_path_prefixes is not None` | |
| `vulnhunter-agent/agent/__main__.py:902-909` | scan clone omits `allowed_token_path_prefixes` → `None` → **any path on the configured host gets the token** | |
| `vulnhunter-agent/agent/repo_properties.py:128-129`; `__main__.py:557,577` | `f"{api}/repos/{owner}/{name}/properties/values"`, `/installation/repositories` | |
| `vulnhunter-agent/agent/issues.py:241,255,268,335,381,423,1063-1088` | label/issue/comment endpoints; `quote(label,safe="")` on labels; issue number int-cast (`:838-853`) | |
| `vulnhunter-agent/agent/issues_fetch.py:92-98`; `publish.py:91-135,188-206` | list-issues; dest-repo create; host allow-list guard at `publish.py:188-206` | |
| `vulnhunter-agent/agent/issues_render.py:68-89,133,238-239` | blob URL from dest repo + branch + owner/name + timestamp + results-dir name; `#anchor` from LLM id/title | into issue body |
| `vulnhunter-agent/agent/verify_resolve.py:63-100` | **SSRF guard**: LLM `repo_hint` must be on `allowed_hosts`, or an exact operator alias key | mitigation present |
| `vulnhunter-agent/agent/auth.py:117-118` | OAuth token endpoint POST | config |
| `harness/local_harness/clone.py:17` | `"/".join(parts[:5])` from GT `source_code` — **no scheme/host allowlist** | contrast `batch/run.py:41-48` |
| `harness/local_harness/batch/run.py:32-64` | host/path validator — but the **original string** is what reaches `git clone` (`clone.py:137`) | validator/consumer mismatch |
| `vulnhunter-fix/scripts/clone_repo.sh:27,96,108`; `check_repo_access.sh:11,15` | `sed`-parsed `OWNER_REPO`/`REPO_NAME` interpolated into a clone URL and a `gh api` REST path | no shape validation |
| `vulnhunter-fix/scripts/clone_repo.sh:77-88` | `f"repos/{fork_full}/collaborators/{user}"` from `collaborators.json` | ACL-granting path |
| No `curl`/`wget`/`urlopen`/`requests` anywhere; `install.*` performs network I/O only via `pip`. |

### S-D. Prompt-construction sinks (LLM prompt injection)
`vulnhunter-agent/agent/runner.py:132-213` (kickoff; **git branch name + `origin` remote URL interpolated verbatim, no delimiters**) · `issues_extract.py:200-206` (whole scan README between plain `----- BEGIN/END REPORT -----`, **no nonce, no boundary neutralization**) · `issues_dedup.py:129-162` (nonce-delimited `<untrusted-data nonce=…>`, output allow-listed — mitigated) · `verify_refs.py:132-145` + `verify.py:960-971` (boundary tokens neutralized) · `verify_runner.py:118-153` · `verify_extract.py:243-326` (BEGIN/END UNTRUSTED + `_neutralize_markers:58-70`) · `_llm.py:270-280` (`tools=[]`, `allowed_tools=[]`, `skills=[]` envelope) — vs — `harness/local_harness/scan.py:197-224` (prompt + **Bash-enabled agent** over an attacker repo) · `benchmark/judge.py:74-98` (scanner README → judge) · `analyze_misses.py:225-280`.

### S-E. Markdown / GitHub-body rendering sinks (content injection into issues & PRs)
`vulnhunter-agent/agent/issues_render.py:92-95` (**issue title unsanitized**), `:104-118` (`_sanitize_for_issue_body`: `html.escape` + `\`` `` ` `` `[` `]` — **`{`/`}` not escaped**), `:134-164` (**sequential `str.replace` loop → order-dependent placeholder re-substitution**), `:40-42,158-160` (machine markers), `:226-262` · `issues.py:645-647,726-779,960-976` · `verify_post.py:73-80,150-170` (**LLM `issue_comment` and attacker-authored `original_body` posted verbatim**) — vs — `vulnhunter-fix/vulnhunter_fix/delivery.py:140-164` (residual-risk section, unescaped), `:191-200,235-276` (**table cells not `|`-escaped**; Gate 6 re-parses them) · `templates/pr_body.md`, `issue_body.md` · `scripts/validate_pr_body.py:45-53` (`Closes #N` counted anywhere incl. fences) · `check-idempotency.py:21-22`.

### S-F. Regex (ReDoS)
`vulnhunter-agent/agent/issues_dedup.py:40` (`<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->` over ≤65 KB attacker issue bodies) · `verify_extract.py:88-92` (greedy class ending in `_` before literal `_VULNHUNT_RESULTS_`; body length uncapped) · `_llm.py:218` (lazy `.*?` + `\s*` on unterminated fence) — vs — `harness/.../analyze_misses.py:123` (`re.escape`d) — vs — `vulnhunter-fix/scripts/parse_results.py:56-63,80-90,184-191,232-235` (**nested quantifier over alternating class at :232**) · `sweep-root-causes.py:250-256` (patterns file × every repo file ≤1 MB, **no timeout**) · `vulnhunter_fix/graph/fallback.py:28,87-90` · `compute-completeness-tier.py:97-129`.

### S-G. Deserialization / schema validation
JSON only — `json.loads`/`resp.json()` at ~30 sites (enumerated per module in the sub-inventories). Schema-validated: `manifest.py:91-100`, `verify_runner.py:214-228`, `vulnhunter-fix/scripts/validate-{finding,result,fix-plan,triage}.py`, `parse-tier-judgment.py:44-50`. TOML via `tomllib.load` (`config.py:422`). Hand-rolled YAML-ish parsers (no loader, no exec): `crypto-trust-chain-checkers.py:79-114`, `sweep-root-causes.py:74-105`. **No `pickle`, `yaml.load`, `marshal`, `shelve`, `eval`, `exec` anywhere.**

### S-H. Secret / credential handling & TLS
`build_settings.py:145,181,218-223` (`ANTHROPIC_AUTH_TOKEN`/`ANTHROPIC_API_KEY` into settings JSON), `:135` (`NODE_TLS_REJECT_UNAUTHORIZED: ""` clobbers operator value) · `token_client.py:92,96-112` (broker file → Bearer) · `_github_verify.py:115-120` (Bearer baked into long-lived client defaults) · `auth.py:53-58,117` (`resolve_verify` — no `verify=False` path) · `_url.py:28-48` `redact()` · `__main__.py:652-663` `_token_fingerprint` · `publish.py:253-257` + `issues_remote_report.py:100,108,198,211` (**token in git argv → process table**) · `runner.py:388-393` (**git stderr logged un-`redact`ed**, unlike `publish.py:179`) · `audit.py:350-369` (all strings redacted; files 0600) · `verify_runner.py:290-302` (full prompt appended to `agent.log`, unredacted) · `vulnhunter-fix/vulnhunter_fix/graph/config.py:24-30` + `preflight.py:335-344` (reads five vendor API-key env vars **to refuse**, backend-isolation check).

### Sink-inventory completeness cross-check (MANDATORY)
| App / module | Has ≥1 sink entry? | Evidence |
|---|---|---|
| AGENT — core (`__main__`, `config`, `auth`, `token_client`, `clone`, `_url`, `_github`, `_github_verify`, `build_settings`, `manifest`, `repo_properties`, `_transient`, `skill_version`) | PASS | S1–S4, S-C, S-H |
| AGENT — pipeline (`runner`, `audit*`, `issues*`, `publish`, `verify*`, `_llm`, `_stream_events`, `_body_reconstruct`) | PASS | S4–S7, S-D, S-E, S-F |
| HARNESS — `scan`, `clone`, `config`, `batch/*` | PASS | S8, S9, S-B |
| HARNESS — `benchmark/*` (`run`, `judge`, `tally`, `analyze_misses`, `finding_history`) | PASS | S10, S11, S-B |
| FIX — `scripts/*.sh` | PASS | S12–S15 |
| FIX — `scripts/*.py` (parse/intake/gates/validators) | PASS | S16, S17, S19, S-B, S-E, S-F |
| FIX — `vulnhunter_fix/` (`delivery`, `graph/*`) | PASS | S18, S-B, S-E, S-F |
| INSTALL — `install.sh/.cmd`, `uninstall.sh/.cmd` | PASS | S22, S-B |
| SKILLS (markdown data) | PASS (as sink targets) | S-D, S-E |
No app/module has zero sinks; no scoped re-grep was required.

---

## Step 1b — Input Inventory

**Total: 251 inputs across 41 entry points.** IDs are module-prefixed: **AC-**n agent-core, **AP-**n agent-pipeline, **H-**n harness, **F-**n vulnhunter-fix. Trust levels reflect Phase 1's pessimistic rule (record what the audited code does at face value).

### Trust-level key for this codebase
- **unauth** — any GitHub user who can open/edit an issue or comment on the target repo, or author a commit/branch/README in a repo that gets scanned. This is the real external attacker here.
- **repo-controlled** — content of the repository under scan (files, branch names, remote URL, planted directories). Adversarial by definition: the tool's whole job is to scan untrusted code.
- **model** — LLM output. Second-order untrusted: the model reads unauth/repo-controlled text, so its output inherits that taint.
- **operator** — CLI flags, TOML/JSON config, env vars supplied by whoever runs the process.
- **internal** — files written by an adjacent broker/sidecar process.

### AC — vulnhunter-agent core (56 inputs, 4 entry points)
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
| AC-43 | **GitHub issue object** (`number,state,state_reason,title,body,closed_at,html_url`) | `_github_verify.py:253-262` | `FetchedIssue` | verify | **unauth** |
| AC-44 | **Issue comment** (`body,id,user.login,created_at`) | `_github_verify.py:298-308` | `IssueComment` | verify | **unauth** |
| AC-45 | **Issue events** (`event,actor.login,created_at,commit_id`) | `_github_verify.py:360-367` | `IssueEvent` | verify | **unauth** |
| AC-46 | **`Link` response header → next request URL** | `_github_verify.py:311-312,329,370-371,380` | `next_url` | verify | server |
| AC-47, AC-48 | GraphQL `userContentEdits` nodes (`diff`,`editedAt`,`editor.login`); `errors[]` into exception | `_github_verify.py:482-539`; `:483-486` | `UserContentEdit` | verify | **unauth** |
| AC-49, AC-50 | `resp.text[:500]` into error; new-comment `html_url` | `_github_verify.py:233`; `:564-565` | | verify | unauth / authenticated |
| AC-51..AC-54 | `git rev-parse HEAD` stdout; cloned-repo origin URL; results-dir name / scan report; git stderr | `__main__.py:429,1202-1203,910,1183,1187,426`; `clone.py:163,231,269,286`; `manifest.py:102` | `sha`, `repo_slug`, `results_dir` | scan/verify | **repo-controlled** |
| AC-55, AC-56 | `_build_version.BUILD_VERSION`; JSON schema file | `skill_version.py:24-27`; `manifest.py:115-116` | | any | internal |

### AP — vulnhunter-agent pipeline (81 inputs, 11 entry points)
| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| AP-1..AP-15 | **LLM extractor output**: root `parsed`; `findings[]`; per-finding `id`,`title`,`cwe`,`cwe_name`,`severity`,`location`,`root_cause`,`data_flow`,`entry_point`,`exploit_description`,`exploit_impact`,`fix_strategy`,`severity_rationale` | `issues_extract.py:209-219,273-288,153-175` | `raw`, `Finding.*` | `extract_findings` | **model** |
| AP-16..AP-18 | LLM dedup output `duplicates[]`, `finding_id`, `issue_numbers[]` | `issues_dedup.py:316-334` | `parsed`,`fid`,`nums` | `_semantic_pass` | model (allow-listed `:326-332`) |
| AP-19..AP-22 | LLM verify-refs `requested_sources[]`, **`repo_hint`**, `claim_excerpt`, `reason` | `verify_refs.py:161,175-198` | `hint`,`excerpt` | `extract_cross_repo_references` | **model → clone URL** |
| AP-23..AP-27 | LLM `verify_disposition.json`: payload, `finding_id`, `verdict`, **`issue_comment`**, `rationale` | `verify_runner.py:165,196`; `verify.py:686-690,1108,1122-1123` | | `classify_output`, `_post_dispositions` | model (schema-validated `:214-228`) |
| AP-28..AP-34 | LLM raw text pre-parse; text echoed in error; SDK `AssistantMessage` prose; `ToolUseBlock` input; `TaskStartedMessage.description`; `ResultMessage` cost/turns; `SystemMessage.data` | `_llm.py:306,448,453-454`; `_stream_events.py:250-256,89-115,168-174,459-466`; `runner.py:1226-1253` | | streaming | model / semi |
| AP-35..AP-42 | **Scan README full text** → LLM prompt; results-dir basename; `poc/`+`exploit_tests/` filenames; results-dir discovery by mtime; prior-results names; downloaded remote report tree (`rglob`); issue-body template | `issues_extract.py:195-206,66,108-112,134-146,292-293`; `audit_extract.py:38-57`; `runner.py:228-244,411-431`; `issues_remote_report.py:140-152,245-266`; `issues_render.py:34,127` | `content`,`user_msg` | issues stage | **repo-controlled / unauth** |
| AP-43..AP-46 | Issue `body` (REST); **GraphQL `userContentEdits[].diff` → `original_body`**; `editedAt`; `editor` | `verify.py:542-543,556-562,574,545-554`; `_body_reconstruct.py:75-92` | `snapshot` | `_fetch_all_issues` | **unauth** |
| AP-47..AP-49 | Markers `vulnfix-key` (16 hex), `vulnhunt-finding-id` (`VULN-\d{3}`), **`vulnhunt-results-dir`** | `verify_extract.py:77-95,133-143` | `results_dir` → FS path + git sparse path | `extract_markers` | **unauth** |
| AP-50..AP-56 | Issue comment `body`/`author`/`created_at`; events `event`/`created_at`; issue `state`, `closed_at`; issue URL → owner/repo/number | `verify_extract.py:181-231`; `verify.py:508-518,944-951,166,188,306,643-658` | | verify | **unauth** / operator |
| AP-57..AP-63 | Open-issue `number`,`title`,`body`,`html_url`,`labels[].name`,`pull_request` sentinel; **`vulnfix-key` markers scraped from issue bodies** | `issues_fetch.py:108-110,171-181`; `issues_dedup.py:40,99-115` | `by_key` | dedup | **unauth** |
| AP-64..AP-70 | Create-issue/comment `html_url`; `html_url`→number parse; label/API `resp.text[:200/300]`; repo `owner_type`; `/user` login; open clean-scan issue list | `issues.py:339-344,427-433,838-853,246-281,346-435,679-724`; `issues_fetch.py:166`; `publish.py:108-133` | | issues/publish | semi |
| AP-71..AP-75 | **git branch name**; `rev-parse --short HEAD`; **`remote get-url origin`**; git stdout/stderr; clone-dir basename | `runner.py:289,280,290,297,303-328,385-395,181,299-300,350,408`; `publish.py:178-184`; `issues_remote_report.py:72-77` | `branch`,`repo_url` → **LLM prompt** | scan | **repo-controlled** |
| AP-76..AP-81 | `os.environ.copy()`; model name; Anthropic bearer; GitHub scan/reports tokens; schema file; `[verify]` aliases/prefixes/hosts | `publish.py:259-264`; `issues_remote_report.py:67-68`; `runner.py:120-129,540-549,676`; `issues.py:618`; `verify.py:174,905-912`; `verify_runner.py:204-206`; `verify_resolve.py:100-122` | | multiple | operator / **secret** |

### H — harness (38 inputs, 11 entry points)
| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| H-1..H-6 | CLI `command` (scan/status/collect), `--re-clone`, `--resume`, `--max-workers`, `--readonly`, **`--upload-dir`** | `harness/local_harness/batch/run.py:195-210` | `args.*`; upload-dir → `rmtree`+`copytree` (`utils.py:47,72-73`) | `batch.run` | operator |
| H-7, H-8 | **`REPO_LIST.txt` lines** → `urls`, `target_name` | `batch/utils.py:25-29`; `batch/run.py:91,98,112-114` | `url` → git argv + clone path | `batch.run scan` | **untrusted list** |
| H-9 | `BATCH_REPO_LIST_FILE` constant | `config.py:39` | | — | trusted |
| H-10..H-15 | CLI `--scan-only`,`--judge-only`,`--tally-only`,`--force-rescan`,`--force-rejudge`,`--repos`,`--findings`,`--max-workers`,`--skip-stable` | `benchmark/run.py:349-365` | | `benchmark.run` | operator |
| H-16..H-18 | **Ground-truth JSON**: file glob; `finding["source_code"]` → `repo_url`,`repo_name`,`commit_hash` (**no scheme/host/charset validation**); `finding_id`,`type`,`description` → judge prompt | `benchmark/run.py:56-61,88-91`; `clone.py:15-20` | | `benchmark.run` | **untrusted data file** |
| H-19, H-20 | State JSON (`results_dir`,`clone_dir` reused as paths); history JSON | `benchmark/run.py:98-104`; `finding_history.py:17-19` | `state` | benchmark | semi (LLM-influenced) |
| H-21, H-22 | **Cloned repo content**: dirs matching `_VULNHUNT_RESULTS_`; `README.md` size gate | `scan.py:56-60,69-70,81-89,104-113` | | `scan_targets` | **repo-controlled** |
| H-23..H-26 | **LLM output**: `benchmark_scan.log` JSONL (`total_cost_usd`,`modelUsage`,`api_error_status`); last log line; scanner `README.md` → judge prompt; judge JSON → state → tally markdown | `scan.py:44-49,122-169`; `batch/utils.py:130-154`; `judge.py:49-53,74-86,122-146`; `tally.py:218` | | scan/judge/tally | **model** |
| H-27..H-32 | CLI `--finding`, **`--state-file`** (arbitrary read), `--verbose`; state `results_dir` → `--add-dir` argv; GT `description`/`repo_name` → glob + prompt; scan artifacts (`phase2b_output.md`, `results/*`, `phase1_output.md`) | `benchmark/analyze_misses.py:356-360,369,384-387,416,448-450,227,152-181` | | `analyze_misses` | operator / model |
| H-33..H-37 | env `HOME` (guarded); env `USERPROFILE` (guarded); `SCRIPT_DIR` from `$0`/`%~dp0`; PATH lookup for `python3.11`/`py`; **PyPI network fetch (`graphifyy>=0.8.14,<0.9.0`)** | `install.sh:6,11-12,25-38,19,58,60`; `install.cmd:7,12,14,114-165`; `uninstall.sh:7,12`; `uninstall.cmd:8,13` | | install/uninstall | env / **remote code** |
| H-38 | *(negative result)* zero `os.environ`/`getenv` reads in the harness Python tree | — | — | — | — |

### F — vulnhunter-fix (84 inputs, 25 entry points)
| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| F-1..F-4 | env/CLI `TARGET_REPO`, `RESULTS_PATH`; `git rev-parse --show-toplevel`, **`git remote get-url origin`**; parsed `host`/`owner`/`repo`/`OWNER_REPO` | `vulnhunter-fix/scripts/detect_mode.sh:41-50,78-95` | | `detect_mode.sh` | **repo-controlled** |
| F-5..F-11 | CLI `REPO_URL`, `TARGET_DIR`, `--fork/--fork-org/--fork-prefix`; env `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST`; sed-derived `OWNER_REPO`/`REPO_NAME`; `gh api user --jq .login` | `scripts/clone_repo.sh:8-28,50` | | `clone_repo.sh` | **repo-controlled** / operator |
| F-12 | `collaborators.json` `.collaborators[].username`/`.role` | `scripts/clone_repo.sh:68-90`; `collaborators.json:2-6` | `user`,`role` → ACL grant | `clone_repo.sh` | operator |
| F-13, F-14 | CLI `REPO_URL`→`OWNER_REPO`; env `VULNFIX_GH_HOST` | `scripts/check_repo_access.sh:8-13` | | `check_repo_access.sh` | **repo-controlled** |
| F-15..F-18 | CLI `KEY` (hex-gated `:32`), **`SLUG`** (← cluster name ← finding titles), **`BASE_BRANCH`**; `REPO_ROOT`/`origin/HEAD` symref | `scripts/setup_worktree.sh:26-28,37,71-83` | | `setup_worktree.sh` | model / **repo-controlled** |
| F-19..F-29 | CLI results dir; **results `README.md`**; parsed `id,title,cwe,severity,exploit_test,status`, `location`, `root_cause`, `entry_point`, `data_flow`, `proposed_fix.*`, code-smell fields (both formats); `files.poc`/`files.exploit_test` filenames | `scripts/parse_results.py:369-373,329,66-71,99-123,221-238,282-288,136-172` | | `parse_results.py` | **model / repo-controlled** |
| F-30..F-34 | **GitHub issue body** markers `vulnfix_key`, `finding_id`, **`results_dir` (`[^\s<>]+` — path unvalidated)**; gh GraphQL `edits[].editedAt`/`diff`; `IssueRecord.*` | `scripts/issue_intake.py:34-42,64-66,80-82,93-140` | | `issue_intake` | **unauth** |
| F-35..F-38 | CLI `--repo-root/--work-dir/--findings`; findings JSON; finding `location`/`sink`/`files[0]` → `sink_symbol`; `id` (regex-narrowed) | `scripts/build_graph.py:108-114,145-159,54-70` | | `build_graph.py` | model |
| F-39..F-42 | CLI gate flags; result JSON `completeness_tier`,`status`,`sweep_ran`,`files_modified[]`,`test_file`; sidecar `anti_merge.*` | `scripts/run-gates.py:247-259,60-62,85-90,108-119` | → gate argv | `run-gates.py` | model |
| F-43..F-51 | CLI flags of `check-scope.py`, `check-body-completeness.py`, `check-idempotency.py`, `check-severity-mask.py`, `check-committed-test-naming.py`, `anti-merge-check.py`, `worktree-reset.py`; PR/issue body text; git symref + diff filenames | `scripts/check-scope.py:84-89`; `check-body-completeness.py:102,147-153`; `check-idempotency.py:47-48`; `check-severity-mask.py:110-111`; `check-committed-test-naming.py:74-77,113-126`; `anti-merge-check.py:39-43`; `worktree-reset.py:144-149` | | gates | model / repo |
| F-52..F-56 | CLI `--repo-root/--results-dir/--graph/--patterns/--out/--triage-dir`; result JSON `cwe`,`vuln_id`,`sink_symbol`,`callers_routed_through_fix`,`files_modified`,`file_path`; patterns markdown; **target-repo file text (≤1 MB each)**; graph JSON | `scripts/sweep-root-causes.py:348-353,276-285,74-105,249,116,155-192` | | `sweep-root-causes.py` | model / **repo-controlled** |
| F-57..F-60 | CLI `--diff/--plan/--result/--phase` (`-`=stdin); **diff text + `+++ b/<file>` paths**; CLI `--diff/--repo-root/--emit-sidecar`; approved-crypto/key-source YAML | `scripts/compute-completeness-tier.py:229-232,56-95`; `crypto-trust-chain-checkers.py:353-355,34-114` | | tier/crypto checkers | model / trusted |
| F-61..F-68 | CLI + PR-body citations `(file:line)`, column-7 callers; sidecar `callers_of_sink`,`confidence`; CLI body path + `--expected-issues`; `Closes/Fixes/Resolves #N`; clusters JSON; findings draft JSON; `--in/--sidecar-out` + raw LLM text | `scripts/validate-verification.py:292-295,98-136,110-160`; `validate_pr_body.py:98-104,45-53`; `cluster_score.py:150-157`; `validate_findings_draft.py:136-139`; `parse-tier-judgment.py:88-105` | | validators | model |
| F-69..F-73 | CLI repo root; target-repo file suffixes/markers; CLI `--body`/`--body-stdin`; `--prompts-dir`; artifact paths + parsed JSON of the four schema validators | `scripts/language-detect.py:124,100-107`; `pr-body-check.py:103-107,144-145`; `prompt-lint.py:69`; `validate-{finding,result,fix-plan,triage}.py:37-52` | | misc | operator / model |
| F-74..F-79 | env `VULNFIX_SKILL_REEXEC`; env `GRAPHIFY_PARALLEL`; env `ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MOONSHOT_API_KEY` (read-to-refuse); `os.environ.copy()`+`GIT_TEMPLATE_DIR=""`; **target-repo file bytes/lines**; on-disk `graph.json` cache | `scripts/_skill_bootstrap.py:61,66`; `vulnhunter_fix/graph/build.py:51,76-93`; `graph/config.py:24-30,69`; `scripts/preflight.py:209-210,335-344`; `graph/fallback.py:55-108`; `graph/query.py:35` | | multiple | operator / **repo-controlled** |
| F-80..F-82 | `render_residual_risk_section` args (`vuln_id`,`tier`,`residual_vectors[]`,`base_body`,`issue_number`); branch-name args (`cwe`,`location`,`root_cause`,`idempotency_key`); table args (`cells6`,`graph_callers`,`routed_callers`) | `vulnhunter_fix/delivery.py:127-164,318-356,235-276` | | delivery | **model** |
| F-83, F-84 | `config.json` (read by the *model*, not by any code); `collaborators.json` | `vulnhunter-fix/config.json:2-58`; `collaborators.json:2-7` | | skill | operator |

### Sibling-input rule & zero-input endpoints
- Every argparse flag on every script was enumerated, including boolean/verbosity flags with no obvious sink (AC-8..AC-14, AC-19..AC-26, H-10..H-15, F-43..F-51) — Phase 2 decides safety, not Phase 1.
- Every field of each destructured GitHub object was enumerated (AC-43..AC-45, AP-57..AP-63), not only `body`.
- **Zero-input entry points** (synthetic rows): `harness/local_harness/config.py` (constants + `atomic_write_json`, no CLI) — trust `operator`; `vulnhunter-fix/scripts/preflight.py` (no args, but reads CWD and PATH — trust `operator`); `scripts/prompt-lint.py`, `heading-sync-lint.py`, `safe-phrase-sync-lint.py`, `worker-preamble-sync-lint.py` (dev lints over skill-internal markdown — trust `trusted`).

---

## Step 1c — Indirect Dispatch Detection

| Pattern | Location | Dispatched targets | Note for Phase 2 |
|---|---|---|---|
| **Gate routing table** (dict → script path → subprocess) | `vulnhunter-fix/scripts/run-gates.py:161-192` `GATE_ROUTING`, executed `:237-239,293` | `check-severity-mask.py`, `check-body-completeness.py`, `check-scope.py`, `check-idempotency.py`, `anti-merge-check.py`, `validate-verification.py`, `check-committed-test-naming.py` | **indirect dispatch** — each gate is a separate entry point receiving `argv_tail` built from model-authored `result.json`/sidecar values (F-39..F-42). Trace all seven. |
| **Token-manager factory** | `vulnhunter-agent/agent/auth.py` `make_token_manager(config)` | `ApiKeyTokenManager`, `OAuthTokenManager`, `SigV4TokenManager` — all expose `get_valid_token()` | **indirect dispatch** — auth mode selected by config; every call site is mode-agnostic. |
| **Graph-backend factory with fallback** | `vulnhunter_fix/graph/build.py:104-140` → `graphify` else `fallback.build_fallback_graph:38-84` | third-party AST parser vs. regex/grep | **indirect dispatch** — same untrusted repo content reaches two very different parsers. |
| **LLM model fallback chain** | `vulnhunter-agent/agent/_llm.py` `call_json_with_fallback` (used at `issues_extract.py:209`, `issues_dedup.py:259`) | primary → fallback model, same prompt | second dispatch of identical untrusted prompt. |
| **SDK tool allow-list** | `vulnhunter-agent/agent/__main__.py:916`; `build_settings.py:99-112`; `harness/local_harness/scan.py:214-220` | `Read/Write/Edit/Agent` (+ `Bash` when `--enable-bash`; harness always includes `Bash`) | the model chooses which tool runs — the widest dispatch surface in the repo. |
| **Re-export / wrapper** | `vulnhunter-agent/vulnhunter` package wraps `agent` (README "Architecture"); `_skill_bootstrap.py:40-78` re-execs every script under the bundled venv | | wrapper adds an indirect path from the published CLI name to `agent.__main__`. |
| **Skill/prompt dispatch** | `vulnhunter-fix/SKILL.md:46-58` parses `detect_mode.sh` stdout to choose the mode/prompt; `prompts/*.md` select worker prompts by CWE family (`worker_agent_{authz,crypto,injection,resource,config}.md`) | mode + worker selection driven by repo-derived values | **indirect dispatch via LLM** — trace `detect_mode.sh` output (F-1..F-4) into the orchestrating shell context. |
| Actor/message-framework entity-ID dispatch | — | none present | N/A — no actor framework in this codebase. |

---

## Step 1e — Authorization & Classification Gate Audit

No membership-test authorization helpers of the `.contains()`/`includes()`/`indexOf()`/`has()` shape exist in the Python tree (`grep` over all production `.py`: zero authorization-relevant hits — Python `in` on real containers is used, never substring-vs-set confusion on an allow-list). Recorded gate-logic candidates instead:

| Gate | Location | Candidate reason |
|---|---|---|
| `_looks_like_ref` ref guard | `vulnhunter-fix/scripts/check-scope.py:23-25` | **Vacuous conjunct**: `".." not in value.split("..",1)[0]` can never be false. Only the leading-dash check is effective. Recorded as gate-logic input; source type *authorization gate*. |
| Token host/path pin | `vulnhunter-agent/agent/_url.py:114-119`; call site `__main__.py:902-909` | Path-prefix authorization is skipped entirely when `allowed_path_prefixes is None`, which is the scan-clone default. |
| Verify host pin | `vulnhunter-agent/agent/verify.py:188-197`; `_github_verify.py:185-191` | Host homogeneity is enforced across the supplied issue URLs, but never compared against `config.github.host` — the classifier that decides "which host gets the token" disagrees with the config. |
| Dedup key gate | `vulnhunter-agent/agent/issues_dedup.py:40,99-115` | Membership decided by a marker regex over **attacker-writable** issue bodies: anyone who can open an issue containing `<!-- vulnfix-key: <hash> -->` classifies a real finding as a duplicate. |
| Clone-URL allow-list vs. consumer | `harness/local_harness/batch/run.py:32-64` vs `clone.py:136-139` | **Classification-consistency violation**: the validator inspects a *parsed* form while the consumer receives the *original string* — two different derivations of the same security dimension. |
| Repo-hint allow-list | `vulnhunter-agent/agent/verify_resolve.py:63-122` | Well-formed (host allow-list + exact alias keys + scoped token prefixes) — recorded as the positive control. |
| Fork/collaborator ACL | `vulnhunter-fix/scripts/clone_repo.sh:68-90`; `collaborators.json` | Grants repo permissions by f-string API path from a config file whose location is env-controlled (`VULNFIX_SKILL_DIR`). |
| Backend isolation | `vulnhunter_fix/graph/config.py:24-30`; `scripts/preflight.py:335-344` | Reads five vendor API-key env vars in order to *refuse* — inverse gate; verify it fails closed. |

---

## Step 1f — Authentication Path Enumeration

Entry points that obtain credentials or make authorization decisions:

| Branch | Location | Credential required | Cryptographically verified? | Identity source |
|---|---|---|---|---|
| `auth_mode = api_key` | `config.py:446`; `build_settings.py:181` | `ANTHROPIC_API_KEY` from config/env | N/A (bearer to Anthropic) | operator env |
| `auth_mode = bedrock_oauth` | `auth.py:117-145`; `build_settings.py:145` | client-credentials grant → `access_token` | TLS server-cert only; **the returned JWT is never signature-verified locally** | IdP response body |
| `auth_mode = bedrock_sigv4` | `build_settings.py` (Bedrock env, no token) | AWS credential chain | SigV4 signing done by the bundled CLI | AWS chain |
| GitHub token — direct | `config.py` `[github] scan_token`/`reports_token` | operator secret | N/A | config/env |
| GitHub token — **broker file** | `token_client.py:96-112` | `{broker_token_dir}/{role}.json` `.token` | **NONE** — a file written by an adjacent process is trusted wholesale; only emptiness is rejected (`:107-111`) | filesystem |
| Verify-mode host selection | `verify.py:188-197` | scan token attached to a host derived from a **CLI-supplied issue URL** | **NONE** — host never pinned to `config.github.host` | CLI |
| Issue authorship | `_github_verify.py:253-308,482-539`; `verify.py:542-576` | issue body/comments/edit-diffs consumed as evidence and instructions | **NONE** — no authorship, association, or signature check on any comment | GitHub API |
| Results-dir binding | `verify_resolve.py:218-232` (documented) | `vulnhunt-results-dir` marker from an issue body selects the report to stage | **NONE by design** | issue body |
| `gh` CLI auth (fix skill) | `clone_repo.sh`, `check_repo_access.sh` | ambient `gh` login | N/A | operator |
| CLI invocation itself | `__main__.py:1219`; every harness/fix script | **none** | **NONE** | process invocation |

**Comment grep for bypass language** (`bypass`, `skip auth`, `without auth`, `no token`): hits are documentation of intended behavior, not disabled checks — `vulnhunter-agent/agent/config.py:116` (NO_PROXY comment), `build_settings.py` (`CLAUDE_CODE_SKIP_BEDROCK_AUTH` omission is what *enables* SigV4 signing), `verify_resolve.py:218-232` (explicitly documents the absent authenticity binding), `_url.py:45-47` (documents residual redaction risk). Each is a Phase 2 candidate, not a confirmed bypass.

---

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

## Step 3 — Trust Boundaries

| # | Boundary | Location | Input Source | Validation present |
|---|---|---|---|---|
| TB-1 | Untrusted repo content → scanning LLM with tool access | `harness/local_harness/scan.py:206-224`; `vulnhunter-agent/agent/runner.py:1016` + `build_settings.py:99-112` | repo files, branch name, remote URL | agent: OS sandbox + tool allow-list (`Bash` stripped unless `--enable-bash`); **harness: `Bash` always allowed, `acceptEdits`, `--add-dir` on the clone *parent*** |
| TB-2 | Repo URL / ref string → `git`/`gh` argv | `agent/clone.py:109-155`; `harness/clone.py:65-139`; `fix/clone_repo.sh:27-108`; `fix/setup_worktree.sh:107-109` | GT JSON, REPO_LIST, CLI, origin URL | agent: `--` separator + `_reject_option_like`; **harness: none**; **fix: none on `OWNER_REPO`/`BASE_BRANCH`** |
| TB-3 | GitHub issue/comment text → agent decisions & filesystem paths | `agent/verify_extract.py:77-143`; `issues_dedup.py:40,99-115`; `fix/issue_intake.py:34-42` | any GitHub user | charset regex + `..`/`/`/`\` reject (`verify_extract.py:95,136-140`); `_contained_run_dir` (`verify.py:751-764`); **`issue_intake.py:40-42` allows `../` and absolute** |
| TB-4 | LLM output → GitHub issue/PR bodies posted under the agent's identity | `agent/issues_render.py:92-164`; `verify_post.py:73-170`; `fix/delivery.py:127-276` | model (tainted by TB-1/TB-3) | `_sanitize_for_issue_body` on body fields only (**title unsanitized; `{}` unescaped; sequential-replace re-substitution**); `verify_post` banner only; **fix `delivery` unescaped** |
| TB-5 | LLM output → filesystem paths and subprocess argv | `agent/verify.py:995-1063`; `fix/run-gates.py:85-119,293`; `sweep-root-causes.py:143-146`; `validate-verification.py:102-112` | model | `_sanitize_clone_subdir` (sound); `build_graph.py:67-70` (sound); **`sweep-root-causes.py` and `validate-verification.py` traversal-capable** |
| TB-6 | Operator credential → network destination | `agent/_url.py:80-126`; `__main__.py:902-909`; `_github_verify.py:311-380`; `verify.py:188-197` | config host vs CLI/`Link` header | host pin present in `inject_token`; **absent for the verify API base and the `Link`-header follow; path pin unused on the scan clone** |
| TB-7 | Broker/sidecar process → agent credentials | `agent/token_client.py:96-112` | `{dir}/{role}.json` | emptiness only |
| TB-8 | Second-order store: published report repo → verify staging | `agent/issues_remote_report.py:140-266`; `verify_resolve.py:218-252` | publish repo content selected by an issue-body marker | sparse-checkout path shaping; **no authenticity binding (documented)** |
| TB-9 | PyPI / third-party AST parser → local execution | `install.sh:19,58-60`; `install.cmd:114-122`; `vulnhunter_fix/graph/build.py:110-140` | `graphifyy>=0.8.14,<0.9.0`, `jsonschema` | version range, **no hashes**; graphify parses hostile repo content in-process |
| TB-10 | Skill directory → interpreter | `fix/scripts/_skill_bootstrap.py:40-78` | `<skill>/.venv/bin/python3` | `VULNFIX_SKILL_REEXEC` guard only |
| TB-11 | Shell-parsed tool output → orchestrating agent's Bash context | `fix/scripts/detect_mode.sh:112-127` + `vulnhunter-fix/SKILL.md:58` | repo `origin` URL, `RESULTS_PATH` | **unquoted `key=value` line that the skill instructs the agent to shell-expand** |
| TB-12 | Model-written log/state → control flow | `harness/scan.py:122-169,308`; `benchmark/run.py:98-104`; `analyze_misses.py:369-387` | JSONL/state JSON | none |
| TB-13 | Process boundary: secrets in argv/env | `agent/publish.py:253-257`; `issues_remote_report.py:100-211`; `build_settings.py:145,181` | token → git argv, settings JSON | inherent to design; `redact()` on error paths (**not on `runner.py:388-393`**) |

---

## Step 1d — Adjacency Map & Subgraph Partitioning

### 1. Application Call Graph (condensed; full 2-level detail in the per-module sub-inventories above)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| `python -m agent --mode=scan` | AC-1..AC-42, AC-51..AC-56, AP-71..AP-81 | `load_config`, `_resolve_modes`, `_preflight_standalone_tokens`, `_resolve_repo_properties`, `shallow_clone`→`_derive_repo_name`/`inject_token`, `run_vulnhunt`→`build_claude_settings`/`_git_context`/`_build_vulnhunt_prompt`/`_run_scan_session`, `_short_sha`, `_persist_manifest`→`write_manifest` | S1–S4, S7, S-B, S-C, S-D, S-H | `__main__.py`, `config.py`, `token_client.py`, `auth.py`, `repo_properties.py`, `clone.py`, `_url.py`, `_github.py`, `runner.py`, `build_settings.py`, `manifest.py`, `_stream_events.py` |
| `--mode=scan` → publish stage | AC-9, AP-68, AP-69, AP-76, AP-79 | `publish_results`→`_validate_token_compatibility`/`ensure_destination_repo`/`inject_token`/`_run` | S5, S-B, S-C, S-H | `publish.py`, `_url.py`, `_github.py` |
| `--mode=scan` → issues stage / `--no-scan --issues` | AC-10..AC-12, AP-1..AP-18, AP-35..AP-42, AP-57..AP-70 | `download_latest_report`, `build_report_url_*`, `extract_findings`→`_llm.call_json_with_fallback`, `audit_extract.build_finding_events`, `post_issues`→`_ensure_all_labels`/`issues_fetch`/`issues_dedup`/`issues_render`/`_create_issue`/`_post_clean_scan_notice` | S6, S-C, S-D, S-E, S-F | `issues*.py`, `_llm.py`, `audit*.py`, `issues_remote_report.py` |
| `python -m agent --mode=verify` | AC-15..AC-18, AC-43..AC-50, AP-19..AP-27, AP-43..AP-56 | `run_verify`→`parse_issue_url`/`make_client`/`_fetch_all_issues`(`get_issue`,`list_comments`,`list_events`,`list_user_content_edits`,`reconstruct_original`,`extract_markers`)/`_enforce_homogeneity`/`clone_target_repo`/`stage_report`/`_preflight_clone_requests`→`verify_refs`/`_process_clone_request`→`resolve_repo_hint`/`_run_skill`→`write_comments_file`/`run_verify_session`/`_post_dispositions`→`verify_post` | S3, S6, S7, S-B, S-C, S-D, S-E, S-F | `verify*.py`, `_github_verify.py`, `_body_reconstruct.py`, `clone.py`, `issues_remote_report.py` |
| `local_harness.batch.run scan` | H-1..H-9, H-21..H-24 | `parse_repo_list`, `_repo_parts_from_url`, `shallow_clone`, `clean_incomplete_results`, `scan_targets`→`scan_folder_with_retry`→`scan_folder` | S8, S9, S-B | `batch/run.py`, `batch/utils.py`, `clone.py`, `scan.py`, `config.py` |
| `local_harness.batch.run collect|status` | H-1, H-6, H-24 | `collect_results`, `scan_status`, `extract_cost_from_log` | S-B | `batch/utils.py`, `scan.py` |
| `local_harness.benchmark.run` | H-10..H-26 | `load_all_benchmarks`→`parse_source_url`, `deduplicate_targets`→`target_dir_name`, `phase_clone`→`clone_at_commit`, `phase_scan`→`scan_targets`, `phase_judge`→`read_results_report`/`judge_findings_batch`, `phase_tally`→`generate_tally`/`write_tally_*`, `update_history` | S8, S9, S10, S-B, S-F | `benchmark/run.py`, `clone.py`, `scan.py`, `judge.py`, `tally.py`, `finding_history.py` |
| `local_harness.benchmark.analyze_misses` | H-27..H-32 | `locate_loss_phase`→`search_file_for_identifiers`, `build_diagnostic_prompt`, `invoke_diagnostic`, `write_analysis_json/report` | S11, S-B | `analyze_misses.py` |
| `detect_mode.sh` | F-1..F-4 | git introspection → `mode=…` stdout | S15, TB-11 | `detect_mode.sh` |
| `clone_repo.sh` / `check_repo_access.sh` | F-5..F-14 | sed-parse, `gh repo fork/edit`, collaborator PUT loop, `git clone` | S12, S13, S-B, S-C | `clone_repo.sh`, `check_repo_access.sh`, `collaborators.json` |
| `setup_worktree.sh` | F-15..F-18 | hex gate, slug sanitize, `git worktree add`/`fetch` | S14, S-B | `setup_worktree.sh` |
| `parse_results.py` | F-19..F-29 | `parse_summary_table`, `parse_finding_detail`, `parse_code_smells`, `find_related_files`, `compute_vulnfix_key` | S-F, S-B | `parse_results.py` |
| `issue_intake` (via `python3 -c`) | F-30..F-34 | `extract_markers`, `reconstruct_original`, `enforce_homogeneity` | S-F, S-B | `issue_intake.py` |
| `build_graph.py` | F-35..F-38, F-78, F-79 | `graph.build.build_or_load`→`_content_hash`/`_try_graphify_build`/`build_fallback_graph`, `_build_sidecar`→`GraphQuery.callers_of`→`grep_callers_of` | S18, S-B, S-F | `build_graph.py`, `graph/*.py` |
| `sweep-root-causes.py` | F-52..F-56 | `_load_graph`, `_load_results`, `_load_triage_sidecar`, `pass1_symbol`, `pass2_pattern` | S18, S-B, S-F | `sweep-root-causes.py`, `graph/fallback.py` |
| `run-gates.py` (+7 routed gates) | F-39..F-51, F-61..F-63 | `_load_json`, `_build_gate1..7`, `_run` → each gate's `main` | S16, S17, S-B, S-E, S-F | `run-gates.py`, `check-*.py`, `anti-merge-check.py`, `validate-verification.py` |
| `delivery` render path | F-80..F-82 | `render_residual_risk_section`, `render_pr_body_with_residuals`, `render_verification_table`→`render_verification_row`→`_column7_cell`, `compute_masked_branch_name`, `compute_idempotency_key` | S-E | `vulnhunter_fix/delivery.py`, `templates/*.md` |
| schema validators + tier/crypto checkers | F-57..F-60, F-64..F-73 | `Draft202012Validator`, `_read_diff`, `_files_changed`, `_load_yaml_flat`, `extract_closes` | S-B, S-F | `validate-*.py`, `compute-completeness-tier.py`, `crypto-trust-chain-checkers.py`, `cluster_score.py`, `parse-tier-judgment.py`, `language-detect.py` |
| `preflight.py` | zero-input + F-77 | tool-version probes, clone-writability probe, in-place checks | S19, S-B | `preflight.py` |
| `install.sh` / `install.cmd` | H-33..H-37 | `find_python`, `build_vulnfix_venv`, skill copy loop | S22, S-B | `install.sh`, `install.cmd` |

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

### 3. Subgraph Partition Table

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Markers |
|---|---|---|---|---|---|
| **SG-1** agent scan orchestration & clone | AC-1..AC-42, AC-51..AC-56, AP-71..AP-77 (49) | `--mode=scan` (`__main__.py:1298`) | `__main__.py`, `clone.py`, `_url.py`, `_github.py`, `repo_properties.py`, `runner.py`, `build_settings.py`, `manifest.py` | config, token providers, transient, audit, stream, settings | PRODUCTION · DEPTH-SPLIT from SG-2/SG-3 |
| **SG-2** agent issues pipeline | AP-1..AP-18, AP-35..AP-42, AP-57..AP-70 (40) | issues stage (`__main__.py:1022,1056`), `--no-scan --issues` (`:988`) | `issues.py`, `issues_extract.py`, `issues_dedup.py`, `issues_fetch.py`, `issues_render.py`, `issues_remote_report.py`, `audit_extract.py`, `templates` (`issue_body.md`) | `_llm`, audit, `_url`, `_github`, config | PRODUCTION |
| **SG-3** agent publish | AC-9, AP-68, AP-69, AP-76, AP-79 (5) | publish stage (`__main__.py:940`) | `publish.py` | `_url`, `_github`, config, token providers | PRODUCTION · **merged into SG-2** (≤2 app-specific files and it shares `_url`/`_github`/the reports token with the report-download path) |
| **SG-4** agent verify | AC-15..AC-18, AC-43..AC-50, AP-19..AP-27, AP-43..AP-56 (39) | `--mode=verify` (`__main__.py:1297`) | `verify.py`, `verify_extract.py`, `verify_post.py`, `verify_refs.py`, `verify_resolve.py`, `verify_runner.py`, `_github_verify.py`, `_body_reconstruct.py`, `clone.py`, `issues_remote_report.py` | `_llm`, audit, `_url`, `_github`, config, schema | PRODUCTION |
| **SG-5** harness batch scan | H-1..H-9, H-21..H-24 (13) | `batch.run scan|status|collect` | `batch/run.py`, `batch/utils.py`, `clone.py`, `scan.py` | `local_harness/config.py` | PRODUCTION (see reachability note) |
| **SG-6** harness benchmark | H-10..H-26 (17) | `benchmark.run` | `benchmark/run.py`, `judge.py`, `tally.py`, `finding_history.py`, `clone.py`, `scan.py` | `local_harness/config.py` | PRODUCTION |
| **SG-7** harness miss analysis | H-27..H-32 (6) | `benchmark.analyze_misses` | `benchmark/analyze_misses.py` | `local_harness/config.py` | PRODUCTION |
| **SG-8** fix shell entry & repo acquisition | F-1..F-18 (18) | `detect_mode.sh`, `clone_repo.sh`, `check_repo_access.sh`, `setup_worktree.sh` | those four `.sh` + `collaborators.json` + `SKILL.md:46-58` | — | PRODUCTION |
| **SG-9** fix findings/issue parsing | F-19..F-34, F-64..F-68 (21) | `parse_results.py`, `issue_intake` (`python3 -c`), `cluster_score.py`, `validate_findings_draft.py`, `validate_pr_body.py`, `parse-tier-judgment.py` | those files | `_skill_bootstrap` | PRODUCTION |
| **SG-10** fix graph & sweep | F-35..F-38, F-52..F-56, F-75, F-78, F-79 (12) | `build_graph.py`, `sweep-root-causes.py` | `build_graph.py`, `sweep-root-causes.py`, `vulnhunter_fix/graph/build.py`, `fallback.py` | graph config/query/schema, `_skill_bootstrap` | PRODUCTION |
| **SG-11** fix gates & delivery | F-39..F-51, F-57..F-63, F-69..F-73, F-80..F-84 (30) | `run-gates.py` + 7 routed gates, `validate-{finding,result,fix-plan,triage}.py`, `compute-completeness-tier.py`, `crypto-trust-chain-checkers.py`, `language-detect.py`, `delivery` render path | `run-gates.py`, `check-severity-mask.py`, `check-body-completeness.py`, `check-scope.py`, `check-idempotency.py`, `check-committed-test-naming.py`, `anti-merge-check.py`, `validate-verification.py`, `worktree-reset.py`, `vulnhunter_fix/delivery.py`, `templates/*.md` | `_skill_bootstrap` | PRODUCTION · DEPTH-SPLIT: gates vs. delivery-rendering |
| **SG-12** installers & preflight | H-33..H-37, F-74, F-76, F-77 + zero-input `preflight.py` (9) | `install.sh`, `install.cmd`, `uninstall.sh`, `uninstall.cmd`, `preflight.py`, `_skill_bootstrap.py` | those files | — | PRODUCTION |

### 4. Pathological-partition check
- **Oversized (>20 inputs or >15 files)**: SG-1 (49 inputs) and SG-2 (40) and SG-4 (39) exceed the input threshold but stay ≤10 app-specific files each; they are already the natural depth-split of one process (`DEPTH-SPLIT` marked). SG-11 (30 inputs) is split into a gates lane and a delivery-rendering lane. SG-9 (21) is left intact — its files share `parse_results`→`compute_vulnfix_key`→marker semantics.
- **Single function connecting everything**: `_url.inject_token`/`_github.api_base` link SG-1, SG-2, SG-3 and SG-4. They are *not* promoted to shared infrastructure (Step 1d(2) exception — they interpolate parameters into credentialed URLs) but they also must not collapse the four into one component, so they are listed in each partition's app-specific file list and each partition traces its own call sites.
- **Truly monolithic**: none. No `SEQUENTIAL-FALLBACK` needed.
- **Undersized (≤2 inputs AND 1 file)**: SG-3 (`publish.py`, 5 inputs, 1 app file) — **merged into SG-2**.

### 5. Production Reachability Annotation
Every partition is annotated from code, not naming:
- **SG-1..SG-4** — `PRODUCTION`. `__main__.py:1219,1297-1298` dispatches on `--mode` with no environment gate anywhere in `main()`/`_amain()`/`_amain_verify()`. Stage selection is by CLI flag (`__main__.py:147-217`), not by `NODE_ENV`-style checks.
- **SG-5..SG-7** — `PRODUCTION`. `harness/pyproject.toml` *describes* the package as "Dev-only", but per Step 5 that is a naming/comment signal and inadmissible: `batch/run.py:193-220` and `benchmark/run.py:347` are unconditional `main()` entry points with no env gate, and the package is `pip install -e`-able and CI-installed (`.github/workflows/tests.yml`). Treated as production-reachable.
- **SG-8..SG-11** — `PRODUCTION`. Invoked by the installed skill's prompts (`vulnhunter-fix/SKILL.md:46,145`, `prompts/{implement,plan,verify,deliver,parse,parse_issues,sweep,tier_judgment}.md`); no env gate.
- **SG-12** — `PRODUCTION`. `install.sh`/`install.cmd` are the documented user-facing installation path (`README.md`).
- **No partition is `DEV-ONLY`.** Nothing is skipped; no inputs are pre-marked `SAFE (not production-reachable)`.

### Partition coverage check (MANDATORY, per-app pass/fail)
| App / module (Step 1) | Covered by | Verdict |
|---|---|---|
| AGENT — core | SG-1 | PASS |
| AGENT — issues + publish | SG-2 (SG-3 merged) | PASS |
| AGENT — verify | SG-4 | PASS |
| AGENT — shared libs (`_llm`, `_stream_events`, `audit`, `auth`, `token_client`, `_transient`, `build_settings`, `manifest`, `skill_version`) | Shared Infrastructure Catalog + listed in SG-1/SG-2/SG-4 | PASS |
| HARNESS — batch | SG-5 | PASS |
| HARNESS — benchmark | SG-6, SG-7 | PASS |
| HARNESS — `scan.py`/`clone.py`/`config.py` | SG-5 and SG-6 (both) | PASS |
| FIX — shell scripts | SG-8 | PASS |
| FIX — parsing/intake | SG-9 | PASS |
| FIX — `vulnhunter_fix/graph/*` + sweep | SG-10 | PASS |
| FIX — gates + `vulnhunter_fix/delivery.py` + templates | SG-11 | PASS |
| FIX — `preflight.py`, `_skill_bootstrap.py` | SG-12 | PASS |
| INSTALL — `install/uninstall.{sh,cmd}` | SG-12 | PASS |
| SKILLS (markdown, as sink/prompt targets) | SG-2 (`templates/issue_body.md`), SG-8 (`SKILL.md`), SG-11 (`templates/pr_body*.md`) | PASS |
**No app has zero partition coverage.**

---

## Phase 2 Prioritization

Trace order is lowest-trust-first. The unauthenticated-equivalent surfaces here are (a) *anyone who can file or edit a GitHub issue* and (b) *anyone whose repository gets scanned*:

1. **SG-4** (verify) — unauth issue bodies/comments/edit-diffs drive filesystem paths, clone URLs, the API host that receives the operator's token, and content posted back under the agent's identity.
2. **SG-5 / SG-6** (harness) — repo-list lines and ground-truth JSON reach `git` argv unvalidated, and the scan agent runs with `Bash` + `acceptEdits` over the attacker's tree with `--add-dir` on the clone parent.
3. **SG-8** (fix shell) — a repo's own `origin` URL reaches `gh`/`git` operands and an unquoted `key=value` line the orchestrator is told to shell-expand.
4. **SG-1** (agent scan) — clone-path derivation, token scoping on the clone, and the branch-name/remote-URL prompt interpolation.
5. **SG-2** (agent issues) — README→LLM prompt with un-nonced boundaries; LLM fields → issue title/body; attacker-writable dedup markers.
6. **SG-9 / SG-10 / SG-11** (fix parsing, graph/sweep, gates+delivery) — model-authored artifacts → gate argv, traversal-capable sidecar/citation paths, unescaped PR-body rendering, ReDoS.
7. **SG-7**, **SG-12** — operator-supplied paths and the PyPI/venv supply chain.
