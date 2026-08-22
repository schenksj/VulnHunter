# Phase 1 — Reconnaissance / Attack Surface Report

Target: `/Users/schenksj/tmp/x/hunting/vulnhunter` (capitalone/vulnhunter @ main 82153a0)
Scan mode: read-only. Bash unavailable; all findings via Read/Grep/Glob.

**Languages**: Python 3.11/3.12 (all production logic), Bash (installers, one helper), Markdown (skill prompts). No JS/TS/Go/Java production code (only a Go fixture under `vulnhunter-fix/tests/graph_fixtures/`).
**Frameworks**: httpx (sync+async HTTP client), claude-agent-sdk (spawns `claude` CLI subprocess), tenacity, jsonschema, tomllib, git via `subprocess` (never GitPython). No web framework, no ORM — this is a CLI/agent toolchain, not a service.

**Components (production apps)**:
1. `vulnhunter-agent/agent/` — headless runtime agent. Two CLI modes: `--mode=scan <repo-url>` (clone → run /vulnhunt skill → publish results to a git repo → file GitHub issues) and `--mode=verify <issue-url>...` (fetch GitHub issues → reconstruct bodies → clone target + report → run fix-verify skill → post verdicts/reopen).
2. `harness/local_harness/` — batch scanner + benchmark (clones repos from a URL list / ground-truth JSON, runs `claude` CLI subprocess with Bash allowed, LLM-judges results).
3. `vulnhunter-fix/` — remediation skill: Python package (`vulnhunter_fix/`) + ~30 CLI scripts (validators, gates, graph build, worktree ops) + `clone_repo.sh`.
4. `vulnhunt/`, `vulnhunt-fix-verify/` — prompt-only skills (SKILL.md + phase markdown). No executable code; consumed as instructions by the Claude runtime.
5. Installers: `install.sh`, `uninstall.sh`, `bin/install_codex.sh` (Bash, HOME-guarded `rm -rf`/`cp -R`).

**Key architectural fact for Phase 2**: the agent is a *confused-deputy pipeline*. It runs with operator credentials (GitHub scan/reports tokens, Anthropic/OAuth keys) and ingests content authored by third parties: GitHub issue bodies/comments/edit-diffs (verify mode), scanned-repo content (scan mode), and published-report content. The repo itself already documents several accepted risks inline (VULN-004/005/006/008/012 annotations) — Phase 2 must re-verify each claimed guard rather than trust the comments.

---

## Sink Inventory (Step 1a)

### vulnhunter-agent
Command-execution sinks (all argv-list `subprocess`; no `shell=True` anywhere):
- `agent/clone.py:119` `git clone --progress --depth 1 -- <effective_url> <target>` — URL is operator CLI input in scan mode, **LLM-extracted repo_hint in verify mode**. Guards: `_reject_option_like` (clone.py:31), `--` separator, host allow-list upstream.
- `agent/clone.py:149` `git remote set-url origin <repo_url>` — no `--` separator (repo_url passed option-guard upstream only in clone path).
- `agent/clone.py:224/250/275` rev-parse / `git fetch --depth 1 -- <url> <commit>` / `git checkout --detach <commit>` — commit guarded by `_COMMIT_SHA_RE` (clone.py:28).
- `agent/publish.py:170` `_run()` git wrapper; call sites :284 (init `--initial-branch <branch>`), :289 (remote add `<authed_url>`), :299 (fetch origin `<branch>`), :316, :347 (`git add -- <rel_path>`), :359, :364, :370-373 (`push origin HEAD:<branch>`). branch/owner/name from config + CLI.
- `agent/issues_remote_report.py:69` `_run()`; :112-131 `git clone --filter=blob:none --no-checkout --depth=1 --branch <branch> <authed_url> <workdir>` and `git sparse-checkout set --no-cone /<owner>/<name>/*` — owner/name from `parse_owner_repo(source_repo_url)`; in verify mode source_repo_url derives from the **issue URL**.
- `agent/__main__.py:412`, `agent/runner.py:375` — static-argv git metadata calls (cwd = cloned repo).
- SDK subprocesses: `agent/runner.py:1014+`, `agent/verify_runner.py`, `agent/_llm.py:282` — spawn `claude` CLI with settings JSON; `_llm.py:275` uses `permission_mode="bypassPermissions"` with `tools=[]`.

HTTP sinks (f-string URL interpolation — URL-path-concatenation sweep):
- `agent/_github_verify.py:246,285,348,553,578` `f"{api_base(host)}/repos/{ref.owner}/{ref.repo}/issues/..."` — **owner/repo come from the operator-supplied issue URL, unencoded** (path segments may carry `..`, `%`, `;`).
- `agent/_github_verify.py:460` GraphQL `f"{api_base(host)}/graphql"`.
- `agent/publish.py:91,102,119,122,128,135` `f"{api}/repos/{owner}/{name}"` etc. — owner/name from config `destination_repo`.
- `agent/issues.py:241,255,267,336,381,424` — owner/name from `target_repo_url` (CLI/config), unencoded; label is `quote()`d (issues.py:240).
- `agent/issues_fetch.py:92`, `agent/repo_properties.py:129`, `agent/__main__.py:577` — same shape.
- `agent/auth.py:83` POST to `oauth.token_endpoint` (operator config) with client_secret.
- `agent/token_client.py` — reads broker JSON files; `BrokerTokenAuth` injects Bearer per request.

Filesystem sinks:
- `agent/clone.py:88,126,133` `shutil.rmtree(target)` — target from `_derive_repo_name(repo_url)` (sanitized to `[A-Za-z0-9._-]`, clone.py:52) under operator base dir.
- `agent/publish.py:331-343` copytree/rmtree at `<dest_clone>/<owner>/<name>/<ts>/<sha>/<results_name>`; :391 rmtree workdir.
- `agent/issues_remote_report.py:56,165,283` rmtree.
- `agent/verify_resolve.py:249-253` `rmtree`/`copytree` at `destination_dir / results_dir_name` — results_dir_name from **issue-body marker** (regex-gated, verify_extract.py:88-95).
- `agent/verify.py:301` `run_dir.mkdir` behind `_contained_run_dir` (verify.py:751-764).
- `agent/verify_extract.py:340` `write_text` comments.md; `agent/audit.py:339` `os.open(..., O_APPEND|O_CREAT, 0o600)` on expanduser’d config paths; `agent/manifest.py` atomic manifest write.
- `agent/runner.py:618` `results_dir.mkdir`; `_find_results_dir` (runner.py:228) picks newest `*_VULNHUNT_RESULTS_*` in the clone (**scanned-repo-controlled directory name**) after `_check_no_prior_results` (runner.py:411).

LLM/prompt sinks (injection surface):
- `agent/verify_refs.py:132-138` — all issue comments concatenated into extractor prompt; boundary-marker neutralization at verify.py:960-971.
- `agent/issues_extract.py:200-206` — full scan README.md (scanned-repo content) into extractor prompt.
- `agent/issues_dedup.py` — findings + open-issue bodies into dedup prompt (nonce `untrusted-data` envelope, issues_dedup.py:88-95).

Outbound content sinks (posted under operator identity):
- `agent/issues_render.py:121-170` issue body render (CWE-79 sanitization at :104-118; template placeholder substitution).
- `agent/verify_post.py:150-157` verdict comment with attribution banner (:55-80); :168-170 archival comment = `_ARCHIVAL_HEADER + original_body` (**raw attacker-influenced body reposted**).

### harness
- `harness/local_harness/clone.py:65-103` `git init` / `git remote add origin <repo_url>` / `git fetch --depth=1 origin <commit_hash>` / `git checkout FETCH_HEAD`; :96 `git clone <repo_url> <target_dir>`; :103 `git checkout <commit_hash>` — **no `--` separators, no SHA validation; repo_url/commit_hash from ground-truth JSON / REPO_LIST.txt**.
- `harness/local_harness/scan.py:206-224` `subprocess.Popen(["claude","-p",<prompt>,...,"--allowedTools","Read","Write","Edit","Bash","Agent", ...])` — **Bash always in the tool list; the `readonly` flag only appends prompt text** (scan.py:192-201). Prompt embeds `folder_path`; cwd = the scanned (untrusted) repo.
- `harness/local_harness/benchmark/judge.py:92-98` `claude -p <prompt>` where prompt embeds the scan README (scanned-repo content); stdout parsed as JSON judgments.
- `harness/local_harness/scan.py:88,108` `shutil.rmtree` on `*_VULNHUNT_RESULTS_*` entries inside clones; `batch/utils.py:72` rmtree.

### vulnhunter-fix
- `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127` `subprocess.run([grep, "-rIin", ..., "-E", <re.escaped symbol>, <root>])`.
- `vulnhunter-fix/scripts/preflight.py:71,90,105,154,189,198,227,231,245` git/gh/claude version + status checks.
- `vulnhunter-fix/scripts/run-gates.py:237`, `pr-body-check.py:61` (pytest via shutil.which), `check-committed-test-naming.py:55`, `worktree-reset.py:41` — git/pytest subprocess.
- `vulnhunter-fix/scripts/clone_repo.sh:44-96` — `gh repo fork <OWNER_REPO>`, `gh api repos/<fork_full>/collaborators/<user>`, `git clone https://github.com/<FORK_FULL>.git` — OWNER_REPO parsed from the operator-supplied URL via `sed` (clone_repo.sh:27).
- File reads of findings/PR-body/verification JSON across `scripts/*.py` (parse_results.py:329, build_graph.py:145, sweep-root-causes.py, validate-*.py).

**Completeness cross-check (per app)**: vulnhunter-agent ✓ (many sinks); harness ✓ (clone.py, scan.py, judge.py); vulnhunter-fix ✓ (fallback.py, preflight.py, run-gates.py, clone_repo.sh); prompt-only skills → no executable sinks (N/A by construction); installers ✓ (rm -rf/cp in install.sh, guarded). No app has zero sinks.

---

## Input Inventory (Step 1b)

Trust levels: **local** = requires shell on the operator workstation/container; **remote-unauth** = any GitHub principal who can author/edit/comment on the referenced issue (the code performs no authorship check — see Threat Model); **2nd-order** = content of the scanned/published repo (attacker-influenced if a third party controls that repo); **config** = deployment-adjacent (env/TOML/broker files).

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional (repo URL) | vulnhunter-agent/agent/__main__.py:109 / used :797 | `args.targets[0]` → `repo_url` | `--mode=scan` | local |
| 2 | CLI flag | __main__.py:117 | `--config` path | both modes | local |
| 3 | CLI flag | __main__.py:124 | `--model` | both | local |
| 4 | CLI flag | __main__.py:132 | `--clone-dir` | scan | local |
| 5 | CLI flag | __main__.py:138 | `--re-clone` (triggers rmtree) | scan | local |
| 6 | CLI flag | __main__.py:142 | `--scan-id` → OTEL `resource_attributes` env (build_settings.py:124) | scan | local |
| 7 | CLI flag | __main__.py:196 | `--issues-target-repo` → REST URL path | scan | local |
| 8 | CLI flag | __main__.py:317,322 | `--audit-events-path` / `--audit-findings-path` → expanduser file writes (audit.py:178) | both | local |
| 9 | CLI flag | __main__.py:342,348 | `--app-id`, `--audit-actor` → audit records | both | local |
| 10 | CLI flag (repeatable) | __main__.py:363 | `--repo-property NAME=VALUE` → findings stream | both | local |
| 11 | CLI flag | __main__.py:196/:253 | `--commit` SHA (hex-regex-gated, clone.py:205) | verify | local |
| 12 | CLI flag | __main__.py:258 | `--scratch-dir` → scratch root (containment-checked) | verify | local |
| 13 | Env vars `VULNHUNT_*` | agent/config.py:371 (`_resolve`) | all config sections | both | config |
| 14 | Env var | config.py:426 | `ANTHROPIC_API_KEY` | both | config |
| 15 | Env var | config.py:324 | `VULNHUNT_AGENT_CONFIG` (config path) | both | config |
| 16 | TOML config file | config.py:401 (`tomllib.load`) | tokens, hosts, URLs, aliases, `allowed_clone_hosts`, `token_path_prefixes` | both | config |
| 17 | Broker token files | agent/token_client.py:96-106 | `{broker_dir}/{scan,reports}.json` | both | config |
| 18 | CLI positionals (issue URLs) | __main__.py:109 → verify.py:166 → _github_verify.py:147 | `IssueRef(owner, repo, number)` | `--mode=verify` | local (selects remote content) |
| 19 | GitHub REST issue body (current) | _github_verify.py:240-262 | `FetchedIssue.body` | verify | remote-unauth |
| 20 | GitHub GraphQL edit diffs | _github_verify.py:439-540 | `UserContentEdit.diff` (byte-capped) | verify | remote-unauth |
| 21 | GitHub issue comments | _github_verify.py:268-330 | `IssueComment.body/author` | verify | remote-unauth |
| 22 | GitHub issue events | _github_verify.py:333-381 | `IssueEvent.*` | verify | remote-unauth |
| 23 | Issue-body markers | verify_extract.py:109-145 | `vulnfix_key`, `finding_id`, `results_dir` | verify | remote-unauth (regex-gated) |
| 24 | LLM extractor output (repo hints) | verify_refs.py:109-199 | `requested_sources[].repo_hint` | verify | derived from #21 |
| 25 | Resolved repo hint URL | verify_resolve.py:63-100 | `url` → git clone argv | verify | derived from #24 (host allow-list gate) |
| 26 | Published-report repo content | issues_remote_report.py:169-284 | `DownloadedReport.path` (README + poc/) | verify + `--no-scan --issues` | 2nd-order |
| 27 | Scanned-repo results README.md | issues_extract.py:195-206 | `content` → LLM prompt | scan / issues stage | 2nd-order |
| 28 | Scanned-repo filesystem (files, `.git/config` origin URL) | runner.py:296-300 `_git_repo_url`; clone dir reads | `repo_url`, `branch_label`, `head_sha` | scan | 2nd-order |
| 29 | Open GitHub issues list (dedup pool) | issues_fetch.py:55-129 | `OpenIssue.body/title/labels` | issues stage | remote-unauth (target repo) |
| 30 | GitHub repo custom properties | repo_properties.py:83-192 | `RepoProperties.values` | both (audit on) | remote (target repo) |
| 31 | SDK session stream (model output) | runner.py:1025-1192; verify_runner.py | assistant/tool/task messages | scan + verify sessions | 2nd-order (driven by repo content) |
| 32 | LLM JSON outputs | _llm.py:383-473 | findings / dedup decisions / dispositions | issues + verify | 2nd-order |
| 33 | Results-dir basename (timestamp) | publish.py:244; _github.py:59 | `timestamp_segment` | publish | agent-owned (from #27's dir name) |
| 34 | REPO_LIST.txt URLs | harness/local_harness/batch/utils.py:17-30 | `urls` | `batch.run scan` | local file |
| 35 | Ground-truth JSON (source_code URL + commit hash) | benchmark/run.py:49-66 → clone.py:10-20 | `repo_url`, `commit_hash` | `benchmark.run` | local file (bring-your-own-corpus) |
| 36 | Scan-log JSONL (claude CLI stdout) | scan.py:238-253; judge.py:122 | `event` dicts | harness | 2nd-order (model output) |
| 37 | Scan README.md (judge input) | benchmark/judge.py:47-53 | `results_report` | benchmark judge | 2nd-order |
| 38 | Findings/PR-body/verification JSON files | vulnhunter-fix/scripts/parse_results.py:329, build_graph.py:145, validate-*.py, pr-body-check.py:103 | parsed JSON | fix-skill scripts | 2nd-order (scan output) |
| 39 | CLI args to fix scripts | scripts/*.py `argparse` (`--repo-root`, `--results-dir`, `--graph`, `--body`, ...) | paths | fix-skill scripts | local |
| 40 | collaborators.json | vulnhunter-fix/scripts/clone_repo.sh:68-91 | `fork_full`, `user`, `role` | clone_repo.sh --fork | local file |
| 41 | Repo URL arg | clone_repo.sh:8 | `REPO_URL` → sed → `OWNER_REPO` | clone_repo.sh | local |
| 42 | GitHub API responses (labels/issues/PRs via `gh`) | clone_repo.sh:44-58; SKILL-driven Bash | `gh` outputs | fix skill | remote |

**Zero-input endpoints**: none — every CLI entry point accepts arguments. The prompt-only skills take no direct inputs (their arguments arrive via the agent kickoff prompts, covered by #31).

**Sibling-input rule**: verify-mode fetches yield body + comments + events + edits (4 streams per issue) — all enumerated (#19-#22). Scan mode yields repo URL + config + repo content — enumerated.

**Indirect dispatch (Step 1c)**:
- `verify.py:974-1033 _process_clone_request` iterates an **LLM-produced list** (`requested_sources`) and dispatches each entry to `clone_additional_repo` — the dispatched target (and thus the git-clone argv and token-attachment decision) is chosen by model output derived from attacker comments. This is the highest-value indirect dispatch in the repo.
- `verify_runner.build_kickoff_prompt` (verify_runner.py:118+) renders `additional_repos` paths into the skill prompt — path list produced by the dispatch above.
- `vulnhunter_fix/graph/fallback.py:25-31 CALL_PATTERN_LANG` — regex selected by file language (repo-content-derived, benign).
- No handler maps / strategy registries elsewhere; middleware-style chains are linear pipelines.

---

## Threat Model (Step 2)

No entry point in this codebase enforces, binds, or authorizes an *inbound* caller — there is no inbound network service. The relevant execution boundary for the CLI groups is the local shell; the relevant *data* boundary for verify mode is GitHub issue content. Per the anti-pattern rules, comments/docstrings asserting wrapper responsibility (e.g. verify_resolve.py:218-232 "restricting who may author the issues ... is the responsibility of the party wrapping this container") are NOT credited — the field is NONE.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=scan` CLI (clone → scan → publish → issues) | NONE | NONE | NONE |
| `--mode=verify` CLI (fetch issues → stage → skill → post) | NONE | NONE | NONE |
| harness CLIs (`batch.run`, `benchmark.run`) | NONE | NONE | NONE |
| vulnhunter-fix scripts + clone_repo.sh + installers | NONE | NONE | NONE |

- **Attacker profile (per row)**: all three NONE → any party that can reach the entry point. For the CLI groups that is *any local process executor*. Critically, for `--mode=verify` the data inputs (#19-#24) are authored by **any GitHub principal with comment/edit access to the referenced issues** — the audited code performs no authorship/identity verification on that content (the Bearer tokens authenticate the *agent to GitHub*, not GitHub users to the agent). For scan mode, repo content (#27-#28) is authored by whoever controls the scanned repository.
- **Attacker controls**: rows #1-#12, #18 (local executor); #19-#24 (any issue commenter/editor); #26-#27, #31-#32 (anyone who controls the scanned repo or publish-destination repo); #34-#35, #38-#41 (anyone who controls the local corpus/config files).
- **Attacker does NOT control**: GitHub `scan_token`/`reports_token`, Anthropic API key, OAuth client_secret (config/env/broker files, rows #13-#17), the operator-authored `verify.repo_aliases` / `allowed_clone_hosts` / `token_path_prefixes` (unless they can write config), the skill prompt files, or the host git binary path.
- **Existing attacker capabilities (Gate 3 baseline)**: "can reach the endpoint" — i.e., can cause the process to run with chosen arguments (local), can cause arbitrary text to enter the verify-mode data pipeline (remote commenter), can cause arbitrary file content to be read as scan input (repo owner). Nothing more is pre-authorized; every downstream operation (token-bearing clone, issue posting under operator identity, report publication, verdict-driven reopen) remains subject to CWE-306/441/639 evaluation in Phase 2.

**Gate-logic candidates (Step 1e)** — substring/prefix/membership checks in security-relevant gates:
1. `agent/_url.py:63-77 _path_is_authorized` — confused-deputy token-attachment gate. `candidate == prefix or candidate.startswith(prefix + "/")` — correctly "/"-delimited (no bare-substring trap), but **case-sensitive** while GitHub owner/repo paths are case-insensitive; also `.git`-stripped. Fail-closed (no token attached on mismatch). Verify Phase 2 can't find a bypass (e.g. `owner/repo.git` vs `owner/repo`).
2. `agent/verify_resolve.py:89-99 resolve_repo_hint` — SSRF host gate: exact lowercased host membership. Port-insensitive (hostname only). Aliases bypass the gate entirely by design (trusted config).
3. `agent/issues_dedup.py:99-115 _key_pass` — dedup gate matching `<!-- vulnfix-key: <hex> -->` **in any open issue body**. An attacker who can open an issue on the target repo with the dedup label can plant a forged key and suppress future findings (dedup DoS) — CANDIDATE.
4. `agent/_github.py:24-32 api_base` — `host == "github.com" or host.endswith(".github.com")` routes REST traffic; `.endswith` is suffix-unanchored on the left (`x.github.com` passes — only true subdomains can match, low risk).
5. `agent/clone.py:31-41 _reject_option_like` — only rejects a **leading dash**; other argv metacharacters are inert in list-form subprocess.
6. Classification consistency: the issue-URL host is derived once (`verify.py:188 issue_host`) and used for both the REST base and the clone-host allow-list — consistent. `results_dir` is validated at three separate sites (verify_extract regex, `_contained_run_dir`, `download_named_report` exact-name match) with *different* logic — Phase 2 should confirm no classifier mismatch allows one site to accept what another rejects.

**Authentication path enumeration (Step 1f)**: the only credential branches are *outbound* (api_key vs bedrock_oauth, config.py:412-441; scan vs reports token roles, token_client.py:55-64; broker vs standalone). No branch verifies an inbound credential. Grep for `bypass|skip auth|without auth|no token` hit only tests/docs and the documented accepted-risk note at verify_resolve.py:218-232 — recorded as an **auth bypass path inventory entry**: verify-mode accepts markers/narratives from any issue author without authenticity binding (CWE-345), explicitly not enforced in-process.

---

## Trust Boundaries (Step 3)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| GitHub REST/GraphQL → agent (verify) | _github_verify.py:194-540 | issue body/comments/edits/events | CWE-400 page/byte caps; marker regexes; prompt-boundary neutralization |
| GitHub REST → agent (issues stage) | issues_fetch.py:55-129; repo_properties.py:83-192 | open-issue bodies, custom properties | 4000-char truncation; untrusted-data nonce envelope for LLM |
| Published-report git repo → agent | issues_remote_report.py:81-284 | report dirs (README/poc) | exact-basename match; README presence check; no content validation |
| Scanned repo filesystem → agent | clone.py:56; runner.py:228-300 | repo files, `.git/config`, results README | read-only default; prior-results refusal; LLM extraction; render-time sanitization |
| Attacker text → LLM prompts | verify_refs.py:132; issues_extract.py:200; issues_dedup.py | comments / README / issue bodies | boundary-marker substitution; nonce envelope; strict-JSON coercion |
| Agent → git subprocess argv | clone.py:118-149,224-286; publish.py:170-379; issues_remote_report.py:112-131 | URLs, SHAs, branch names, owner/repo | `--` separators + hex-SHA regex + option-reject (agent); **none in harness clone.py** |
| Agent → GitHub (writes) | issues.py:309-449; verify_post.py:107-221; publish.py:214-391 | rendered issue bodies, comments, pushes | CWE-79 sanitizer (issues_render.py:104); attribution banner; token host-match |
| Config/env/broker → agent | config.py:392-872; token_client.py:55-112 | TOML, env, JSON files | required-field/emptiness checks only |
| Agent → filesystem writes | verify.py:298-303; audit.py:339; manifest.py; clone.py rmtree sites | derived paths | containment check (verify.py:751); sanitized names; expanduser on audit paths |

---

## Shared Infrastructure Catalog (Step 1d)

| Module | Role | Files |
|---|---|---|
| config loader | env/TOML resolution | vulnhunter-agent/agent/config.py |
| token clients | GitHub roles + Anthropic auth | token_client.py, auth.py |
| GitHub URL helpers | api_base / parse_owner_repo / timestamps | _github.py |
| URL token injection + redaction | CWE-441/532 guards (**also app-specific sinks** — included in SG-1/SG-3 lists) | _url.py |
| audit emission | JSONL writers, event builders | audit.py, audit_extract.py |
| LLM SDK wrapper | prompt/JSON calls, retries | _llm.py, _stream_events.py, build_settings.py |
| issue body templates | render inputs | agent/templates/issue_body.md, clean_scan_body.md, clean_scan_comment.md |

`clone.py` is used by both scan and verify entry points (<50%) and contains the primary argv sink — kept app-specific and listed in **both** SG-1 and SG-3.

---

## Subgraph Partitions (Step 1d)

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-1 verify-mode remote intake | #18-#26 | `--mode=verify` (fetch → markers → report download → preflight clone) | verify.py, _github_verify.py, _body_reconstruct.py, verify_extract.py, verify_refs.py, verify_resolve.py, issues_remote_report.py, clone.py, _url.py | config, token_client, auth, _github, _llm, audit |
| SG-2 verify session + posting | #31, #32 (dispositions), #23 | run_verify_session → post_dispositions | verify_runner.py, verify_post.py, build_settings.py, _stream_events.py | config, auth, _github_verify |
| SG-3 scan-mode clone + run + publish | #1-#17, #28, #33 | `--mode=scan` (clone → run_vulnhunt → publish_results) | __main__.py, runner.py, publish.py, clone.py, _url.py, manifest.py | config, token_client, auth, _github, audit |
| SG-4 issues posting stage | #27, #29, #30, #32 | post_issues (scan tail / `--no-scan --issues`) | issues.py, issues_extract.py, issues_fetch.py, issues_dedup.py, issues_render.py, templates/, repo_properties.py, _llm.py | config, token_client, _github, auth, audit |
| SG-5 harness | #34-#37 | `python -m local_harness.batch.run`, `python -m local_harness.benchmark.run` | harness/local_harness/** (clone.py, scan.py, config.py, batch/run.py, batch/utils.py, benchmark/run.py, judge.py, tally.py, analyze_misses.py, finding_history.py) | none (self-contained) |
| SG-6 vulnhunter-fix core | #38-#42 | fix-skill scripts (parse_results, build_graph, sweep-root-causes, preflight, run-gates, worktree-reset, clone_repo.sh) | vulnhunter_fix/ (delivery.py, graph/*), scripts/parse_results.py, build_graph.py, sweep-root-causes.py, preflight.py, run-gates.py, worktree-reset.py, clone_repo.sh, _skill_bootstrap.py | graphifyy/jsonschema (external) |
| SG-7 vulnhunter-fix lint/validators (merged, low risk) | #39 | remaining scripts/*.py (validate-*, check-*, *-lint.py, compute-*, cluster_score.py, issue_intake.py, crypto-trust-chain-checkers.py) | those scripts | none |

No partition exceeds 20 inputs / 15 app-specific files. SG-4 has 9 files / 4 inputs — retained standalone (its sinks — REST URL interpolation + issue-body render — are distinct from SG-1's). SG-7 would be undersized alone; merged into one validator partition. No SEQUENTIAL-FALLBACK needed.

### Production Reachability Annotation
- SG-1…SG-4: `PRODUCTION` — shipped in `vulnhunter-agent` package; entry via `python -m agent` (__main__.py:1219); no env gates anywhere in the dispatch path.
- SG-5: `PRODUCTION` (shipped and installable via `pip install -e harness`); README/pyproject label it "dev-only harness", but there is **no code-level environment gate** — reachability is by execution, not by env. Treated as production-reachable for this audit.
- SG-6/SG-7: `PRODUCTION` — invoked by the `/vulnhunter-fix` skill via Bash; install.sh copies them into `~/.claude/skills/vulnhunter-fix`.

### Partition coverage check (mandatory, per Step-1 app)
- vulnhunter-agent → SG-1, SG-2, SG-3, SG-4 — **PASS**
- harness → SG-5 — **PASS**
- vulnhunter-fix → SG-6, SG-7 — **PASS**
- vulnhunt/, vulnhunt-fix-verify/ (prompt-only) — no executable code; covered as instruction surface referenced by SG-2/SG-3 sessions — **PASS (N/A for sinks)**
- installers (install.sh, uninstall.sh, bin/install_codex.sh) — local bash, HOME-guarded; folded into SG-6 scope for Phase 2 triage — **PASS**

---

## Build-Time Code Swapping (Step 4)

No prod-impl/mock-impl parallel directory structure exists. Two adjacent patterns found and recorded:
1. `install.sh:93-134` **copies** skill trees (`vulnhunt/`, `vulnhunt-fix-verify/`, `vulnhunter-fix/`) into `~/.claude/skills/<name>` via `cp -R`, writing `.installed-from` (commit SHA). The repo directories are the production source; installed copies can drift stale. When investigating skill-side behavior, the repo copies are authoritative.
2. `vulnhunter-fix/scripts/_skill_bootstrap.py:49-57` re-execs scripts under the bundled `.venv/bin/python3` via `os.execv` — interpreter swap only, no code swap.

---

## Phase 2 Dispatch Notes (prioritized by trust level)

1. **SG-1 first** (lowest trust: remote-unauth inputs reach argv/URL/path sinks): trace #19-#26 through marker extraction → `stage_report`/`download_named_report` (CWE-22) → `resolve_repo_hint` (CWE-918) → `inject_token`/`_path_is_authorized` (CWE-441 token exfil to attacker-chosen same-host path) → clone argv (CWE-88) → `_sanitize_clone_subdir`/`_contained_run_dir` (CWE-22).
2. **SG-5 second**: `harness/local_harness/clone.py` fetch/checkout argv without `--` or SHA validation (CWE-88, needs ground-truth-JSON control — evaluate reachability); `scan.py:206-224` runs the agent over untrusted repo content with **Bash in allowedTools regardless of `readonly`** (prompt-injection → code execution candidate); `judge.py` prompt injection into benchmark integrity.
3. **SG-3/SG-4**: unencoded owner/repo in REST f-string URLs (path manipulation on api.github.com); `publish.py` rel_path/git-add flow; `issues_render` CWE-79 sanitizer completeness (backslash-escape + html.escape — verify no bypass via `(` `)` or template placeholder smuggling); `verify_post.py:168` reposts the raw reconstructed body (archival comment) — injection into issues under operator identity; `issues_dedup._key_pass` forged-key suppression.
4. **SG-2/SG-6/SG-7**: disposition schema validation, verdict-driven reopen (CWE-290 residual documented at verify_post.py:69-80); vulnhunter-fix subprocess argv and JSON-driven gates (local trust, lower priority).
