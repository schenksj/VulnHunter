# Phase 1 Recon — VulnHunter repository (capitalone/vulnhunter)

Scan target: `/Users/schenksj/tmp/x/vulnhunter` (read-only). Scope exclusions applied:
scan dir, `eval_rep/`, `*_VULNHUNT_RESULTS_*`, `**/tests/**`, `.vulnhunter-fix/testenv/` (venv),
`docs/`, skill-markdown-only dirs (`vulnhunt/`, `vulnhunt-fix-verify/` contain only .md).

**Languages**: Python 3.11/3.12 (all production code), Bash (thin wrappers: `install.sh`,
`vulnhunter-fix/scripts/*.sh`).
**Frameworks/libraries**: httpx (sync+async), claude_agent_sdk, tomllib, argparse, jsonschema.
No web framework — every production component is a **local CLI tool**; there are no network
listeners, HTTP routes, queue consumers, or cron jobs in the audited code.

**Production modules** (Step 1 structural overview):
1. `vulnhunter-agent/agent/` (~30 .py) — `python -m agent --mode=scan|verify` CLI.
2. `vulnhunter-fix/scripts/` (~30 .py) + `vulnhunter-fix/vulnhunter_fix/` (7 .py) — helper
   scripts invoked by the /vulnhunter-fix skill prompts.
3. `harness/local_harness/` (~10 .py) — batch/benchmark driver around the `claude` CLI.

---

## CRITICAL OBSERVATION (pre-inventory)

`vulnhunter-agent/agent/config.py:775-783` has a **live Python SyntaxError**: the
`token_path_prefixes=tuple(` call opened at line 775 is never closed before
`max_comment_pages=int(` at line 783. `python3 -c "import ast; ast.parse(...)"` fails with
`SyntaxError: invalid syntax` at line 783. Consequence: **the entire vulnhunter-agent package
is unimportable** (`agent/config.py` is imported by `agent/__main__.py:61`, `auth.py:28`,
`token_client.py:46`, `clone.py` consumers, etc.). Every `--mode=scan` and `--mode=verify`
invocation crashes at startup. Recorded as inventory-adjacent defect D-0 for Phase 2 NAV
(CWE-400/availability of the tool itself; also blocks every control this file loads, e.g.
`allowed_clone_hosts`, `token_path_prefixes` SSRF/confused-deputy guards).

---

## Input Inventory

Trust levels: `operator` = local CLI invoker/config author (trusted); `attacker-data` =
content authored by the owner of a scanned repo or a GitHub issue (untrusted data, no code
execution in-scope); `privileged-local` = broker/token material on disk.

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI arg (repo URL) | vulnhunter-agent/agent/__main__.py:110,797 | `args.targets[0]` → `repo_url` | `--mode=scan` | operator |
| 2 | CLI args (issue URLs) | __main__.py:110,1135 | `args.targets` → `issue_urls` | `--mode=verify` | operator |
| 3 | CLI arg | __main__.py:253-257 | `args.commit` (SHA regex-validated at clone.py:28,205) | `--mode=verify --commit` | operator |
| 4 | CLI arg | __main__.py:132,259 | `args.clone_dir` / `args.scratch_dir` | both modes | operator |
| 5 | CLI args (audit paths, app-id, actor, repo-property NAME=VALUE) | __main__.py:317-372,666-724 | `args.audit_*`, `args.app_id`, `args.repo_property` | both modes | operator |
| 6 | Config TOML file | agent/config.py:392-402 | `raw` (all sections incl. tokens, hosts, aliases) | `load_config` | operator |
| 7 | Env vars `VULNHUNT_*`, `ANTHROPIC_API_KEY`, `VULNHUNT_AGENT_CONFIG` | config.py:324,371,426 | env overrides | `load_config` | operator |
| 8 | GitHub issue bodies (markers `vulnfix-key`, results-dir name) | agent/verify_extract.py:88-144 | `results_dir`, markers | verify mode issue parse | **attacker-data** |
| 9 | GitHub issue comments (cross-repo hints) | agent/verify_refs.py:109-161 → verify_resolve.py:63-100 | `repo_hint` strings | verify pre-flight extractor (LLM) | **attacker-data** |
| 10 | GitHub issue titles/bodies/labels (dedup pool) | agent/issues_fetch.py:170-183 → issues_dedup.py | `OpenIssue.title/body` | issues stage dedup LLM prompt | **attacker-data** |
| 11 | GitHub timeline events / edit diffs | agent/_github_verify.py:195-591 (bounded by config.py:264-270) | comment/event payloads | verify mode | **attacker-data** |
| 12 | Cloned target-repo content (all files) | agent/clone.py:118 → runner.py (scan prompt) | clone tree | scan stage (LLM reads) | **attacker-data** |
| 13 | Downloaded published report content | agent/issues_remote_report.py:81-256 | `DownloadedReport.path` | `--no-scan --issues`, verify | attacker-data (via publish dest) |
| 14 | GitHub custom repo properties | agent/repo_properties.py:137-144 | property values → findings JSON | scan audit emission | attacker-data (repo admin) |
| 15 | GitHub API responses (labels, issues POST/PATCH) | agent/issues.py:220-423 | response bodies | issues stage | GitHub-mediated |
| 16 | Broker token files `scan.json`/`reports.json` | agent/token_client.py:96-112 | `data["token"]` | all GitHub calls (broker mode) | privileged-local |
| 17 | OAuth token endpoint response | agent/auth.py:80-113 | `body["access_token"]` | Anthropic auth refresh | operator-configured endpoint |
| 18 | Scan-report markdown (LLM extraction input) | agent/issues_extract.py (consumes results dir) | report text | issues stage extract | attacker-data (derived from #12) |
| 19 | CLI argv (findings JSON paths, repo root, refs) | vulnhunter-fix/scripts/*.py (argparse throughout) | `args.*` | each gate/validate script | operator/skill |
| 20 | Findings/results JSON files | build_graph.py:145, parse_results.py, sweep-root-causes.py:116-150, cluster_score.py:157, validate-*.py | `payload` | fix-skill pipeline | LLM-produced (semi-trusted) |
| 21 | collaborators.json / config.json | vulnhunter-fix/config.json, collaborators.json; clone_repo.sh:73-75 | `data` | fix delivery | operator |
| 22 | REPO_LIST.txt / benchmark state / ground-truth JSON | harness/local_harness/batch/utils.py:25, benchmark/run.py:58,101, analyze_misses.py:369,449 | repo URLs, state | harness batch/benchmark | operator |
| 23 | Scan log JSONL tail (claude stream events) | harness/local_harness/scan.py:122-174 | `event` dicts | harness scan result parsing | attacker-data (derived from #12 via LLM) |

Sibling/zero-input check: every script entry point consumes at least one of #19/#20.
`vulnhunter-agent/vulnhunter/app.py` is a stub ("Hello, Python Project!") — no-input endpoint,
not imported by the agent package; SAFE (dead code).

## Sink Inventory (cross-referenced)

| Sink | Location | Reached by inputs |
|---|---|---|
| `subprocess.run` git clone (token-injected URL argv) | agent/clone.py:118,148,224,250,275 | #1,#2,#9 (hardened: `--` sep, `-`-rejection, SHA regex) |
| `subprocess.run` git init/fetch/push | agent/publish.py:170,298; issues_remote_report.py:69 | #13, config |
| `subprocess.run` git rev-parse | __main__.py:412, runner.py:375 | static argv |
| `httpx.Client.get/post` GitHub API (f-string URL paths) | __main__.py:577, publish.py:91-135, issues.py:241-423, issues_fetch.py:146, repo_properties.py:143, _github_verify.py:195-591 | #10,#11,#14,#15; owner/repo from URL parse |
| `httpx.Client.post` OAuth endpoint | auth.py:83 | #17 (endpoint from config) |
| LLM `call_json` / SDK prompt with attacker content | verify_refs.py:145, issues_dedup.py, issues_extract.py, runner.py (scan session) | #9,#10,#12,#18 |
| File writes: audit JSONL (0o600/0o700 hardening) | audit.py:329-341 | #5,#14 |
| File writes: manifest, comments file | manifest.py:104, verify_extract.py:340 | #8 |
| `shutil.copytree`/`rmtree` on results dirs | verify_resolve.py:249-252, publish.py:339-343, scan.py (harness):88-113 | #8,#13 |
| `os.execv` re-exec into bundled venv python | vulnhunter-fix/scripts/_skill_bootstrap.py:57 | interpreter mismatch only |
| `json.loads` on files/remote data | verify_runner.py:196,206, token_client.py:106, _llm.py:450, fix scripts (#20), harness (#22,#23) | #16,#20,#22,#23 |
| `subprocess.Popen` claude CLI | harness/local_harness/scan.py:206-224 | folder path from #22 (argv list, no shell) |
| `subprocess` git/gh/pytest (static argv) | vulnhunter-fix/scripts/preflight.py:71-250, run-gates.py:237, pr-body-check.py:61, check-scope.py:55, worktree-reset.py:41, check-committed-test-naming.py:55 | #19 (paths) |
| Credential redaction (log sink guard) | agent/_url.py:28-48 (`redact`) | all log paths |
| Token injection into git URL (confused-deputy point) | agent/_url.py:80-126 (`inject_token`) | #1,#9,#13 + tokens #16 |

URL-path-concatenation sweep: all httpx URLs are built from config-supplied `api_base(host)`
plus `parse_owner_repo` segments; no raw user string reaches a URL path without parsing.
Git clone URLs are the only attacker-steerable network target (#9) — guarded by
`verify_resolve.resolve_repo_hint` allow-host check (verify_resolve.py:89-99) and
`inject_token` host+path-prefix scoping (_url.py:107-119).

Completeness cross-check: all 5 production modules have ≥1 sink entry. PASS:
vulnhunter-agent (git/httpx/LLM/file sinks), vulnhunter-fix scripts (subprocess/json sinks),
vulnhunter_fix lib (regex/render only — no dangerous sinks; confirmed by inspection of
delivery.py/graph/*), harness (Popen/json sinks), vulnhunt + vulnhunt-fix-verify (markdown
only, no code).

## Indirect Dispatch

- `BrokerTokenAuth.auth_flow` (token_client.py:90) — httpx auth callback re-resolving tokens per request.
- LLM tier fallback (`_llm.call_json_with_fallback`) — model selected by config, not input.
- Skill-prompt → script dispatch: /vulnhunter-fix prompts invoke scripts by name with findings-derived argv (#19/#20).
- `main()` mode dispatch on `args.mode` (__main__.py:1296-1298).
No input-selected function-map dispatch found.

## Authorization / Classification Gate Audit (Step 1e)

- `_url._path_is_authorized` (_url.py:63-77): prefix membership on normalized `owner/repo`
  path with `candidate == prefix or candidate.startswith(prefix + "/")` — anchored, correct
  direction (allowlist.contains(candidate-prefix), not substring of input). Not a candidate.
- `verify_resolve.resolve_repo_hint` host allow-list: exact membership in a set (lowercased). OK.
- `clone._COMMIT_SHA_RE` anchored regex. OK.
- `verify_extract._RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN` token check (verify_extract.py:88-144)
  blocks path traversal in attacker-controlled `results_dir` (#8). Phase 2 should confirm the
  forbidden-token list is complete (e.g. absolute paths, `..`, backslashes, NUL).
- **Classification consistency**: `results_dir` is matched with `re.search` (unanchored) at
  verify_extract.py:119 — an issue body containing multiple marker-like substrings yields the
  first regex hit; paired with the "no authenticity binding" accepted-risk note at
  verify_resolve.py:218-232 (CWE-345, advisory verdicts). CANDIDATE for Phase 2 (gate logic).
- Auth-bypass comment grep (`bypass`, `skip auth`, `no token`): hits are all defensive
  comments/documentation of guards; none disable a check.

## Authentication Path Enumeration (Step 1f)

No credential-issuing endpoints exist (CLI tool). Inbound identity handling:
- GitHub API auth: bearer tokens from config/broker (#16) — outbound only.
- OAuth client-credentials (auth.py) — outbound only.
- **Broker token file trust**: `_read_broker_file` (token_client.py:96-112) trusts any JSON
  readable at `broker_token_dir/{role}.json` with no integrity check; a local attacker who can
  write that dir substitutes tokens (privileged-local boundary, CWE-345 candidate).
- D-0 (config.py SyntaxError) means none of these paths currently execute at all.

---

## Threat Model

One row per entry-point group; all are local CLI executions. "Reach this entry point" =
ability to invoke the process / supply the data it consumes.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `python -m agent --mode=scan` (repo URL) | NONE | NONE | NONE |
| `python -m agent --mode=verify` (issue URLs) | NONE | NONE | NONE |
| GitHub-content consumption (#8-#11,#14) | NONE (data parsed unauthenticated; authenticity explicitly not bound — verify_resolve.py:218-232) | NONE | NONE |
| Broker token files (#16) | NONE (filesystem perms only, not code-enforced) | NONE | NONE |
| vulnhunter-fix scripts (#19-#21) | NONE | NONE | NONE |
| harness batch/benchmark (#22,#23) | NONE | NONE | NONE |

- **Attacker profile (per row):** any party able to invoke the CLI (operator host) or to author
  content in a scanned repository / GitHub issue the operator points the agent at.
- **Attacker controls:** inputs #8-#14, #18, #23 (content-side); #1-#7, #19-#22 only if
  operator-or-adjacent.
- **Attacker does NOT control:** config TOML/env tokens, `github.host`, `repo_aliases`,
  `allowed_clone_hosts`, broker dir location, destination repo URL (all operator-side).
- **Existing attacker capabilities (Gate 3 baseline):** reach the CLI / have their content
  read. Nothing more is implied by the absent auth.

## Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| Operator → agent (CLI/config/env) | __main__.py, config.py | #1-#7 | argparse + mode validation; config required-field checks |
| GitHub (attacker-authored content) → agent | verify_extract.py, verify_refs.py, issues_fetch.py, _github_verify.py | #8-#11,#14 | results-dir regex + forbidden tokens; repo-hint host allow-list; size caps (config.py:264-270) |
| Attacker repo → git clone subprocess | clone.py:118 | #1,#9 | `--` separator, option-like rejection, SHA regex, token host+path scoping |
| Agent → GitHub API (token use) | token_client.py, _url.py | #16 | host match + path-prefix before token attachment |
| Broker → agent (token files) | token_client.py:96-112 | #16 | JSON shape check only (no integrity) |
| LLM ↔ attacker content | verify_refs.py, issues_dedup.py, runner.py | #9,#10,#12,#18 | prompt delimiters; JSON-schema coerce; existing regression tests verify_001-013 |
| Agent → filesystem (results/audit/manifest) | audit.py:329-341, manifest.py:104 | #5,#14 | 0o600/0o700 chmod; resolved paths |

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| Config loader | env/TOML resolution | agent/config.py (**BROKEN — SyntaxError, D-0**) |
| Auth/token providers | Anthropic + GitHub tokens | agent/auth.py, agent/token_client.py |
| URL/token helpers | inject/redact | agent/_url.py |
| GitHub API base + owner/repo parse | URL building | agent/_github.py, agent/_github_verify.py |
| LLM wrapper | call_json, cost, retries | agent/_llm.py |
| Audit emitter | JSONL audit/findings | agent/audit.py, agent/audit_extract.py |
| Logging | stdlib logging | (all modules) |
| Skill bootstrap | interpreter re-exec | vulnhunter-fix/scripts/_skill_bootstrap.py |

## Application Call Graph (2 levels, condensed)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| scan flow | #1,#4-#7,#12-#16,#18 | load_config, shallow_clone, run_vulnhunt, publish_results, extract_findings, post_issues, write_manifest | git subprocess, httpx, LLM, file writes | __main__, config, clone, runner, publish, issues*, audit*, manifest, token_client, auth, _url, _github |
| verify flow | #2,#3,#6-#9,#11,#13,#16,#17 | load_config, run_verify, fetch records, extract_cross_repo_references, resolve_repo_hint, clone_additional_repo, stage_report, verify_runner, post verdicts | git subprocess, httpx, LLM, file writes | __main__, verify*, _github_verify, issues_remote_report, clone, verify_refs/resolve/extract/runner/post, token_client, auth |
| fix-skill scripts | #19-#21 | argparse main per script; jsonschema validate; git/gh subprocess | subprocess, json.loads, file reads | vulnhunter-fix/scripts/*, vulnhunter_fix/* |
| harness | #22,#23 | clone_repo, scan_folder(_with_retry), judge, tally | Popen(claude), git subprocess, json.loads | harness/local_harness/* |

## Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Marker |
|---|---|---|---|---|---|
| SG-1 (scan flow) | #1,#4,#5,#6,#7,#12,#14,#15,#16,#18 | --mode=scan | __main__.py, runner.py, publish.py, issues.py, issues_dedup.py, issues_extract.py, issues_fetch.py, issues_remote_report.py, repo_properties.py, manifest.py, clone.py | config(BROKEN), auth, token_client, _url, _github, _llm, audit | PRODUCTION |
| SG-2 (verify flow) | #2,#3,#6,#7,#8,#9,#11,#13,#16,#17 | --mode=verify | verify.py, verify_refs.py, verify_resolve.py, verify_extract.py, verify_runner.py, verify_post.py, _github_verify.py, clone.py, issues_remote_report.py | config(BROKEN), auth, token_client, _url, _github, _llm, audit | PRODUCTION (but see D-0: currently un-runnable) |
| SG-3 (fix-skill scripts) | #19,#20,#21 | each scripts/*.py CLI | preflight.py, run-gates.py, build_graph.py, parse_results.py, validate-*.py, check-*.py, sweep-root-causes.py, cluster_score.py, worktree-reset.py, issue_intake.py, pr-body-check.py, validate_pr_body.py, vulnhunter_fix/delivery.py, vulnhunter_fix/graph/* | _skill_bootstrap | PRODUCTION |
| SG-4 (harness) | #22,#23 | batch/run.py, benchmark/run.py | local_harness/scan.py, clone.py, config.py, batch/utils.py, benchmark/judge.py, tally.py, analyze_misses.py, finding_history.py | — | PRODUCTION (local eval tool) |

Partition checks: no oversized (>20 inputs) partition; no single app function joins all
partitions (config.py is shared infra — and is currently broken, D-0); no DEV-ONLY gates
found (no env-gated route mounting; all paths reachable by direct CLI invocation).
Partition coverage: vulnhunter-agent → SG-1/SG-2 PASS; vulnhunter-fix → SG-3 PASS;
harness → SG-4 PASS; vulnhunt/, vulnhunt-fix-verify/ → markdown-only, N/A PASS.

## Phase 2 Priorities (handoff)

1. **D-0**: config.py:775-783 SyntaxError — total agent outage (NAV/availability; also
   disables `allowed_clone_hosts`/`token_path_prefixes` guards it defines).
2. SG-2: attacker-controlled `results_dir` (#8) → stage_report/copytree (CWE-22 re-check of
   `_RESULTS_DIR_FORBIDDEN`; CWE-345 unauthenticated marker binding, documented accepted-risk).
3. SG-2: `repo_hint` → clone_additional_repo (#9) — SSRF allow-list bypass attempts
   (host parsing edge cases: userinfo, port, case, trailing dot, `git@` scp form).
4. SG-1/SG-2: token redaction completeness (_url.redact pattern list, CWE-532 residual
   already noted in-code); token leak via `git` stderr on failure paths (clone.py:135,
   issues_remote_report.py:73-77).
5. SG-1: attacker issue content (#10) → dedup LLM prompt (prompt-injection class; existing
   verify_009 regression — confirm coverage of current prompt builder).
6. Broker token file trust (#16, token_client.py) — local substitution (CWE-345).
7. SG-3/SG-4: findings-JSON/schema validation gaps (#20) feeding file paths into
   subprocess/copy operations; `_skill_bootstrap.py` re-exec trust of bundled venv path.
