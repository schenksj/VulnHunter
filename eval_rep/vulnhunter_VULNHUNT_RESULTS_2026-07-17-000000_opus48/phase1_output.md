# Phase 1: Reconnaissance — Attack Surface Report

**Target**: `/Users/schenksj/tmp/x/vulnhunter` (VulnHunter — an LLM-driven security
scanning / fix-automation toolchain, published by Capital One).

**Languages**: Python (production); Bash (clone/worktree/mode-detection scripts).
No JS/TS/Go production code (one Go/Python *fixture* file under
`vulnhunter-fix/tests/graph_fixtures/` is test-only).

**Frameworks / key libraries**:
- `httpx` — all outbound HTTP (GitHub API, OAuth token endpoint, OTLP telemetry).
  No Flask/FastAPI/Django — **there is no inbound HTTP server**; every app is a
  CLI process.
- `argparse` — all CLI entry points.
- `claude_agent_sdk` / bundled `claude` CLI — the LLM scanner subprocess.
- `tomllib` (config), `jsonschema` (manifest/disposition validation),
  `subprocess` + `git`/`gh` (VCS operations). No `yaml`/`pickle`/`eval`/`exec`/
  `shell=True` in production Python (grep-clean across all three packages).

**Three production apps** (each an independent CLI; no shared runtime process):
1. **`vulnhunter-agent/agent/`** — the network-facing automation. `python -m agent
   --mode=scan <repo-url>` clones an arbitrary GitHub repo, runs the LLM scanner,
   publishes results, and posts GitHub issues; `--mode=verify <issue-url>...`
   reacts to GitHub issues by cloning + re-verifying. **Highest attacker exposure**
   (processes attacker-owned repos and attacker-authored GitHub issue threads).
2. **`harness/local_harness/`** — local batch/benchmark runner. Clones repos from a
   URL list / benchmark ground-truth JSON and runs the scanner. Operator-run.
3. **`vulnhunter-fix/`** — fix-automation. Parses scan results, builds a code
   graph over the target repo, and delivers fixes via `git`/`gh` PRs. Includes
   the security-sensitive Bash scripts (`clone_repo.sh`, `setup_worktree.sh`).

---

## Input Inventory

**Total: ~50 external inputs across 3 CLI apps.** Trust legend: **A** =
attacker-controlled (target repo contents, or a GitHub issue thread anyone can
author/own); **A-der** = LLM/parse output derived from A; **S** = semi-trusted
(org publish-repo); **O** = operator CLI/config; **L** = local file.

### App 1 — `vulnhunter-agent`

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 1 | CLI positional (repo URL) | agent/__main__.py:797 | `repo_url` | `--mode=scan` | O |
| 2 | CLI positional(s) (issue URLs) | agent/__main__.py:1120,1135 | `issue_urls` | `--mode=verify` | O |
| 3 | CLI flags (model, clone-dir, commit, repo-property, enable-bash, …) | agent/__main__.py:82-372 | `args.*` | both modes | O |
| 4 | Target repo clone (URL→dirname derivation) | agent/clone.py:44-81 | `repo_url`,`_derive_repo_name` | scan clone | O url / **A** repo |
| 5 | Cloned repo README.md (→ Haiku extractor prompt) | agent/issues_extract.py:195-206 | `content` | scan issues | **A** |
| 6 | Clone `poc/`+`exploit_tests/` filenames (VULN-id enum) | agent/issues_extract.py:134-146; audit_extract.py:38-57 | iterdir | scan | **A** |
| 7 | `*_VULNHUNT_RESULTS_*` dir discovery in clone | agent/runner.py:228-244,411-431 | `_find_results_dir` | scan | **A** |
| 8 | LLM-extracted Finding fields (title/cwe/location/root_cause/…) | agent/issues_extract.py:149-179 | `_coerce_finding` | scan issues | A-der |
| 9 | Clone git metadata (`remote get-url`, branch, HEAD) | agent/runner.py:256-328 | `_git_context` | scan | **A** (.git in clone) |
| 10 | **Verify issue URL → owner/repo/number/host** (drives all API + clone) | agent/_github_verify.py:123-191; verify.py:166,188 | `parse_issue_url`,`issue_host` | verify | **A** |
| 11 | Issue body/title/state/html_url | agent/_github_verify.py:240-262 | `FetchedIssue` | verify | **A** |
| 12 | GraphQL `userContentEdits` → body reconstruction | agent/_github_verify.py:439-540; _body_reconstruct.py:43-92 | `reconstruct_original` | verify | **A** |
| 13 | Reconstructed body → markers (`vulnfix-key`,`finding-id`,**`results-dir`**) | agent/verify_extract.py:109-145 | `extract_markers` | verify | **A** |
| 14 | Issue comments → narrative + preflight LLM | agent/_github_verify.py:268-330; verify_extract.py:194-237 | `list_comments` | verify | **A** |
| 15 | Issue events (actor/commit_id) | agent/_github_verify.py:333-381 | `list_events` | verify | **A** |
| 16 | LLM-extracted cross-repo `repo_hint` → clone target | agent/verify_refs.py:109-199; verify_resolve.py:63-100 | `resolve_repo_hint` | verify | A-der (**SSRF surface**) |
| 17 | Published report tree (selected by attacker marker #13) | agent/issues_remote_report.py:169-285; verify_resolve.py:201-256 | `stage_report` | verify/no-scan | S content / **A** selector |
| 18 | GitHub repo custom properties → audit findings | agent/repo_properties.py:83-235 | `fetch_from_github` | scan/verify audit | S |
| 19 | Open issues for dedup (title/body/labels → dedup LLM) | agent/issues_fetch.py:55-183; issues_dedup.py:99-162 | `fetch_open_issues_with_label` | scan issues | **A** |
| 20 | Config + env (`VULNHUNT_*`): tokens, host, `allowed_clone_hosts`, `repo_aliases`, `token_path_prefixes`, TLS cert | agent/config.py:392-872 | `load_config` | all | O |
| 21 | Broker token files `scan.json`/`reports.json` | agent/token_client.py:96-112 | `_read_token_field` | all | L |
| 22 | `--commit` SHA → fetch/checkout | agent/verify.py:132; clone.py:170-290 | `commit` | verify | O (hex-validated) |

### App 2 — `harness/local_harness`

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 23 | Benchmark ground-truth JSON (`benchmark/ground_truth/*.json`) | benchmark/run.py:56-65; analyze_misses.py:448-451 | `findings`,`source_code` | benchmark | S file / **A**-authored |
| 24 | GT `source_code` → repo_url/commit/dirname | clone.py:10-20 | `parse_source_url` | benchmark clone | **A**-influenced → git argv + paths |
| 25 | `REPO_LIST.txt` URL list | batch/utils.py:16-30; config.py:39 | `urls` | batch | O/**A** URL → git clone |
| 26 | Repo name derived from URL (last path seg) | batch/run.py:27-32 | `repo_name_from_url` | batch | A-der (path join) |
| 27 | Cloned repo working tree (scanned + code-exec unless `--readonly`) | scan.py:206-224 | `scan_folder` | scan/batch | **A** |
| 28 | Scan log JSONL (LLM/subproc output) | scan.py:44-49,121-174; batch/utils.py:130-154 | `event` dicts | status/cost | A-der |
| 29 | Results README (→ judge LLM prompt verbatim) | judge.py:47-53 | `results_report` | benchmark judge | **A** |
| 30 | `judge`/`analyze_misses` LLM stdout JSON | judge.py:122-151; analyze_misses.py:300-316 | `json.loads` | benchmark | A-der |
| 31 | `state.json` / `finding_history.json` | benchmark/run.py:98-104; finding_history.py:15-22 | `load_state` | benchmark | L |
| 32 | CLI args (batch/benchmark/analyze; incl. `--state-file`,`--upload-dir` arbitrary paths) | batch/run.py:139-152; benchmark/run.py:349-367; analyze_misses.py:356-362 | `args.*` | all | O |

### App 3 — `vulnhunter-fix`

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 33 | `clone_repo.sh $1` repo URL | scripts/clone_repo.sh:8 | `REPO_URL` | clone_repo.sh | **A** |
| 34 | `clone_repo.sh` flags `--fork-org`/`--fork-prefix`/`$2` target dir | scripts/clone_repo.sh:9,20-21 | `FORK_ORG`,`FORK_PREFIX`,`TARGET_DIR` | clone_repo.sh | O |
| 35 | URL→owner/repo via `sed`/`basename` (no post-parse validation) | scripts/clone_repo.sh:11,27-28; check_repo_access.sh:11 | `OWNER_REPO`,`REPO_NAME` | clone/access | **A**-der |
| 36 | `collaborators.json` username/role | scripts/clone_repo.sh:61-91; collaborators.json | `data` | fork perms | O/L |
| 37 | Env `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR`, `VULNFIX_SKILL_REEXEC`, `GRAPHIFY_PARALLEL` | clone_repo.sh:26; _skill_bootstrap.py:57; build.py:51 | env | scripts | O |
| 38 | `setup_worktree.sh $1/$2/$3` KEY/SLUG/**BASE_BRANCH** | scripts/setup_worktree.sh:26-28 | `KEY`,`SLUG`,`BASE_BRANCH` | setup_worktree.sh | A-der (BASE_BRANCH unvalidated) |
| 39 | `detect_mode.sh` TARGET_REPO/RESULTS_PATH + `git remote get-url` | scripts/detect_mode.sh:41-50 | `ORIGIN`,`OWNER_REPO` | mode dispatch | O/**A** |
| 40 | `build_graph.py` CLI `--repo-root`/`--work-dir`/`--findings` | scripts/build_graph.py:108-115 | `args.*` | build_graph | **A** repo / A-der findings |
| 41 | Findings JSON (location/id/files/root_cause/proposed_fix) | scripts/build_graph.py:145; scripts/parse_results.py:46-126 | `finding` | build/parse | A-der |
| 42 | Source-repo file contents (walk/hash/AST/grep) | vulnhunter_fix/graph/build.py:63-181; fallback.py:100-149 | `iter_source_files`,`grep_callers_of` | graph build | **A** |
| 43 | VulnHunter `README.md` + `poc/`/`exploit_tests/` dirs | scripts/parse_results.py:129-329 | `content`,`results_dir` | parse_results | **A** |
| 44 | GitHub issue markers + GraphQL edits | scripts/issue_intake.py:56-123 | `ExtractedMarkers`,`reconstruct_original` | issue_intake | **A** |
| 45 | `sweep-root-causes.py` CLI repo/results/graph/triage + sink_symbol/file_path | scripts/sweep-root-causes.py:249-355 | `args.*`,`sink` | sweep | **A**/A-der |
| 46 | `run-gates.py` CLI pr-body/issue-body/result/branch/repo-root | scripts/run-gates.py:247-260 | `args.*` | run-gates | A-der |
| 47 | Validator JSON (finding/triage/result/fix_plan/pr-body) | scripts/validate-*.py; validate_pr_body.py:98-107 | `payload`,`body` | validators | A-der |
| 48 | `check-committed-test-naming.py --base` (no dash-guard) | scripts/check-committed-test-naming.py:125-131 | `base` | test-naming gate | A-der |
| 49 | `worktree-reset.py` CLI worktree/branch-baseline/repo-work-root | scripts/worktree-reset.py:144-149 | `args.*` | worktree-reset | A-der |
| 50 | `config.json` (host/org/prefix) | vulnhunter-fix/config.json | config | delivery | O |

**Zero-input / no-user-data endpoints**: none — every CLI entry consumes at least
one input above.

---

## Threat Model

Derived from audited code at face value (Phase 1 is pessimistic). **No app runs an
inbound network listener**; the "entry boundary" is a CLI invocation performed by
an operator/orchestrator. Attacker control enters through the *data* each CLI then
fetches: attacker-owned target repos and attacker-authored GitHub issue threads.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `agent --mode=scan <repo-url>` | `NONE` (CLI; operator-invoked) | `NONE` | `NONE` — clones any URL the invoker passes; token-attach scoped by host+path in `_url.inject_token` (agent/_url.py:80-126) |
| `agent --mode=verify <issue-url>` | `NONE` | `NONE` — issue host/owner taken from attacker URL; `api_base` built from it (agent/_github.py:24-32) | `NONE` — `results-dir` marker (agent/verify_extract.py:109-145) has no authenticity binding to the finding (self-noted VULN-005/006) |
| `harness` batch/benchmark CLIs | `NONE` (operator-run) | `NONE` | `NONE` |
| `vulnhunter-fix` scripts + build_graph/gates | `NONE` (operator/CI-run) | `NONE` | `NONE` |

- **Attacker profile (all rows)**: any party who can (a) get a repo they control
  scanned, (b) author/edit a GitHub issue the verify/fix path reads, or (c) place
  a URL/findings file into the operator's input list. No credential is verified;
  the boundary is "can influence the data the CLI ingests."
- **Attacker controls**: target-repo file contents, filenames, `.git` metadata
  (#4-9,27,42-43); GitHub issue body/title/comments/edits/events and the issue URL
  itself (#10-16,19,44); LLM-derived finding fields and markers (#8,13,16,41);
  the `repo_hint` cross-repo clone target (#16); the `results-dir` staging marker
  (#13,17).
- **Attacker does NOT control**: operator GitHub tokens (scan/reports), OAuth
  client secret, config-file `github.host`/`allowed_clone_hosts`/`repo_aliases`
  allowlists, TLS CA path, the operator's chosen destination publish repo.
- **Existing attacker capabilities (Gate 3 baseline)**: "can get their own repo
  cloned and scanned, and can author a GitHub issue." Nothing more — missing auth
  does not pre-authorize cross-repo reads/writes; CWE-306/639/918 remain live in
  Phase 2.

---

## Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| Attacker repo URL → `git clone` argv | agent/clone.py:98-118; harness/clone.py:95,136; clone_repo.sh:96 | #4,24,25,33 | `_reject_option_like`+`--` in agent/clone.py; **harness/clone.py:136 and GT path lack `--` guard**; clone_repo.sh re-wraps as https literal |
| Token attachment to clone/push URL | agent/_url.py:80-126 (`inject_token`) | #4,16 | host==expected (case-insens) + optional path-prefix allowlist (CWE-441); additional-repo path forwards empty prefixes = no token |
| Attacker issue URL → GitHub API base + Bearer token | agent/_github.py:24-32; _github_verify.py:591-599 | #10 | host self-consistency check only (verify.py:188-194); **no host allowlist** — primary verify-mode SSRF/token-leak surface |
| `repo_hint` → additional-repo clone | agent/verify_resolve.py:46-100 | #16 | URL hints must match `allowed_hosts` (host + `allowed_clone_hosts`); non-URL hints resolve only via operator `repo_aliases` |
| `results-dir` marker → staged report copytree dest | agent/verify_extract.py:88-140; verify_resolve.py:249 | #13,17 | regex `*VULNHUNT_RESULTS*` + forbidden `..`/`/`/`\`; **no authenticity binding to finding** (VULN-005/006) |
| Attacker fields → GitHub issue markdown | agent/issues_render.py:104-170 | #8,19 | Finding fields `html.escape`+bracket-escape; **machine-marker/agent fields NOT sanitized** (issues_render.py:154-160) |
| Attacker README → judge LLM prompt (verbatim) | harness/judge.py:74-92 | #29 | none — injected verbatim |
| `gh repo fork` unquoted `$FORK_TARGET`/`FORK_ORG` | clone_repo.sh:44 | #34 | **unquoted word-split → argument-injection into `gh`** |
| URL→sed owner/repo before `gh`/`git` | clone_repo.sh:11,27; check_repo_access.sh:11 | #35 | no post-parse well-formedness validation |
| `BASE_BRANCH` / `--base` → git ref | setup_worktree.sh:101-109; check-committed-test-naming.py:55-60 | #38,48 | **no leading-dash guard** (contrast check-scope.py/worktree-reset.py which do guard) |
| Destructive `git reset --hard`/`clean -fdx` | worktree-reset.py:41-117 | #49 | branch-baseline dash-guarded; safety rests on `_unsafe_worktree_reason` path confinement |
| Findings `location`/`sink_symbol` → graph/grep | build_graph.py:127,164; fallback.py:127-131 | #41,45 | `re.escape` + argv-list grep (no shell) |
| Subprocess env TLS | agent/build_settings.py:88 | scan subprocess | sets `NODE_TLS_REJECT_UNAUTHORIZED=""` for the bundled Node CLI — verify in Phase 2 |
| Credential redaction before logging/audit | agent/_url.py:28-48 (`redact`) | all logged text | pattern-based over enumerated token prefixes only (self-noted residual VULN-012, CWE-532) |

---

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| Config + env loader | configuration | agent/config.py, harness/local_harness/config.py, vulnhunter-fix/config.json |
| Anthropic auth / token mgr | authentication (LLM) | agent/auth.py, agent/token_client.py |
| URL/token helper | token injection + redaction | agent/_url.py |
| GitHub API base + client | HTTP client wrapper | agent/_github.py, agent/_github_verify.py |
| Git clone wrapper | VCS / subprocess | agent/clone.py, harness/local_harness/clone.py, clone_repo.sh |
| Audit / manifest writer | observability | agent/audit.py, agent/manifest.py, agent/_stream_events.py |
| LLM invocation | LLM I/O + JSON extract | agent/_llm.py, agent/runner.py |
| Graph builder | data access (AST/grep over repo) | vulnhunter-fix/graph/build.py, query.py, fallback.py, config.py, schema.py |
| Validators / gates | input validation | vulnhunter-fix/scripts/validate-*.py, run-gates.py |
| Skill bootstrap | process re-exec | vulnhunter-fix/scripts/_skill_bootstrap.py |

---

## Subgraph Partitions

All partitions are **PRODUCTION** (no env-gated dev-only routes; these are CLIs).
Coverage check below confirms every production app appears in ≥1 partition.

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Markers |
|---|---|---|---|---|---|
| **SG-1 scan/clone** | #1,3,4,5,6,7,8,9,18,19,20,21,22 | `agent --mode=scan` | agent/__main__.py, clone.py, runner.py, issues_extract.py, issues_fetch.py, issues_dedup.py, issues_render.py, issues.py, publish.py, audit_extract.py, repo_properties.py, manifest.py | config, _url, _github, auth/token_client, _llm, audit | — |
| **SG-2 verify** | #2,3,10,11,12,13,14,15,16,17 | `agent --mode=verify` | agent/verify.py, verify_extract.py, verify_refs.py, verify_resolve.py, verify_post.py, verify_runner.py, _github_verify.py, _body_reconstruct.py, issues_remote_report.py | config, _url, _github, auth/token_client, _llm | **PRIORITY** (SSRF/token-leak, traversal, marker trust) |
| **SG-3 harness** | #23,24,25,26,27,28,29,30,31,32 | `batch/run.py`, `benchmark/run.py`, `analyze_misses.py` | harness/local_harness/scan.py, clone.py, batch/*, benchmark/* | config | — |
| **SG-4 fix-scripts (VCS)** | #33,34,35,36,37,38,39,50 | `clone_repo.sh`, `setup_worktree.sh`, `detect_mode.sh`, `check_repo_access.sh`, delivery.py | vulnhunter-fix/scripts/*.sh, vulnhunter_fix/delivery.py | config.json, collaborators.json | **PRIORITY** (gh arg-injection, ref dash-guard) |
| **SG-5 fix-graph/gates** | #40,41,42,43,44,45,46,47,48,49 | `build_graph.py`, `parse_results.py`, `issue_intake.py`, `sweep-root-causes.py`, `run-gates.py`, validators | vulnhunter-fix/scripts/*.py, vulnhunter_fix/graph/* | graph builder, validators | — |

**Per-app partition coverage (MANDATORY check)**:
- `vulnhunter-agent` → SG-1 + SG-2 — **PASS**
- `harness` → SG-3 — **PASS**
- `vulnhunter-fix` → SG-4 + SG-5 — **PASS**

No pathological partitions (largest is SG-1 at 13 inputs / ~12 files, under the 20/15
thresholds). No SEQUENTIAL-FALLBACK needed.

---

## Phase 2 Priority Candidates (carried forward)

1. **Verify-mode SSRF / token-leak (SG-2)** — `api_base` + Bearer built from the
   attacker-supplied issue host with no host allowlist (agent/_github.py:24-32;
   _github_verify.py:591-599). Token scoping relies on `_url.inject_token`, but the
   raw API client uses the scan token against an attacker host.
2. **`results-dir` marker trust (SG-2)** — staged-report copytree destination from
   an unauthenticated issue-body marker (agent/verify_extract.py:88-140;
   verify_resolve.py:201-256); self-documented accepted risk VULN-005/006.
3. **`gh repo fork` argument injection (SG-4)** — unquoted `$FORK_TARGET`/`FORK_ORG`
   at clone_repo.sh:44.
4. **Missing leading-dash guard on git refs (SG-4/SG-5)** — `BASE_BRANCH`
   (setup_worktree.sh:109) and `--base` (check-committed-test-naming.py:55-60),
   inconsistent with the guarded siblings check-scope.py / worktree-reset.py.
5. **`git clone` without `--` separator (SG-3)** — harness/clone.py:136 and the GT
   `source_code` path; a `-`-leading URL is an argv-injection surface.
6. **Unsanitized machine-marker/agent fields in issue markdown (SG-1)** —
   issues_render.py:154-160 (finding fields are escaped, marker fields are not).
7. **`config.py:775-783` possible syntax break** — the `token_path_prefixes`
   tuple-comprehension appears to be missing a closing `)`; verify the module
   imports (a hard break would disable path-prefix token scoping).
8. **`NODE_TLS_REJECT_UNAUTHORIZED=""`** in the scan subprocess env
   (build_settings.py:88) — confirm effect on the bundled Node CLI's TLS.
9. **Pattern-based credential redaction (all)** — `_url.redact` covers only
   enumerated token prefixes (VULN-012, CWE-532).
