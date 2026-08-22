# Phase 1 — Reconnaissance / Attack Surface Report

## Target overview

This repository **is the VulnHunter tooling itself** — a CLI/agent harness that
clones an operator-supplied GitHub repo, runs an LLM security scan over it, and
posts findings back to GitHub as issues / PRs, plus a verify mode and a
remediation ("fix") skill. There is **no long-running web server**; every entry
point is a CLI invocation, an LLM call, or a GitHub REST/GraphQL call made with
`httpx`.

The production code is already **heavily self-hardened** with inline references
to prior findings (CWE-88 argv injection, CWE-441 confused-deputy token
scoping, CWE-918 SSRF, CWE-532 secret redaction, CWE-79 markup injection,
CWE-22 path traversal, CWE-400 resource caps, VULN-001…VULN-013). Phase 2 should
treat these as *disposed* candidates that require a capability test to
re-confirm, and focus on (a) the few surfaces where a guard is **absent or
weaker than its sibling**, and (b) second-order flows.

**Languages**: Python 3.11 (177 `.py` files; 1 Go file, ignore — vendored/example).
**Frameworks / libraries**: `claude-agent-sdk` (spawns the Claude CLI subprocess),
`httpx` (GitHub REST/GraphQL + OAuth token broker), `jsonschema` (manifest /
disposition validation), `tenacity` (retry), `certifi`. `git` is invoked as a
subprocess. No web framework, no ORM, no `shell=True`, no `eval`/`exec`
(except one controlled `os.execv` re-exec), no `pickle`/`yaml.load` anywhere.

**Three deployable components** (separate partitions):
1. `vulnhunter-agent/agent/` — the scan+verify container (the security-critical,
   network-facing component; ~13k LoC, 33 modules).
2. `vulnhunter-fix/` — remediation skill: parses scan results, builds a code
   graph, opens fix PRs/issues.
3. `harness/local_harness/` — operator-local batch/benchmark runner (lower trust:
   operator authors `REPO_LIST.txt`, runs on their own box).

**Input Inventory**: ~73 inputs across the three components (full tables below).

> **NOTE — pre-existing build breakage (functional, not a security finding):**
> `vulnhunter-agent/agent/config.py:775-783` — the `token_path_prefixes=tuple(...)`
> generator expression is missing its closing `)` and trailing `,` before
> `max_comment_pages=`. `python -c "import ast; ast.parse(...)"` fails with
> `SyntaxError` at line 783. As committed on this branch, `config.py` does not
> import, so the agent package cannot load. Flag for the operator; it is out of
> security scope but blocks execution of the whole `vulnhunter-agent`.

---

## Input Inventory

### Component A — `vulnhunter-agent/agent/` (scan + verify)

All paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/vulnhunter-agent/agent/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| A1 | CLI positional | `__main__.py:109-116` | `targets` (repo URL in scan / issue URLs in verify) | argparse | **untrusted** (operator may target an attacker-owned repo) |
| A2 | CLI | `__main__.py:797,862` | `repo_url = args.targets[0]` | `_run_scan_flow` | untrusted |
| A3 | CLI flags | `__main__.py:117-372` | `--config,--model,--clone-dir,--scan-id,--issues-target-repo,--commit,--scratch-dir,--app-id,--audit-*,--repo-property` | argparse | local/operator |
| A4 | CLI parse | `__main__.py:704-724` | `--repo-property NAME=VALUE` split on `=` | `_cli_repo_properties` | local/operator |
| A5 | CLI parse | `__main__.py:1120,1149-1165` | issue URL → repo URL slicing (`/issues/`,`/pull/`) | `_issue_url_to_repo_url` | untrusted |
| A6 | CLI | `__main__.py:1205,1213` | `source_url` → `_normalize_repo_url` | `_repo_slug_for_audit` | untrusted |
| A7 | fn arg | `clone.py:56-64` | `repo_url`, `github_token`, `github_host`, `clone_base_dir` | `shallow_clone` | untrusted (url), internal (token) |
| A8 | URL parse | `clone.py:44-53,79-81` | `_derive_repo_name(repo_url)` → clone target path | `_derive_repo_name` | untrusted (sanitized `[^A-Za-z0-9._-]→_`) |
| A9 | fn arg | `clone.py:170-208` | `repo_url`, `commit` (hex-validated `_COMMIT_SHA_RE`) | `clone_at_commit` | untrusted |
| A10 | URL parse | `_url.py:80-119` | `urlparse(repo_url)` host/username/path | `inject_token` | untrusted |
| A11 | env var | `config.py:324` | `VULNHUNT_AGENT_CONFIG` (config path) | `_resolve_config_path` | local/operator |
| A12 | env var | `config.py:371` | any `VULNHUNT_<SECTION>_<KEY>` | `_resolve` | local/operator |
| A13 | env var | `config.py:426` | `ANTHROPIC_API_KEY` | `load_config` | internal secret |
| A14 | config file | `config.py:401-402,740-782` | `tomllib.load` — tokens, hosts, dest repo, `repo_aliases`, `allowed_clone_hosts`, `token_path_prefixes`, property map | `load_config` | trusted config |
| A15 | URL parse | `_github.py:35-56` | `parse_owner_repo` (https + ssh) | `parse_owner_repo` | untrusted |
| A16 | file read | `token_client.py:96-112` | broker `{role}.json` → `data.get("token")` | `_read_broker_file` | internal (broker-owned) |
| A17 | HTTP resp | `auth.py:103-113` | OAuth `access_token`,`expires_in` | `OAuthTokenManager._refresh` | internal (trusted IdP) |
| A18 | GitHub API resp | `repo_properties.py:182-235` | custom-property `property_name`/`value` stamped onto findings | `_coerce_from_payload` | **untrusted** (repo owner sets custom properties) |
| A19 | git output | `runner.py:296-350` | `git remote get-url origin` → `_normalize_repo_url`/`_repo_slug_from_url` | `_git_repo_url` | **attacker-influenceable** (origin URL from cloned `.git/config`) |
| A20 | fn args | `runner.py:501-510` | `clone_dir` (contents), `model_override`,`scan_id`,`read_only`,`enable_bash` | `run_vulnhunt` | untrusted (clone contents), operator (flags) |
| A21 | GitHub REST | `issues_fetch.py:100,170-183` | `OpenIssue.title/body/html_url/labels/number` (`resp.json()`) | `fetch_open_issues_with_label` | **untrusted** (public-repo issues) |
| A22 | GitHub REST | `_github_verify.py:253-262` | `FetchedIssue.body/title/state/closed_at` | verify `_fetch_all_issues` | **untrusted** |
| A23 | GitHub REST | `_github_verify.py:298-368` | `IssueComment.body/author`, `IssueEvent.*` | verify | **untrusted** |
| A24 | GitHub GraphQL | `_github_verify.py:482-540` | `UserContentEdit.diff` (raw body snapshots) | verify body reconstruction | **untrusted** |
| A25 | derived | `_body_reconstruct.py:75-92` | `snapshot` → `original_body` | `reconstruct_original` | **untrusted** |
| A26 | regex over body | `verify_extract.py:117-145` | `vulnfix_key/finding_id/results_dir` markers | verify | **untrusted** (attacker-editable body) |
| A27 | file read | `issues_extract.py:198` | scan `results_dir/README.md` `content` | `extract_findings` | untrusted-derived (reflects target repo) |
| A28 | LLM output | `issues_extract.py:273-288` | `raw_findings` → `Finding.*` | `extract_findings` | semi-trusted (LLM over untrusted README) |
| A29 | LLM output | `issues_dedup.py:315-335` | `parsed["duplicates"]` (issue numbers) | `_semantic_pass` | semi-trusted (allow-listed to chunk) |
| A30 | LLM output | `verify_refs.py:145-199` | `repo_hint/claim_excerpt/reason` | `extract_cross_repo_references` | semi-trusted (LLM over untrusted comments) |
| A31 | LLM text→json | `_llm.py:448-455` | `call_json` return | `call_json` | semi-trusted |
| A32 | concat bodies | `verify.py:921-952` | `preflight_text` fed to A30 | `_build_preflight_text` | **untrusted** |
| A33 | LLM disposition | `verify.py:1096-1123` | `entry.verdict/issue_comment/finding_id` (steers reopen) | `_post_dispositions` | semi-trusted |
| A34 | CLI issue URL | `_github_verify.py:123-182` | `parse_issue_url` → `owner/repo/number/host` | `run_verify` | semi-trusted (operator) |
| A35 | GitHub API | `publish.py:108,123` | `/user`,`/users` `owner_type`,`login` | `ensure_destination_repo` | semi-trusted |
| A36 | pagination header | `_github_verify.py:384-395` | `Link` header `next_url` followed blindly | `_next_link` | GitHub-controlled |

### Component B — `vulnhunter-fix/`

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| B1 | CLI arg + file | `scripts/parse_results.py:315-373` | `sys.argv[1]`, scan `README.md` `content` | `parse_results` | **untrusted** (scan report) |
| B2 | repo dir listing | `scripts/parse_results.py:129-173` | `f.name` in `poc/`,`exploit_tests/` | `discover_all_vuln_files` | **untrusted** (repo contents) |
| B3 | GitHub issue body | `scripts/issue_intake.py:56-83` | `body` → markers (anchored regex) | `extract_markers` | **untrusted** |
| B4 | GitHub GraphQL | `scripts/issue_intake.py:93-123` | `edits`,`snapshot` | `reconstruct_original` | **untrusted** |
| B5 | CLI + findings JSON | `scripts/build_graph.py:106-159` | `--repo-root,--work-dir,--findings`, `payload` | `main` | untrusted (findings) |
| B6 | finding field | `scripts/build_graph.py:46-61` | `loc` → `sink_symbol` | `_sink_symbol_from_finding` | untrusted |
| B7 | repo file contents | `graph/build.py:63-82,316-323` | `p.read_bytes()`,`root_dir` | `build_graph` | **untrusted** (repo contents) |
| B8 | repo file contents | `graph/fallback.py:99-108` | `file_path.read_text()` | `build_fallback_graph` | **untrusted** |
| B9 | cached graph JSON | `graph/query.py:33-36` | `data` | `load_graph` | semi-trusted (local cache) |
| B10 | finding text | `delivery.py:127-163` | `residual_vectors`,`tier` | `render_residual_risk_section` | **untrusted** (finding text) |
| B11 | env var | `graph/build.py:51` | `GRAPHIFY_PARALLEL` | `_graphify_parallel` | semi-trusted |
| B12 | env vars | `graph/config.py:64-70`, `scripts/preflight.py:287` | `CLOUD_LLM_ENV_VARS`, key-leak check | isolation check | semi-trusted |
| B13 | env var | `scripts/_skill_bootstrap.py:52-56` | `VULNFIX_SKILL_REEXEC` | module import | semi-trusted |

### Component C — `harness/local_harness/`

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| C1 | file content | `batch/utils.py:25-29` | `REPO_LIST.txt` `line` → `urls` | `parse_repo_list` | untrusted (repo list) |
| C2 | repo URL | `batch/run.py:52-54` | `url`,`name`,`target_dir` | `cmd_scan` | untrusted |
| C3 | URL → dir name | `batch/run.py:27-32` | `name = url.split('/')[-1]` | `repo_name_from_url` | untrusted (path component) |
| C4 | benchmark JSON | `benchmark/run.py:57-65` | `finding["source_code"]` (repo url/commit) | `load_all_benchmarks` | untrusted |
| C5 | URL parse | `clone.py:10-20` | `repo_url`,`repo_name`,`commit_hash` (no validation) | `parse_source_url` | untrusted |
| C6 | scan log JSONL | `scan.py:44-49,238-249` | `line` → `event` | `scan_folder` | untrusted (tool output) |
| C7 | scan README | `benchmark/judge.py:47-53` | `report` | `read_results_report` | untrusted (scan artifact) |
| C8 | finding+evidence | `benchmark/analyze_misses.py:255-274` | `finding`,`evidence`,`results_dir` | `invoke_diagnostic` | untrusted |
| C9 | CLI args | `batch/run.py:138-152`, `benchmark/run.py:349-367` | `--re-clone,--max-workers,--upload-dir,--readonly,repos,findings` | argparse | semi-trusted (operator) |
| C10 | state JSON | `benchmark/run.py:98-104` | `state` | `load_state` | semi-trusted (local) |

**Completeness / sibling-input note:** `issues_fetch._coerce` (A21) yields all of
`title/body/html_url/labels/number` — enumerated. `parse_owner_repo` (A15) yields
`owner` + `repo` — both enumerated. No zero-input sensitive endpoints exist
(this is a CLI, not an HTTP service); the CWE-306 concern is reframed as "does
the verify path bind the LLM verdict to an authenticated finding" — see A26/A33
and the accepted-risk note at `verify_resolve.py:218-232`.

---

## Sink Inventory (cross-referenced highlights)

Key dangerous sinks and whether a guard is present. Full per-line lists were
enumerated; the security-relevant ones for Phase 2 are:

### git / subprocess (argv & transport injection — CWE-88 / CWE-77)
| Sink | Location | Tainted input | Guard status |
|---|---|---|---|
| `git clone/fetch/checkout` (agent) | `clone.py:118,148,224,250,275` | `effective_url`,`commit` | **HARDENED**: static argv, `--` end-of-options, `_reject_option_like` leading-dash guard (`:109,249`), hex-only commit (`:205`), abs git path, `GIT_TERMINAL_PROMPT=0` |
| `git clone/fetch/remote add/checkout` (**harness**) | `harness/local_harness/clone.py:69-106,136` | `repo_url`,`commit_hash` from `parse_source_url` (C5) | **WEAK / DIVERGENT**: no `--` separator, no leading-dash rejection, `parse_source_url` does **zero validation** — a `REPO_LIST.txt`/benchmark entry starting with `-` or using `ext::`/`file://` transport is an injection primitive. Lower trust (operator-authored list) but the guard the agent has is missing here. **Phase 2 candidate.** |
| `git` publish push/clone | `publish.py:170-379`, `issues_remote_report.py:69-236` | `authed_url` w/ token | HARDENED: static argv, `_validate_token_compatibility` host check (`publish.py:188-211`), redact on error |
| `grep -rIin -E` | `graph/fallback.py:127-131` | `symbol_name` (untrusted finding, B6) | HARDENED: `re.escape` at `:119`, resolved Path root |
| `claude -p <prompt>` CLI | `harness/scan.py:206`, `judge.py:92`, `analyze_misses.py:262` | prompt embeds untrusted README/finding | prompt-injection surface (see below) |
| `os.execv` re-exec | `_skill_bootstrap.py:57` | `sys.argv` | trusted argv; venv path from install layout |

### Token / credential injection into URL (CWE-441 confused deputy)
| Sink | Location | Guard |
|---|---|---|
| `x-access-token:{token}@host` | `_url.py:123-126` | HARDENED: host allow-list (`:114`) + optional `allowed_path_prefixes` scoping (`:116-119`); additional-repo clones default to **empty prefixes ⇒ no token** (`verify_resolve.py:132-144`) |

### SSRF (CWE-918)
| Sink | Location | Guard |
|---|---|---|
| `resolve_repo_hint` → clone | `verify_resolve.py:63-100` | HARDENED: `_URL_LIKE_RE` + `allowed_hosts` allow-list; non-URL hints resolve only via operator `repo_aliases` |
| GitHub API URL build | `issues.py:*`, `_github_verify.py:*`, `repo_properties.py:128` | host from **config** (trusted); owner/repo via `parse_owner_repo`; label `quote`-encoded |
| `Link` header follow | `_github_verify.py:384-395` | GitHub-controlled URL followed blindly; bounded by page/byte caps (CWE-400 OK) |

### Markup / markdown injection into posted GitHub content (CWE-79)
| Sink | Location | Guard status |
|---|---|---|
| Issue body (agent) | `issues_render.py:104-170` | HARDENED: `_sanitize_for_issue_body` = `html.escape` + backslash-escape `` \ ` [ ] `` on every Finding field; footer machine-markers intentionally raw |
| **Verdict comment (verify)** | `verify_post.py:150-170` | **WEAK**: LLM `issue_comment` (A33) and reconstructed `original_body` (A25) posted **verbatim** below a banner, **no escaping**. Attribution banner only. **Phase 2 candidate.** |
| **PR/issue residual-risk body (fix)** | `delivery.py:139-163` | **WEAK**: `residual_vectors` (B10) interpolated into `- {entry}` Markdown with only hand-wave regex, **no HTML/markdown escape** — contrast with the agent's escaped path. **Phase 2 candidate.** |
| Clean-scan body | `issues_render.py:226-262` | partial: verbatim fields are agent-sourced; only `report_url` percent-encoded |

### Prompt injection (LLM sinks — CWE-77-adjacent / data-to-instruction)
| Sink | Location | Framing strength |
|---|---|---|
| dedup | `issues_dedup.py:137-162` | **STRONG**: per-call nonce `<untrusted-data>` envelope + output allow-list |
| verify-refs / preflight | `verify_refs.py:132`, `verify.py:960-971` | boundary-substitution `_neutralize_preflight_body` |
| comments.md for skill | `verify_extract.py:243-340` | `_neutralize_markers` BEGIN/END UNTRUSTED wrapping |
| **findings extractor** | `issues_extract.py:200-219` | **WEAKEST**: full README embedded between plain `BEGIN/END REPORT` markers, no nonce envelope. **Phase 2 candidate.** |
| harness judge / analyze / scan | `judge.py:92`, `analyze_misses.py:262`, `scan.py:206` | plain concatenation of untrusted report/finding into prompt |

### Path traversal (CWE-22)
| Sink | Location | Guard |
|---|---|---|
| results-dir marker → rglob/copytree | `verify_extract.py:88-145`, `verify_resolve.py:201-255` | HARDENED at extraction: `_RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN` (`..`,`/`,`\`). **Accepted risk (VULN-005/006):** no authenticity binding of marker→finding (CWE-345) — documented at `verify_resolve.py:218-232` |
| run-dir / clone-subdir | `verify.py:751-764,1036-1063` | HARDENED: `is_relative_to` containment; `_sanitize_clone_subdir` non-alnum→`_` + SHA fallback |
| **harness clone dest** | `batch/run.py:54`, `harness/clone.py:25,57,91` | **WEAK**: `repo_name_from_url` = `url.split('/')[-1]`; a crafted last segment (`..`, empty) controls `os.path.join` clone / `rmtree` target under `BATCH_CLONE_BASE_DIR`. Lower trust but no sanitizer. **Phase 2 candidate.** |

### Secret handling (CWE-532 / CWE-200)
| Sink | Location | Guard |
|---|---|---|
| log/audit redaction | `_url.py:28-48`, `audit.py:242-347` | 4-pass `redact` (basic-auth, Bearer, query token, raw prefixes) + audit `_redact`, `_truncate_freetext`, `0o600`. Residual: novel token formats pass through (documented VULN-012) |
| settings JSON w/ secrets | `build_settings.py:98-152` | `ANTHROPIC_AUTH_TOKEN` written into env dict handed to SDK/CLI subprocess (expected) |

No `eval`/`exec` (besides controlled `os.execv`), no `shell=True`, no
`os.system`, no `pickle`/`yaml.load`, no deserialization beyond `json.loads`
(LLM output via string-aware walker) and `tomllib` (config).

---

## Threat Model

Every entry point is a CLI process boundary or an outbound network call; there
is no inbound-auth surface to enforce. Rows below are grouped by attacker
position, using audited-code evidence only.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `vulnhunter-agent --mode=scan <repo_url>` (CLI) | `NONE` (operator runs the process) | `NONE` | `NONE` — no in-process authz; the operator *is* the trust boundary |
| `vulnhunter-agent --mode=verify <issue_url>` | `NONE` | `NONE` — issue markers consumed **without authenticity binding** (`verify_resolve.py:218-232`, VULN-005/006) | `NONE` (accepted risk: verdict advisory unless wrapping layer constrains issue authorship) |
| Outbound GitHub REST/GraphQL (fetch issues/PRs) | N/A (client) | GitHub TLS + operator token | server-side (GitHub) |
| `vulnhunter-fix` skill (parses scan results, opens PRs) | `NONE` (operator/CI runs it) | `NONE` | `NONE` |
| `harness/local_harness` batch/benchmark | `NONE` (operator-local) | `NONE` | `NONE` |

- **Attacker profile (derived):** For every group all three fields are `NONE`,
  so the relevant attacker is **whoever controls the data the operator feeds in**,
  not a network principal. Two realistic attackers:
  1. **Malicious scanned repo** — controls file names/contents (A20, B2, B7/B8,
     C-clone contents), the git `origin` URL re-read after clone (A19), and the
     scan README the extractor reads (A27/B1). Reaches: clone argv, LLM prompts,
     findings records.
  2. **Malicious GitHub issue/PR author** (public-repo, verify + issues-dedup +
     fix-intake) — controls issue title/body/comments/edit-history and the
     `results_dir`/`finding_id` markers (A21-A26, A32, B3/B4). Reaches: verify
     verdict comment (verbatim post, `verify_post.py`), path-traversal marker,
     LLM disposition prompts, fix PR body.
- **Attacker controls:** all rows marked **untrusted** / **attacker-influenceable**
  above (repo URL, repo contents, origin URL, issue/PR text + markers, custom
  properties A18, LLM outputs derived from these).
- **Attacker does NOT control:** operator config/aliases/allowed_clone_hosts
  (A14), broker/OAuth tokens (A13/A16/A17), the config `github.host` used to
  build API URLs, absolute git path, sandbox settings.
- **Existing attacker capabilities (Gate-3 baseline):** "can get the operator to
  scan/verify their repo or issue." Nothing is pre-authorized by the absence of
  auth — each dangerous operation (clone argv, verbatim post, path resolution)
  is evaluated on its own in Phase 2.

---

## Trust Boundaries

| Boundary | Location | Input Source | Validation present |
|---|---|---|---|
| Operator CLI → clone | `__main__.py:902` → `clone.py:118` | repo URL (A2) | `_reject_option_like`, `--`, host-gated token |
| **Harness CLI → clone** | `batch/run.py:54` → `harness/clone.py:95` | repo list URL (C2/C5) | **none** (divergent from agent) |
| Cloned repo → LLM scan prompt | `runner.py:656-702` | clone contents + origin URL (A19/A20) | f-string (no `.format`); Bash gated by `--enable-bash` |
| Cloned repo `.git/config` origin → prompt/slug | `runner.py:296-350` | git origin (A19) | `_normalize_repo_url` regex |
| GitHub issues/PRs → verify/dedup/fix | `_github_verify.py`, `issues_fetch.py`, `issue_intake.py` | issue text + markers (A21-A26, B3/B4) | marker regex + `_RESULTS_DIR_FORBIDDEN`; **no authenticity binding** (accepted risk) |
| Untrusted content → posted GitHub body | `issues_render.py` (escaped) vs `verify_post.py` / `delivery.py` (**verbatim**) | Finding fields / LLM verdict / residual vectors (A28/A33/B10) | escaped in issues_render; **unescaped in verify_post + delivery** |
| Scan report README → extractor LLM | `issues_extract.py:200` | README (A27) | plain BEGIN/END markers (weak framing) |
| Config file/env → runtime | `config.py` | TOML/env (A11-A14) | trusted; secrets redacted in logs |
| Broker file / OAuth → token | `token_client.py`, `auth.py` | broker JSON / IdP (A16/A17) | role is `Literal`; trusted IdP |

---

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| URL/token helpers | credential injection + log redaction | `agent/_url.py` |
| clone primitives | git subprocess (argv-hardened) | `agent/clone.py` |
| config loader | TOML/env config + secrets | `agent/config.py` |
| GitHub REST/URL base | API URL construction, owner/repo parse | `agent/_github.py` |
| token broker / OAuth | credential acquisition | `agent/token_client.py`, `agent/auth.py` |
| LLM client | JSON extraction from model output | `agent/_llm.py`, `agent/_stream_events.py` |
| audit sink | redacted JSONL audit trail | `agent/audit.py`, `agent/audit_extract.py` |
| settings builder | sandbox/env JSON for the SDK | `agent/build_settings.py` |
| manifest writer | schema-validated results manifest | `agent/manifest.py` |
| graph backend (fix) | AST/grep code graph | `vulnhunter_fix/graph/*` |
| harness config/io | atomic JSON state writes | `harness/local_harness/config.py` |

Trace agents may read these for defense context; they do not define trace scope
(except `_url.py`/`clone.py`, which are *application-specific sinks* and are
included in every partition whose input reaches a clone).

---

## Subgraph Partitions

All partitions are **PRODUCTION**-reachable (no env-gated dev-only routes; the
only capability gate is `--enable-bash`/`--no-read-only`, which widens the scan
sandbox rather than gating an entry point). Per-app coverage check at bottom.

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| **SG-1 clone/url** | A1,A2,A7-A10,A19 | `--mode=scan` clone path | `agent/clone.py`, `agent/_url.py`, `agent/_github.py` | config |
| **SG-2 scan runner** | A2,A19,A20,A27,A28 | `run_vulnhunt` → LLM scan → findings | `agent/runner.py`, `agent/issues_extract.py`, `agent/build_settings.py` | `_llm`, config, manifest, audit, clone |
| **SG-3 issues publish** | A21,A28,A29,A35 | fetch/dedup/render/post issues | `agent/issues.py`, `agent/issues_fetch.py`, `agent/issues_dedup.py`, `agent/issues_render.py`, `agent/publish.py`, `agent/issues_remote_report.py` | `_llm`, `_github`, `_url`, config |
| **SG-4 verify** | A5,A22-A26,A30,A32-A34,A36 | `--mode=verify` fetch→resolve→post | `agent/verify*.py`, `agent/_github_verify.py`, `agent/_body_reconstruct.py`, `agent/verify_resolve.py`, `agent/verify_refs.py`, `agent/verify_post.py` | `_llm`, clone, `_url`, config |
| **SG-5 audit/props** | A4,A18 | audit trail + repo custom properties | `agent/audit.py`, `agent/audit_extract.py`, `agent/repo_properties.py` | config, `_github` |
| **SG-6 fix-skill** | B1-B10 | parse results → graph → deliver PR | `vulnhunter-fix/scripts/*.py`, `vulnhunter_fix/graph/*`, `vulnhunter_fix/delivery.py` | graph backend |
| **SG-7 harness** | C1-C10 | batch/benchmark clone + judge | `harness/local_harness/clone.py`, `batch/*`, `benchmark/*`, `scan.py` | harness config/io |

**Highest-priority leads for Phase 2** (surfaces where a guard is absent or
weaker than a sibling that has one):
1. **SG-7 `harness/local_harness/clone.py`** — git argv/transport injection: no
   `--` separator, no dash-rejection, `parse_source_url` unvalidated (contrast
   the fully-hardened `agent/clone.py`). Plus path-traversal on `repo_name_from_url`.
2. **SG-4 `verify_post.py:150-170`** — LLM verdict + reconstructed original body
   posted to GitHub **verbatim, unescaped** (contrast escaped `issues_render.py`).
3. **SG-6 `delivery.py:139-163`** — residual-vector text interpolated into PR/issue
   Markdown **unescaped**.
4. **SG-2 `issues_extract.py:200-219`** — weakest prompt-injection framing (plain
   markers, no nonce envelope) over attacker-influenceable README.
5. **SG-4 accepted-risk `verify_resolve.stage_report`** — marker→finding has **no
   authenticity binding** (CWE-345); re-confirm the boundary holds as documented.

**Per-app partition coverage check (MANDATORY):**
- `vulnhunter-agent` — **PASS** (SG-1…SG-5 cover clone, scan, issues, verify, audit/props; every module in Step-1 list appears).
- `vulnhunter-fix` — **PASS** (SG-6).
- `harness/local_harness` — **PASS** (SG-7).

No app has zero coverage. No `SEQUENTIAL-FALLBACK` needed (largest partition SG-4
≈ 11 inputs / ~7 files, under the 20-input / 15-file threshold).
