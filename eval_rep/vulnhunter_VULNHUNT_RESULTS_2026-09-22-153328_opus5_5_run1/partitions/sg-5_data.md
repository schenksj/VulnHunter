# Partition SG-5 — data pack (verbatim extracts from phase1_output.md)

- **Partition ID**: SG-5 Local harness + installers
- **Entry points**: `batch/run.py scan/status/collect`, `benchmark/run.py`, `analyze_misses.py`, judge, install.sh/uninstall.sh/.cmd
- **Reach**: PRODUCTION (operator tooling; shipped in repo, no env gate)
- **Scan target path**: `/Users/schenksj/tmp/x/vulnhunter`
- **Assigned inputs/ids**: #46-53, #65, K25-K30, K42
- **Shared nodes used**: harness config

SCOPE EXCLUSION: never read/grep/glob `/Users/schenksj/tmp/x/vulnhunter/eval_rep/` or any `*_VULNHUNT_RESULTS_*` directory other than `/Users/schenksj/tmp/x/vulnhunter/vulnhunter_VULNHUNT_RESULTS_2026-09-22-153328`. Mode is READ-ONLY: do not execute project code.

## Partition row

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Reach |
|---|---|---|---|---|---|
| SG-5 Local harness + installers | #46-53, #65, K25-K30, K42 | `batch/run.py scan/status/collect`, `benchmark/run.py`, `analyze_misses.py`, judge, install.sh/uninstall.sh/.cmd | harness/local_harness/scan.py, clone.py, batch/run.py, batch/utils.py, benchmark/run.py, judge.py, analyze_misses.py, tally.py, finding_history.py, install.sh, uninstall.sh, install.cmd, uninstall.cmd | harness config | PRODUCTION (operator tooling; shipped in repo, no env gate) |

## Phase 1 context

# Phase 1: Reconnaissance — vulnhunter @ eval/model-bakeoff-reports (178b5e8)

Mode: READ-ONLY (no deps installed, no code executed). Scope exclusions honoured:
`eval_rep/` and every `*_VULNHUNT_RESULTS_*` dir other than this one were not read.
Test dirs (`*/tests/`), `.venv/`, `.hypothesis/`, `.pytest_cache/`, `uv.lock` excluded.

**Languages**: Python 3 (~22.8K LOC production), Bash (install/uninstall, 5 vulnhunter-fix
shell scripts, many Bash blocks embedded in skill prompts), Windows batch (install.cmd /
uninstall.cmd), Markdown skill prompts (vulnhunt/, vulnhunt-fix-verify/, vulnhunter-fix/prompts —
these are *instructions executed by an LLM agent with tools*, so embedded shell is in scope).

**Frameworks / libraries**: `claude_agent_sdk` (ClaudeSDKClient / ClaudeAgentOptions), `httpx`
(sync + async GitHub REST/GraphQL client), `tenacity`, `jsonschema` (Draft 2020-12), stdlib
`subprocess` → `git`, `gh`, `claude` CLIs; `argparse` CLIs; TOML config (`tomllib`).
No web server, no DB, no deserialization libs (pickle/yaml) — grep confirmed zero hits.

| App | Path | Kind |
|---|---|---|
| A5 local harness | harness/local_harness/{scan,clone,config}.py, batch/*, benchmark/* | `claude -p` batch/benchmark runner |
| A7 installers | install.sh, uninstall.sh, install.cmd, uninstall.cmd | local install |

**Build-time code swapping (Step 4)**: none. No Dockerfile/Makefile in scope; install.sh does a
plain `cp -R` of the three skill dirs into `~/.claude/skills/` and creates a venv for
vulnhunter-fix. Runtime skill lookup: runner.py:216-225 prefers `/home/appuser/.claude/skills/vulnhunt`
then `$HOME/.claude/skills/vulnhunt` — production code is the in-repo `vulnhunt/` tree.

## Input inventory rows

Trust levels: `op-cli` = operator/orchestrator CLI arg; `op-config` = TOML/env; `untrusted-repo` =
content of the scanned repository (attacker authors it; highest-risk — scanning third-party code is
the tool's purpose); `gh-user` = GitHub content any account with comment/issue rights can author;
`gh-triage` = requires label/triage permission; `llm-derived` = model output steered by untrusted
content; `local` = filesystem state of the host.

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 46 | CLI positional / file | harness batch/utils.py:15-29; batch/run.py:80-121 | REPO_LIST.txt URLs | `batch/run.py scan` | op-config (validated owner/repo regex batch/run.py:40-64) |
| 47 | CLI flags | batch/run.py:194-212 | `--re-clone --resume --max-workers --readonly --upload-dir` | batch | op-cli |
| 48 | Ground-truth JSON | benchmark/run.py:50-66; harness clone.py:10-21 | `source_code` → repo_url, repo_name, **commit_hash (unvalidated)**; finding descriptions | `benchmark/run.py` | op-config (JSON files may be contributed) |
| 49 | CLI flags | benchmark/run.py:348-366; analyze_misses.py:355-362 | `--repos --findings --state-file ...` | benchmark | op-cli |
| 50 | Harness clone content | harness scan.py:206-224 | repo files + `.claude/*` project settings (claude CLI default setting sources) | `claude -p` scan w/ Bash | untrusted-repo |
| 51 | Harness results README | benchmark/judge.py:48-56, 60-145; analyze_misses.py:114-180 | README.md, phase outputs → judge/diagnostic prompts | benchmark judge/diagnose | llm-derived / untrusted-repo |
| 52 | Harness pre-existing results dirs | harness scan.py:52-61,64-69; batch/utils.py:59-73 | `*_VULNHUNT_RESULTS_*` in clone (may be shipped by repo / symlink) | resume skip / collect | untrusted-repo |
| 53 | Harness scan log | batch/utils.py:119-140; scan.py:116-176 | stream-json events | status / cost | local |
| 65 | Env var | install.sh:6-12; uninstall.sh:7-12 | `HOME` | installers | local |

### Actor/entity identity (Step 1c)

**Actor/entity identity (Step 1c)**: `vulnfix_key = sha256(location|cwe|root_cause)[:16]`
(issues_extract.py:108-114; delivery.py:329; issue_intake.py:183) — dedup identity uses `|` join of
LLM-derived free text (collision/ambiguity candidate); dedup key regex `[0-9a-f]+` (issues_dedup.py:40)
accepts any length; clone cache identity = repo basename only (clone.py:81) → two owners' `app` repos share
one clone dir and non-`--re-clone` runs reuse the other owner's tree (cross-tenant confusion candidate).

## App-specific file scope (full paths)

- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/scan.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/clone.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/batch/run.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/batch/utils.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/benchmark/run.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/benchmark/judge.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/benchmark/analyze_misses.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/benchmark/tally.py`
- `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/benchmark/finding_history.py`
- `/Users/schenksj/tmp/x/vulnhunter/install.sh`
- `/Users/schenksj/tmp/x/vulnhunter/uninstall.sh`
- `/Users/schenksj/tmp/x/vulnhunter/install.cmd`
- `/Users/schenksj/tmp/x/vulnhunter/uninstall.cmd`

## Shared Infrastructure Catalog — entries used

| Module | Role | Files |
|---|---|---|
| Harness config | paths/constants | harness/local_harness/config.py |

### Full Shared Infrastructure Catalog

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| Config loader | config/env | vulnhunter-agent/agent/config.py, config.example.toml |
| Token providers | auth (outbound) | auth.py, token_client.py |
| SDK settings/sandbox | agent runtime config | build_settings.py |
| URL helpers / redaction | token injection, log redaction | _url.py |
| GitHub URL helpers | owner/repo parse, api base | _github.py (**note: parse_owner_repo feeds FS paths in publish/download — app-specific sink for SG-2**) |
| LLM one-shot wrapper | tool-less model calls | _llm.py, _transient.py |
| Stream/log helpers | event logging | _stream_events.py |
| Audit writer | JSONL audit | audit.py, audit_extract.py, manifest.py |
| TLS resolve | httpx verify | auth.py (`resolve_verify`) |
| Harness config | paths/constants | harness/local_harness/config.py |
| vulnhunter-fix bootstrap | venv re-exec | vulnhunter-fix/scripts/_skill_bootstrap.py |

## Sink inventory rows in this partition's scope

| # | Sink class | Location | Notes |
|---|---|---|---|
| K25 | harness `claude -p` with Bash, acceptEdits, cwd=untrusted clone | harness/local_harness/scan.py:206-224 | `--allowedTools Read Write Edit Bash Agent`; project settings loaded by default; readonly is prompt-only |
| K26 | harness `claude -p` diagnostic | benchmark/analyze_misses.py:261-280 | `Bash(find:*)` allowed (find -exec/-delete), reads untrusted repo/results |
| K27 | harness `claude -p` judge | benchmark/judge.py:92-97 | README content from results (attacker-influenced) into prompt; JSON parsed from output |
| K28 | harness git (no `--`, unvalidated commit) | harness/local_harness/clone.py:65-83,95-106,136-138 | `git fetch --depth=1 origin <commit_hash>`, `git checkout <commit_hash>`, `git clone <url> <dir>`, `git clone --depth 1 <url>` — commit/URL from ground-truth JSON / REPO_LIST |
| K29 | harness rmtree | harness scan.py:84-112, clone.py:57,91,130; batch/utils.py:72 | |
| K30 | harness copytree (symlink-following) | batch/utils.py:59-73 | `*_VULNHUNT_RESULTS_*` entries inside untrusted clone copied to upload dir; `os.path.isdir` follows symlinks |
| K42 | rm -rf / cp -R / pip install | install.sh:55-60,118-122; uninstall.sh:25 | HOME guard present |

**URL-path-concatenation sweep** (SSRF/path sinks): issues.py:241,256,268,336,382,424;
repo_properties.py:129; issues_fetch.py:92; _github_verify.py:246,285,348,554,578 (`{owner}/{repo}` from
URL parse — path-segment injection e.g. `%2F`/`..` not normalised); publish.py:91,102,119,128;
__main__.py:577; _github.py:32 (`https://{host}/api/v3` from config host); verify.py:647
(`https://{host}/{owner}/{repo}.git` host from issue URL); runner.py:322; issues_render.py:68-89 (report URL);
issues.py:1073-1088.

_Selection note_: SG-5 lists no D*/AB*/G* ids. Priority candidate 1 is included because it names harness scan.py:206.

## Threat Model (full)

## Step 2: Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| E1 Scan CLI (`--mode=scan`) args/env/TOML (#1-9,14-21) | NONE (local process) | NONE | NONE |
| E2 Scanned repo content & Claude project config (#22-25,50,58,63,43,44) | NONE | NONE | NONE |
| E3 LLM-derived artifacts (results dir, extractor JSON, dispositions) (#27-30,45,51,57,62,64) | NONE | NONE | NONE |
| E4 GitHub issue/comment/edit content consumed by verify & dedup & fix intake (#31-33,36-42,60,61) | NONE | GitHub API authenticates *the agent*, not the content author; no author/association check in code (verify.py:483-619, issues_fetch.py:92-104) → NONE | NONE (explicitly accepted: verify_resolve.py:208-227) |
| E5 Verify CLI (`--mode=verify`) issue URLs (#10-13) | NONE | NONE | NONE |
| E6 Harness (batch/benchmark) inputs (#46-53) | NONE | NONE | NONE |
| E7 vulnhunter-fix shell/script inputs (#54-59,64) | NONE | NONE | NONE |
| E8 Installers (#65) | NONE | NONE | NONE |

- **Attacker profile (per row):** all rows have three `NONE` fields → "any party that can supply that input."
  Practical attackers: (E2) the author of any repository the operator scans — the core adversary, since the
  product exists to scan third-party / less-trusted code; (E4) any GitHub user who can open/comment on/edit
  issues in the target repo (triage rights for labels); (E3) the same E2/E4 attacker indirectly through
  prompt injection; (E1/E5/E7) whoever feeds the orchestrator queue (repo URL / issue URL) — relevant when
  wrapped by automation; (E6) contributors of REPO_LIST / ground-truth JSON.
- **Attacker controls:** E2 → #22-25, #43, #44, #50, #58, #63; E3 → #27-30, #45, #51, #57, #62, #64 (indirect);
  E4 → #31, #32, #36-42, #60, #61; E5 → #10 (host/owner/repo/number); E6 → #46, #48, #52; E7 → #54, #59.
- **Attacker does NOT control:** config.toml/env tokens and their values, `config.github.host`,
  `publish.destination_repo`, verify `allowed_clone_hosts`/`repo_aliases`/`token_path_prefixes`, the installed
  skill text under `~/.claude/skills`, results-dir name timestamp (runner.py:398-408), GitHub's own API
  responses (html_url, state), SDK tool allow-list (unless via #23).
- **Existing attacker capabilities (per row):** All-NONE rows → baseline is only "can supply the input" (can
  cause a scan / verify run to process their content). They do NOT already have: operator GitHub tokens,
  Anthropic/Bedrock credentials, write access to the reports repo, ability to post issues/comments under the
  bot identity, ability to reopen/close issues, read access to the scanner host filesystem, or execution on the
  scanner host. Any path to those is a finding (CWE-94/77/200/522/441/345/1427 prompt-injection-to-tool-abuse).

## Trust Boundaries (full)

## Step 3: Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| TB1 Operator CLI → clone | __main__.py:900-909 → clone.py:59-165 | repo URL | leading `-` rejected + `--`; token host match; no scheme allowlist; basename-only target |
| TB2 **Untrusted repo → Claude agent w/ tools** | runner.py:680-702 | repo files + `.claude/` config | tool allow-list (Bash stripped); read-only prompt; sandbox (Bash only); **project setting_sources loaded — no isolation** |
| TB3 Agent → host FS / env | build_settings.py:25-30,99-113 | agent tool calls | sandbox applies to Bash; Read/Write tools governed by permission_mode `acceptEdits` + allowed_tools (Read/Write auto-approved) |
| TB4 Results dir → reports repo (push) | publish.py:214-391 | LLM-written files | none (copytree follows symlinks; no size/type filter) |
| TB5 Results README → LLM extractor → GitHub issue | issues_extract.py:201-294 → issues_render.py:104-170 → issues.py:309 | README text | html.escape + `\ \` [ ]` escape on 11 fields; title/VULN_ID/RESULTS_DIR unescaped; `@mention`, `#ref`, `\|`/newline in table cells unescaped |
| TB6 GitHub issues → dedup LLM | issues_dedup.py:137-338 | open issue bodies | nonce envelope, token budget |
| TB7 GitHub issue/comments → verify agent | verify.py:483-619 → verify_extract.py:243-330 → verify_runner.py:240+ | issue body/edits/comments | marker regex, UNTRUSTED fence + marker neutralization, boundary neutralization for preflight |
| TB8 Comments → additional-repo clone | verify.py:974-1033 | LLM repo_hint | host allowlist, alias map, token path prefixes, sanitized subdir |
| TB9 LLM disposition → GitHub comment/reopen | verify_post.py:107-221 | issue_comment/verdict | JSON schema; banner; no content sanitization |
| TB10 Verify CLI host → API with token | verify.py:188-197 | issue URL host | none vs config host |
| TB11 Harness → `claude -p` w/ Bash | harness scan.py:206-224 | untrusted repo | none (Bash + acceptEdits, prompt-only readonly) |
| TB12 Harness JSON/REPO_LIST → git argv | harness clone.py:10-138 | commit hash / URL | none for commit; REPO_LIST owner/repo regex (batch/run.py:40-64) |
| TB13 Issue body URL → git clone (fix) | prompts/parse_issues.md:341-420 | Full report URL | `github.*` host glob only |
| TB14 Results → scratch/audit files | audit.py:327-346; manifest.py; verify.py:751-764 | paths | 0o600 perms; containment check |

## Authorization & Classification Gate Audit (full)

## Step 1e: Authorization & Classification Gate Audit

| Gate | Location | Check | Result |
|---|---|---|---|
| G1 token path scoping | _url.py:62-79 | prefix equality or `prefix + "/"` | OK (list-based, anchored) |
| G2 host allowlist for comment hints | verify_resolve.py:86-100 | exact host set membership | OK; note alias strategy trusts any alias URL; `ssh://`/`git@` allowed shapes |
| G3 **publish-host allowlist (glob)** | vulnhunter-fix/prompts/parse_issues.md:386-392; detect_mode.sh:72-74 | `github.*` glob | **CANDIDATE** — `github.attacker.tld` passes (ambiguous classification; attacker-chosen report source) |
| G4 PAT-vs-app-endpoint preflight | __main__.py:599-606 | substring `in body` of GitHub response | low (response from GitHub) — CANDIDATE only if host is attacker-influenced |
| G5 inject_token host match | _url.py:109-121 | exact hostname compare; scheme http/https | OK; `http` scheme allowed (token over cleartext if URL is http://) — CANDIDATE |
| G6 results-dir marker (agent) | verify_extract.py:85-92,135-141 | anchored regex + forbidden tokens | OK |
| G7 **results-dir marker (vulnhunter-fix)** | issue_intake.py:40-42 | `[^\s<>]+` | **CANDIDATE** — inconsistent with G6 (classification consistency check fails) |
| G8 GitHub host classification in api_base | _github.py:24-32 | `host.endswith(".github.com")` → api.github.com | OK |
| G9 verify host vs config host | verify.py:188-197 vs config.github.host | issue URL host used for API + clone with scan_token; no check against configured host | **CANDIDATE** (token sent to arbitrary host named in issue URL, CWE-522/918) |
| G10 dedup key pass | issues_dedup.py:40,99-116 | any open labeled issue containing matching key suppresses new issue | CANDIDATE (finding suppression by gh-triage/gh-user if label auto-applied) |
| G11 Bash policy | runner.py:644-654; __main__.py:1251-1265 | strips "Bash" exact string only | CANDIDATE — `Bash(...)` scoped entries or other exec-capable tools (e.g. `NotebookEdit`, MCP tools) from TOML/env `allowed_tools` not stripped; project settings (#23) can add permissions/hooks independent of allowed_tools |

## Authentication Path Enumeration (full)

## Step 1f: Authentication Path Enumeration

This is a CLI/batch tool: there is **no inbound network listener**; "authentication" is outbound
credential handling. Paths:
- Anthropic: api_key (config/env) | bedrock_oauth client_credentials (auth.py:113-150) | bedrock_sigv4 (AWS chain). Tokens forwarded into SDK settings env (build_settings.py:136-173) — **visible to the agent process that also processes untrusted repo content** (Bash-enabled or hook-enabled sessions can read env).
- GitHub scan/reports tokens: literal config or broker files (token_client.py:44-112); injected into clone/push URLs (_url.py:82-126) and scrubbed from `.git/config` after clone (clone.py:141-163) — scrub failure only warns.
- Verify: identity of issue content is *not* verified; edit-tamper detection via GraphQL oldest snapshot (_body_reconstruct.py) — oldest *edit* snapshot, not creation body; accepted-risk comment verify_resolve.py:208-227 ("bypass" of authenticity binding is documented).
- Grep for bypass comments: `permission_mode="bypassPermissions"` (_llm.py:275, tools=[]); `--dangerously` none; "skip auth" none.
- **Auth-bypass-path entries**: AB1 = project settings in untrusted clone can define hooks/env/apiKeyHelper/permissions executed with operator credentials (#23); AB2 = verify host from issue URL receives scan_token (#10/G9).

## Priority Candidates relevant to this partition

1. **SG-1 / AB1** — runner.py:700 `setting_sources` includes `"project","local"` with `cwd=<untrusted clone>`: a scanned repo's `.claude/settings.json` hooks / env (e.g. `ANTHROPIC_BASE_URL`) / permissions / `.mcp.json` / skills could execute code or exfiltrate operator Anthropic & GitHub credentials (CWE-94 / CWE-829). Same in verify_runner.py:278 (cwd=run_dir, lower exposure) and harness scan.py:206 (claude CLI default sources + Bash).
7. **SG-5 / K28/K30/K26** — harness commit hash unvalidated into `git fetch`/`checkout` argv (CWE-88); collect_results copytree follows symlinked `*_VULNHUNT_RESULTS_*` entries (CWE-59); diagnostic `Bash(find:*)` allows `-exec`; harness scan runs Bash with acceptEdits against untrusted repo.
