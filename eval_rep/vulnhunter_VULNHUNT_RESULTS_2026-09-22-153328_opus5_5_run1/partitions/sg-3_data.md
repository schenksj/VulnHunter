# Partition SG-3 — data pack (verbatim extracts from phase1_output.md)

- **Partition ID**: SG-3 Issues stage
- **Entry points**: issues extract → dedup → render → POST; clean-scan receipt; audit findings stream
- **Reach**: PRODUCTION
- **Scan target path**: `/Users/schenksj/tmp/x/vulnhunter`
- **Assigned inputs/ids**: #8, #15, #16, #28-34, D4, D6, G10
- **Shared nodes used**: _llm, config, token_client, audit, _github

SCOPE EXCLUSION: never read/grep/glob `/Users/schenksj/tmp/x/vulnhunter/eval_rep/` or any `*_VULNHUNT_RESULTS_*` directory other than `/Users/schenksj/tmp/x/vulnhunter/vulnhunter_VULNHUNT_RESULTS_2026-09-22-153328`. Mode is READ-ONLY: do not execute project code.

## Partition row

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Reach |
|---|---|---|---|---|---|
| SG-3 Issues stage | #8, #15, #16, #28-34, D4, D6, G10 | issues extract → dedup → render → POST; clean-scan receipt; audit findings stream | agent/issues.py, issues_extract.py, issues_render.py, issues_dedup.py, issues_fetch.py, repo_properties.py, audit_extract.py, templates/issue_body.md, templates/clean_scan_body.md, templates/clean_scan_comment.md | _llm, config, token_client, audit, _github | PRODUCTION |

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
| A3 vulnhunter-agent issues stage | issues.py, issues_extract.py, issues_render.py, issues_dedup.py, issues_fetch.py, repo_properties.py, audit.py, audit_extract.py, templates/*.md | LLM extraction → GitHub issue POST |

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
| 8 | CLI flag | __main__.py:196 | `--issues-target-repo` | scan | op-cli |
| 15 | CLI flags | __main__.py:303-353 | `--audit*`, `--audit-events-path`, `--audit-findings-path`, `--app-id`, `--audit-actor` | both | op-cli |
| 16 | CLI flag (repeatable) | __main__.py:363; 704-724 | `--repo-property NAME=VALUE` | both | op-cli |
| 28 | LLM output README | issues_extract.py:219-233 | `content` → Haiku/Sonnet extractor | issues extract | llm-derived |
| 29 | LLM JSON fields | issues_extract.py:147-176 | `id,title,cwe,cwe_name,severity,location,root_cause,data_flow,entry_point,exploit_description,exploit_impact,fix_strategy,severity_rationale` | issues render/post, audit | llm-derived |
| 30 | Results filenames | issues_extract.py:127-139 | `poc/*`, `exploit_tests/*` names → poc_path | issues/audit | llm-derived |
| 31 | GitHub API response | issues_fetch.py:92-104, 172-183 | open issues `title`, `body`, `labels`, `number`, `html_url` (label=`vulnhunter`) | dedup (key pass + LLM semantic pass) | gh-triage (label) / gh-user (body) |
| 32 | GitHub API response | issues_dedup.py:99-116, 226-338 | `vulnfix-key` markers in open issue bodies; LLM dedup decisions | dedup → skip posting | gh-triage + llm-derived |
| 33 | GitHub API response | repo_properties.py:129-160 | custom property values → audit findings stream | scan/verify audit | gh-admin (repo props) |
| 34 | GitHub API response | issues.py:339,427 | `html_url` → issue number parse (issues.py:838-853) | issues | internal (GitHub) |

### Indirect dispatch (Step 1c)

| # | Dispatcher | Location | Targets |
|---|---|---|---|
| D3 | Tenacity retry callbacks | runner.py:666 `_build_scan_retrying`; _llm.py fallback chain | RateLimitError / LLMError |
| D4 | Model fallback chain | _llm.call_json_with_fallback; issues_extract.py:235-290 | haiku → sonnet → scan model |
| D6 | Template placeholder map | issues_render.py:134-167, 226-257 | sequential `{KEY}` replace — values from earlier keys can inject later placeholders |

### Actor/entity identity (Step 1c)

**Actor/entity identity (Step 1c)**: `vulnfix_key = sha256(location|cwe|root_cause)[:16]`
(issues_extract.py:108-114; delivery.py:329; issue_intake.py:183) — dedup identity uses `|` join of
LLM-derived free text (collision/ambiguity candidate); dedup key regex `[0-9a-f]+` (issues_dedup.py:40)
accepts any length; clone cache identity = repo basename only (clone.py:81) → two owners' `app` repos share
one clone dir and non-`--re-clone` runs reuse the other owner's tree (cross-tenant confusion candidate).

### Gate audit rows (this partition)

| Gate | Location | Check | Result |
|---|---|---|---|
| G10 dedup key pass | issues_dedup.py:40,99-116 | any open labeled issue containing matching key suppresses new issue | CANDIDATE (finding suppression by gh-triage/gh-user if label auto-applied) |

## App-specific file scope (full paths)

- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues.py`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues_extract.py`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues_render.py`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues_dedup.py`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues_fetch.py`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/repo_properties.py`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/audit_extract.py`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/templates/issue_body.md`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/templates/clean_scan_body.md`
- `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/templates/clean_scan_comment.md`

## Shared Infrastructure Catalog — entries used

| Module | Role | Files |
|---|---|---|
| LLM one-shot wrapper | tool-less model calls | _llm.py, _transient.py |
| Config loader | config/env | vulnhunter-agent/agent/config.py, config.example.toml |
| Token providers | auth (outbound) | auth.py, token_client.py |
| Audit writer | JSONL audit | audit.py, audit_extract.py, manifest.py |
| GitHub URL helpers | owner/repo parse, api base | _github.py (**note: parse_owner_repo feeds FS paths in publish/download — app-specific sink for SG-2**) |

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
| K3 | LLM one-shot (no tools) | _llm.py:270-280 | `tools=[]`, `bypassPermissions`, `setting_sources=[]`, temp cwd — used by extract / dedup / verify-refs |
| K14 | HTTP POST issue (body/title) | issues.py:309-344 → templates/issue_body.md via issues_render.py:121-170 | `VULN_ID`, `RESULTS_DIR_NAME`, `REPORT_URL` unsanitized; `render_title` unsanitized (issues_render.py:92-95); sequential `str.replace` placeholder substitution (second-order placeholder injection) |
| K15 | HTTP PATCH/close/comment issues | issues.py:361-449, 606-835 | clean-scan receipt path |
| K16 | HTTP label ensure (URL-encoded) | issues.py:219-282 | labels from config |
| K21 | HTTP GET repo properties / issues list / preflight | repo_properties.py:129-144, issues_fetch.py:85-104, __main__.py:570-590 | |
| K23 | Audit JSONL file append | audit.py:327-346 | paths from CLI `--audit-events-path/--audit-findings-path`; `redact()` pattern-based (_url.py:28-48) |

**URL-path-concatenation sweep** (SSRF/path sinks): issues.py:241,256,268,336,382,424;
repo_properties.py:129; issues_fetch.py:92; _github_verify.py:246,285,348,554,578 (`{owner}/{repo}` from
URL parse — path-segment injection e.g. `%2F`/`..` not normalised); publish.py:91,102,119,128;
__main__.py:577; _github.py:32 (`https://{host}/api/v3` from config host); verify.py:647
(`https://{host}/{owner}/{repo}.git` host from issue URL); runner.py:322; issues_render.py:68-89 (report URL);
issues.py:1073-1088.

_Selection note_: Listed ids: #8, #15, #16, #28-34, D4, D6, G10. D3 (_llm.py fallback chain), K3 (_llm.py) and K23 (audit.py) included because they are in shared nodes used by this partition.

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

2. **SG-1 / TB3** — prompt injection in repo content → Read tool (auto-approved, not sandboxed) reads host secrets (config.toml tokens, broker files, `/proc/self/environ`, `~/.aws`) → Write into results README → published (SG-2) and posted to issues (SG-3) (CWE-200/1427).
5. **SG-3 / K14** — unsanitized `VULN_ID` inside `<!-- -->` marker, `render_title`, sequential placeholder substitution, unescaped `@mentions`/table-breaking newlines (CWE-74/79/116); LLM-extractor / dedup prompt injection can suppress findings or produce false clean-scan receipt (CWE-1427 integrity).
