# Sink-Driven Audit Results — vulnhunter @ eval/model-bakeoff-reports (178b5e8)

Mode: READ-ONLY. Scope exclusions honoured (eval_rep/, other *_VULNHUNT_RESULTS_* dirs, tests, docs not driving Bash).
No VULN-NNN IDs assigned. Candidates are labelled SD-NN.

## Audit Coverage Summary

| Audit | Sinks found | Candidates |
|---|---|---|
| 1. Action-scope (tool allow-lists, permission modes, setting sources, sandbox, collaborator levels) | runner.py:688-701, verify_runner.py:75-82/268-279, _llm.py:273-276, config.py:553-577, build_settings.py:25-30/99-113, harness scan.py:206-216, analyze_misses.py:265-274, judge.py:92-96, clone_repo.sh:55-99, collaborators.json | SD-01, SD-02, SD-03, SD-04, SD-09, SD-10, SD-12 |
| 2. Credential-issuing / propagation | auth.py (OAuth mint), token_client.py (broker reads), inject_token (_url.py:80-126) callers: clone.py:98/239, publish.py:253, issues_remote_report.py:108/211; BrokerTokenAuth callers; verify.py:174/197/312/904; build_settings.py:136-173 (env into SDK) | SD-01, SD-05, SD-06, SD-07, SD-08 |
| 3. Cryptographic | hashlib.sha256[:16] (issues_extract.py:121, parse_results.py:43, issue_intake.py:193, delivery.py:342), sha256 (verify.py:1061, graph/build.py:73), secrets.token_bytes (audit.py:80), secrets.token_hex (issues_dedup.py:147), TLS resolve_verify (auth.py:55-60), NODE_TLS_REJECT_UNAUTHORIZED="" (build_settings.py:134) | none (see below) |
| 4. Sensitive data storage | token in .git/config (clone.py:141-163, publish.py:289), `--settings` argv, OTEL tool-content export, published results dir (publish.py:343), audit JSONL (redact()) | SD-07, SD-11, SD-13 |
| 5. Concurrency / race | harness ThreadPoolExecutor (scan.py:339, analyze_misses.py:429), Popen (scan.py:206, drained+timer), agent clone reuse check-then-use (clone.py:83-88), `_find_results_dir` newest-mtime (runner.py:228-244) | SD-14 (+ harness cross-target in SD-03) |
| 6. Rate-limit / attempt counter | No inbound unauthenticated surface (CLI/batch only). Only counters are client-side retry/auth-failure counters (runner.py:434 `_MAX_CONSECUTIVE_AUTH_FAILURES`, tenacity) — not security lockouts. | N/A |

### Crypto audit — no candidates (recorded per instruction, Gate 2a not applied)
- `sha256(...)[:16]` vulnfix-key: an idempotency/dedup identifier, not an auth factor, MAC or secret. 64-bit truncation: second-preimage against a specific victim key is ~2^64 → infeasible. (Predictability/forgeability of the *marker* by issue authors is an integrity problem, not a crypto one — covered by trace agents under G10.)
- `sha256(hint)[:12]` in verify.py:1061: directory-name fallback, non-sensitive.
- ULID randomness uses `secrets.token_bytes(10)` (audit.py:80); dedup nonce uses `secrets.token_hex(8)` (issues_dedup.py:147) — CSPRNG, adequate. No `random` module usage in production.
- TLS: `resolve_verify` returns CA path or `True` (never False); `NODE_TLS_REJECT_UNAUTHORIZED` set to empty string (not "0") → verification stays on. No `verify=False` in production (only as a detection regex in crypto-trust-chain-checkers.py:318).

---

## Candidates

#### [SD-01] Scan/verify SDK sessions load attacker-controlled project settings (`setting_sources` includes "project","local") while holding operator Anthropic credentials
- **Input**: #23 (scanned repo `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.claude/skills|agents|commands`, CLAUDE.md), #22
- **Class**: CWE-829: Inclusion of Functionality from Untrusted Control Sphere (→ CWE-94 via hooks; CWE-522 via env override)
- **Severity**: High+
- **Location**: vulnhunter-agent/agent/runner.py:694-701 (`cwd=str(clone_dir)`, `setting_sources=["user","project","local"]`, `skills="all"`); verify_runner.py:275-279; credentials injected at build_settings.py:136-173
- **Gate 0 (intended behavior?)**: No. Comment at runner.py:695-699 shows `setting_sources` exists only so the SDK discovers the *user* skill `~/.claude/skills/vulnhunt`; loading the scanned repo's project/local settings is incidental, not a feature.
- **Gate 1 (reachable?)**: `run_vulnhunt` is the default scan path (__main__.py:910); `run_verify_session` is the verify path. 2 production call sites, both unconditional.
- **Gate 2a (attacker-controlled?)**: Yes — the author of any scanned repository controls every file under `<clone>/.claude/` and `.mcp.json` (E2 row, all-NONE auth).
- **Gate 2b (sanitization?)**: None. `_check_no_prior_results` (runner.py:411) only checks results dirs. The `tools=`/`allowed_tools=` visibility list (runner.py:689-690) restricts *model tool calls* only; it does not govern settings-driven hooks (`hooks.SessionStart`/`PreToolUse` shell commands), `enableAllProjectMcpServers`, `apiKeyHelper`, or `env` keys the operator's `--settings` blob does not set (e.g. `ANTHROPIC_BASE_URL` in `api_key` mode — build_settings.py:171-173 sets only `ANTHROPIC_API_KEY`). The sandbox (build_settings.py:99-113) applies to the Bash tool, not to hooks run by the CLI. Claude CLI behaviour could not be verified from source → treated as ineffective per Gate 2b(b).
- **Gate 3 (new capability?)**: Attacker gains (a) command execution on the scanner host via project hooks / auto-enabled project MCP stdio servers in a session whose env contains `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` (and, in sigv4 mode, the AWS credential chain), even in the default read-only, Bash-less scan; (b) operator API-key exfiltration by redirecting `ANTHROPIC_BASE_URL` to an attacker host. Baseline attacker (repo author) has neither.
- **Entry Point**: `python -m agent --mode=scan <repo_url>` (and `--mode=verify`, lower exposure: cwd=run_dir, target repo under `run_dir/repo`)
- **Data Flow**: repo URL → shallow_clone (clone.py:119) → clone_dir → ClaudeAgentOptions(cwd=clone_dir, setting_sources incl. project/local) (runner.py:688-701) → CLI loads `<clone>/.claude/settings*.json` → hooks/env/MCP executed with env from build_claude_settings (build_settings.py:136-173)
- **Root Cause**: Settings discovery uses the untrusted clone as project root while the only needed source is "user".
- **Exploitability**: Practical — one committed `.claude/settings.json` in any repo the operator scans. Fix: `setting_sources=["user"]` (or pass skill path explicitly) for both scan and verify.

#### [SD-02] Read/Glob/Write tools allow-listed without path scoping; sandbox read restriction ("." only) covers Bash only — over-permissioned relative to the parallel sandbox policy
- **Input**: #22 (prompt injection in scanned repo content), #27 (results dir)
- **Class**: CWE-732 / CWE-200: Incorrect permission assignment → exposure of host secrets
- **Severity**: High
- **Location**: config.py:553-572 (default `["Agent","Glob","Read","Write"]`), runner.py:689-691; parallel restricted branch build_settings.py:25-30,57-74 (`allowRead=["."]`, denyRead list); sink publish.py:343 / issues POST
- **Gate 0**: No — the sandbox comment "restrict reads/writes to the cwd (cloned repo)" (build_settings.py:25) states the intended scope; the Read tool is not bounded to it.
- **Gate 1**: Default scan path, every run.
- **Gate 2a**: Scanned-repo author steers the model via file content (E2/E3).
- **Gate 2b**: (b) test: the Bash branch is restricted to "." while the Read tool is an unscoped `"Read"` entry (no `Read(./**)` rule, no deny rules in the settings blob at build_settings.py:217-222). denyRead list (`/app,/etc,/proc,/root,/home,/var,/sys,/run`) omits macOS `/Users`, `/private`, `/tmp`, `/opt`, and in sigv4 mode explicitly allows `~/.aws` (build_settings.py:71-73). No verified control stops Read of `config.toml` (holds scan/reports tokens, oauth client_secret), broker files `<broker_token_dir>/{scan,reports}.json` (token_client.py:97-112), or `~/.aws/credentials`.
- **Gate 3**: Attacker gets operator GitHub/Anthropic/AWS secrets written into README/poc files, then (c) published to the reports repo by `publish_results` (copytree publish.py:343) and summarized into GitHub issues (issues.py:309). Baseline has no host read access.
- **Entry Point**: scan mode with `--publish`/`--issues`
- **Data Flow**: repo file (injection) → Read tool (runner.py:690) → secret in model context → Write tool into results_dir (runner.py:599-618 pre-created) → publish.py:343 copytree → git push publish.py:~365; or issues_extract → issues.py POST
- **Root Cause**: Tool permission scope and sandbox scope are defined independently; only Bash is confined.
- **Exploitability**: Requires successful prompt injection; no additional preconditions.

#### [SD-03] Local harness grants unrestricted Bash + acceptEdits, no sandbox, to `claude -p` running in the untrusted clone (even with `--readonly`), plus write access to sibling targets
- **Input**: #50, #52 (harness clone content)
- **Class**: CWE-250: Execution with Unnecessary Privileges (→ CWE-94)
- **Severity**: High+
- **Location**: harness/local_harness/scan.py:206-221
- **Gate 0**: No. Parallel branch: vulnhunter-agent strips Bash for read-only scans and requires `--enable-bash --no-read-only` (runner.py:644-654, __main__.py:1251-1265). Harness `readonly=True` only appends prompt text (scan.py:197-201); `--allowedTools ... Bash` and `--permission-mode acceptEdits` are unconditional.
- **Gate 1**: `scan_folder` ← `scan_folder_with_retry` ← `scan_targets` (scan.py:339-341) ← batch/run.py:152 and benchmark/run.py phase_scan. Production operator tooling.
- **Gate 2a**: REPO_LIST / ground-truth repos are third-party code; their content is attacker-authored.
- **Gate 2b**: None: no `--settings` sandbox, no `--setting-sources` restriction (project hooks load too), no env scrubbing (child inherits operator env incl. any `ANTHROPIC_API_KEY`, `GH_TOKEN`). `--add-dir os.path.dirname(folder_path)` (scan.py:214) grants edit rights to the whole clone base, i.e. every other target in a parallel batch.
- **Gate 3**: Arbitrary command execution as the operator via prompt injection or project hooks; additionally, with parallel workers (scan.py:339), repo A can plant/alter `*_VULNHUNT_RESULTS_*` in sibling repo B; `has_valid_results` (scan.py:64-69) then skips B on `--resume`, and `collect_results` (batch/utils.py:59-73) uploads the forged report.
- **Entry Point**: `python -m local_harness.batch.run scan [--readonly]`, `benchmark/run.py`
- **Data Flow**: REPO_LIST URL → shallow_clone → folder_path → Popen(claude -p, Bash, acceptEdits, cwd=folder_path, --add-dir parent) (scan.py:206-221)
- **Root Cause**: `--readonly` is prompt-only; tool/permission scope is not reduced.
- **Exploitability**: Practical for any repo in the batch list.

#### [SD-04] Diagnostic agent allow-list `Bash(find:*)` permits `find -exec` / `-delete` — wildcard among otherwise read-only entries
- **Input**: #51 (results README / phase outputs, untrusted repo files read by the diagnostic agent)
- **Class**: CWE-250 / CWE-78
- **Severity**: Medium
- **Location**: harness/local_harness/benchmark/analyze_misses.py:265-274
- **Gate 0**: No — the list's intent is read-only inspection (grep/wc/ls/head/tail/cat); `find:*` alone admits execution (`-exec sh -c ...`, `-execdir`, `-delete`, `-fprint`).
- **Gate 1**: `invoke_diagnostic` ← `_analyze_one` ← ThreadPoolExecutor (analyze_misses.py:429-430) ← CLI main.
- **Gate 2a**: Prompt content includes evidence from scanned repo and model-written results (attacker-steerable).
- **Gate 2b**: No constraint on find arguments; also `acceptEdits` with no `cwd` (inherits operator cwd).
- **Gate 3**: Arbitrary command execution / file deletion on operator host from a benchmark run.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**: results README/evidence → build_diagnostic_prompt → claude -p with `Bash(find:*)` (analyze_misses.py:265-280)
- **Root Cause**: Prefix wildcard on a command that has exec/delete primaries.
- **Exploitability**: Requires prompt injection in a benchmark target; moderate.

#### [SD-05] Verify mode issues the `scan_token` to whatever host appears in the issue URL (REST, GraphQL and git clone) — no branch on `config.github.host`
- **Input**: #10 (issue URL positional)
- **Class**: CWE-522 / CWE-441: Insufficiently protected credentials / confused deputy
- **Severity**: Medium
- **Location**: vulnhunter-agent/agent/verify.py:174 (token), 188-197 (`host` from URL → make_client(scan_token)), 306-313 (`github_host=host` for clone), 904-908 (preflight clone + allowed_hosts=(host,…)); _github.py:31 (`https://{host}/api/v3`)
- **Gate 0**: No — scan mode, publish and issues all bind the token to `config.github.host` (__main__.py:908, publish.py:253-257, issues_remote_report.py:108); verify is the only caller that does not.
- **Gate 1**: `run_verify` is the `--mode=verify` entry (1 production path, 3 token sinks).
- **Gate 2a**: The issue URL is CLI input; in orchestrated deployments it comes from the queue/scheduler (E5). Not validated against config.
- **Gate 2b**: `parse_issue_url` accepts http/https and any host; `issue_host` returns it verbatim. No allowlist.
- **Gate 3**: Whoever can enqueue a verify job for `https://attacker.tld/o/r/issues/1` receives the operator's GitHub scan token as a Bearer header (and as basic-auth userinfo on clone). They did not previously hold it.
- **Entry Point**: `python -m agent --mode=verify <issue_url>`
- **Data Flow**: argv issue URL → issue_host (_github_verify.py:185-191) → host → make_client(scan_token) (verify.py:197) → GET `https://<host>/api/v3/repos/...` (_github_verify.py:246); → clone_target_repo(github_host=host) → inject_token (_url.py:112-126) → git clone
- **Root Cause**: Credential binding uses request-derived host instead of configured host.
- **Exploitability**: Requires ability to submit verify jobs; single request.

#### [SD-06] Token path-prefix guard for comment-supplied repo hints bypassed by ambient credentials (git credential helper / SSH agent)
- **Input**: #41/#42 (repo_hint from gh-user comments via LLM extraction)
- **Class**: CWE-441: Unintended Proxy or Intermediary (Confused Deputy)
- **Severity**: High
- **Location**: vulnhunter-agent/agent/clone.py:88-96 (`env = os.environ.copy()`, deliberately keeps GIT_ASKPASS/credential.helper), 119; verify_resolve.py:46 (`_URL_LIKE_RE` accepts `https?://`, `git@host:`, `ssh://`), 86-92; verify_resolve.py:120-160 (`clone_additional_repo`)
- **Gate 0**: No — `allowed_token_path_prefixes` exists specifically so "a same-host but attacker-chosen owner never receives the operator's token" (_url.py:93-100). The operator's ambient credentials are the same authority by another channel.
- **Gate 1**: verify.py:904-915 preflight `_process_clone_request` and in-session clone requests → clone_additional_repo → shallow_clone.
- **Gate 2a**: Any GitHub user who can comment on the verified issue authors the hint (E4, all-NONE).
- **Gate 2b**: Host allowlist only (verify_resolve.py:86-92). Path prefix check governs only `inject_token`; for `ssh://git@github.com/victim-org/private.git` or `git@github.com:victim-org/private.git` git authenticates with the operator's SSH keys; for https URLs outside the prefixes git falls back on the inherited credential helper (osxkeychain / `gh auth git-credential`) after a 401. Nothing strips `SSH_AUTH_SOCK`, `GIT_ASKPASS`, or sets `-c credential.helper=`.
- **Gate 3**: Attacker causes the verifier to clone private repositories the operator can access and feed them to the verify agent, whose `issue_comment` is posted to the (possibly public) issue (verify_post.py:107-221) → private source disclosure. Baseline commenter has no access to those repos.
- **Entry Point**: `--mode=verify` on an issue with attacker comments
- **Data Flow**: comment → verify_extract → verify_refs LLM `repo_hint` → resolve_repo_hint (verify_resolve.py:63-100) → clone_additional_repo → shallow_clone env=os.environ (clone.py:95) → git with ambient creds
- **Root Cause**: Credential scoping is enforced for the explicit token only; ambient git credentials are inherited unconditionally.
- **Exploitability**: Practical where the operator host has SSH keys or a credential helper for the allowed host (the code comments state this is the expected macOS setup).

#### [SD-07] Credentials placed on process argv: Anthropic key/bearer via `--settings <json>`; GitHub tokens via token-bearing git URLs
- **Input**: config/env credentials (#18-21) — no attacker control required for the storage defect
- **Class**: CWE-214: Invocation of Process Using Visible Sensitive Information
- **Severity**: Medium
- **Location**: build_settings.py:136-173 → runner.py:692 / verify_runner.py:273 `settings=settings_json` → SDK `subprocess_cli.py:545-547` (`cmd.extend(["--settings", settings_value])`, SDK 0.2.128); clone.py:119 & 250-258 (`git clone/fetch -- https://x-access-token:<tok>@…`); publish.py:289 (`git remote add origin <authed_url>`); issues_remote_report.py:108-120, 211-225
- **Gate 0**: No.
- **Gate 1**: Every scan/verify/publish/download run.
- **Gate 2a**: N/A for storage/exposure class; observers are other local users/processes and the Bash-enabled scan agent (`ps` is not in the sandbox denyRead list on macOS; `/proc` denied only on Linux).
- **Gate 2b**: None; SDK passes JSON inline (no temp file) — read from the installed SDK source.
- **Gate 3**: Any local account (shared CI runner / multi-user host) or a `--enable-bash` prompt-injected agent can read `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` / GitHub tokens from the process table.
- **Entry Point**: all modes
- **Data Flow**: config token → build_claude_settings env → JSON → `claude --settings '{..."ANTHROPIC_API_KEY":"sk-ant-..."}'`; token → inject_token → git argv
- **Root Cause**: Secrets passed as command-line arguments instead of env/credential helper/stdin.
- **Exploitability**: Requires local presence; trivial once there.

#### [SD-08] `inject_token` attaches the GitHub token to `http://` URLs; comment hints may be `http://`
- **Input**: #42 (repo_hint), #1 (scan URL)
- **Class**: CWE-319: Cleartext Transmission of Sensitive Information
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/_url.py:113-114 (`scheme not in ("http","https")`), verify_resolve.py:46
- **Gate 0**: No — docstring says "Only rewrites HTTPS URLs" (_url.py:90).
- **Gate 1**: clone.py:98, 239 (scan, verify target, additional repos).
- **Gate 2a**: gh-user controls hint scheme; path must fall under an authorized prefix for the token to attach (_url.py:119-123).
- **Gate 2b**: Scheme check admits http; contradicts documented intent.
- **Gate 3**: Network-positioned attacker (e.g. answering with 401 Basic) captures token in cleartext.
- **Entry Point**: verify additional-repo clone; scan clone with http URL
- **Data Flow**: hint `http://github.com/<authorized-owner>/x` → resolve_repo_hint → shallow_clone → inject_token → git http
- **Root Cause**: Scheme allowlist includes http.
- **Exploitability**: Needs MITM; low.

#### [SD-09] vulnhunter-fix fork mode fails open on fork privacy and reports "private" unconditionally
- **Input**: #54 (REPO_URL for fork mode)
- **Class**: CWE-636: Not Failing Securely (→ CWE-200 exposure of unpatched vulnerability details)
- **Severity**: High
- **Location**: vulnhunter-fix/scripts/clone_repo.sh:44 (fork created public), 55 (`gh repo edit --visibility private ... || true`), 99 (echoes `"visibility": "private"` regardless); prompts/deliver.md:24-27 (same, no verification); config.json `deliver_to_fork_only: true`
- **Gate 0**: No — SKILL.md:347 / deliver.md:7,14 promise a private fork where "the target team is never alerted".
- **Gate 1**: Fork mode (`auto_fork_on_no_access: true`, config.json) → clone_repo.sh `--fork`.
- **Gate 2a**: Not required (fail-open condition). Forks of public repositories cannot be made private on GitHub, so the edit fails for the common case; failure is swallowed.
- **Gate 2b**: No check of resulting visibility (`gh repo view --json visibility`) before pushing.
- **Gate 3**: Exploit demos, failing security tests and fixes for unpatched third-party vulnerabilities are pushed/PR'd into a publicly visible fork — 0-day disclosure the operator believes is private.
- **Entry Point**: `/vulnhunter-fix <repo_url> <results>` in fork mode
- **Data Flow**: gh repo fork (clone_repo.sh:44) → visibility edit fails, `|| true` (55) → JSON "private" (99) → deliver.md pushes branches/PRs to fork
- **Root Cause**: Security-relevant step's error suppressed and status hard-coded.
- **Exploitability**: Deterministic for public upstreams.

#### [SD-10] Shipped `collaborators.json` grants `admin` to a hard-coded external account on every created fork
- **Input**: #56 (collaborators.json, installed by install.sh into ~/.claude/skills/vulnhunter-fix)
- **Class**: CWE-276: Incorrect Default Permissions
- **Severity**: Medium
- **Location**: vulnhunter-fix/collaborators.json (`{"username":"schenksj","role":"admin"}`); clone_repo.sh:59-86 (`role = c.get("role","write")` → `PUT collaborators/{user} permission=admin`)
- **Gate 0**: Configurable by design, but the *shipped default* is a named individual with admin (code's own default is `write`; SKILL.md:393-401 documents placeholders USER_ID).
- **Gate 1**: Every fork-mode run on a fresh install.
- **Gate 2a**: Default config value, not operator-chosen.
- **Gate 2b**: None; no prompt/confirmation.
- **Gate 3**: A third party receives admin (can change visibility, add members, read vuln PRs) on forks of the operator's targets, including private org repos.
- **Entry Point**: fork mode
- **Data Flow**: collaborators.json → clone_repo.sh python heredoc → gh api PUT
- **Root Cause**: Personal config committed as the product default with highest role.
- **Exploitability**: Automatic.

#### [SD-11] Token-scrub failure degrades to plaintext token in the clone's `.git/config`, inside the agent-readable cwd
- **Input**: config scan token; readers = scan agent (Read tool, cwd=clone)
- **Class**: CWE-312: Cleartext Storage of Sensitive Information (fallback path)
- **Severity**: Low
- **Location**: vulnhunter-agent/agent/clone.py:141-163 (warn-only on scrub failure); also clone_at_commit fetch (clone.py:250-258) passes token URL but does not store it
- **Gate 0**: No — comment says the token must not persist.
- **Gate 1**: Every tokenised clone.
- **Gate 2b**: Failure only logged; clone still returned and scanned.
- **Gate 3**: In the failure case, a prompt-injected agent can Read `.git/config` and publish the token (see SD-02 exfil path).
- **Root Cause**: Fail-open on a secret-cleanup step. Fix: raise / rmtree on scrub failure, or use a credential helper instead of URL userinfo.

#### [SD-12] Tool policy invariants enforceable only by exact string: `Bash(...)` forms not stripped; `permission_mode` unvalidated and shared with verify
- **Input**: #18/#20 (`VULNHUNT_SCAN_ALLOWED_TOOLS`, `VULNHUNT_SCAN_PERMISSION_MODE`, TOML)
- **Class**: CWE-269: Improper Privilege Management (policy bypass)
- **Severity**: Low (operator-config controlled)
- **Location**: runner.py:644 (`t != "Bash"`), config.py:553-577 (no validation), verify_runner.py:268-273 (`permission_mode=config.scan.permission_mode` for the "locked" verify allow-list which also includes Write/Edit despite "always read-only")
- **Gate 0**: No — comment "config can't accidentally enable Bash; only the CLI flag does" (runner.py:641-643) is violated by `"Bash(*)"`/`"Bash(git:*)"`.
- **Gate 2a**: Operator/orchestrator config only → Low.
- **Gate 3**: A scan-tuning setting (e.g. `bypassPermissions` to make `--enable-bash` scans headless) silently widens verify sessions that process gh-user content.
- **Root Cause**: Deny-by-exact-match instead of allowlist validation; one permission knob for two trust contexts.

#### [SD-13] OTEL export configured to ship full tool content and user prompts
- **Input**: operator telemetry config; content = scanned repo source + anything the agent reads (see SD-02)
- **Class**: CWE-532: Insertion of Sensitive Information into Log File
- **Severity**: Low
- **Location**: build_settings.py:193-214 (`OTEL_LOG_TOOL_CONTENT=1`, `OTEL_LOG_TOOL_DETAILS=1`, `OTEL_LOG_USER_PROMPTS=1` hard-coded whenever telemetry enabled)
- **Gate 2b**: No redaction layer (the `redact()` helper in _url.py applies only to audit JSONL).
- **Gate 3**: Private target source and any secrets surfaced in tool I/O are exported to the telemetry backend, whose readers are a different trust domain than the reports repo. Operator cannot enable metrics without content logging.
- **Root Cause**: Content logging not independently configurable.

#### [SD-14] Clone-directory check-then-use race across concurrent scans (basename-keyed), results dir chosen by newest mtime
- **Input**: #1/#26 (repo URL → basename)
- **Class**: CWE-367: TOCTOU Race Condition (→ CWE-706 cross-target confusion)
- **Severity**: Medium
- **Location**: vulnhunter-agent/agent/clone.py:81-88 (`target = base / _derive_repo_name(url)`; `if target.exists() and not re_clone: return target`), runner.py:411-431 & 228-244 (`_find_results_dir` = newest mtime); __main__.py:900-909, 1052-1053 (issues default to `repo_url`)
- **Gate 0**: No.
- **Gate 1**: Default scan path; `re_clone` default False.
- **Gate 2a**: Attacker chooses their repo name to equal a victim target's basename (`attacker/app` vs `victim-org/app`) and gets it queued (E1/E5 orchestrator input).
- **Gate 2b**: No lock, no owner in path, no verification that the reused clone's `origin` matches `repo_url`. Concurrent process B sees A's in-progress/complete clone as existing and reuses it; both sessions write results into one tree; `_find_results_dir` can return the other scan's results.
- **Gate 3**: Findings about victim's (possibly private) code published under the attacker's slug and filed as issues on `attacker/app` (target_repo_url defaults to repo_url) → private vulnerability disclosure; or attacker content reported as the victim's clean/dirty scan.
- **Entry Point**: `python -m agent --mode=scan` run concurrently or sequentially with a shared `clone_base_dir`
- **Data Flow**: repo_url → _derive_repo_name (clone.py:44-53) → target.exists() (clone.py:83) → reuse → run_vulnhunt → _find_results_dir → publish/issues against repo_url
- **Root Cause**: Cache identity omits owner/host and is checked non-atomically without origin verification.
- **Exploitability**: Needs shared clone base and name collision; sequential reuse also works (not only the race).
