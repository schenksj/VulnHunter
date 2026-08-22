# SG-1 INJ Trace Results

## Input #1: CLI argument (repo URL) - `args.targets[0]` at agent/__main__.py:109-115

### CANDIDATE (input #1, vulnhunter-agent/agent/clone.py:44-53, CWE-22 Path Traversal)
- **Gate 0 (intended behavior?)**: NO — The application derives a repo directory name from the URL; allowing `..` to escape the clone base directory is not a designed feature.
- **Gate 1 (reachable?)**: YES — `shallow_clone()` called from `_run_scan_flow()` (agent/__main__.py:902) on every scan; production entry point.
- **Gate 2a (attacker-controlled?)**: YES — Repo URL is direct CLI input; threat model confirms attacker controls input #1.
- **Gate 2b (sanitization?)**: NO — `_derive_repo_name()` uses `re.sub(r"[^A-Za-z0-9._-]", "_", last)` which explicitly ALLOWS `.` and `-`; `..` passes through unchanged. No other sanitization before `target = base / _derive_repo_name(repo_url)` (clone.py:81).
- **Gate 3 (new capability?)**: YES — Attacker crafts `https://github.com/attacker/..` → `_derive_repo_name` returns `..` → `target = base / ".."` escapes clone base → arbitrary directory write within user permissions. Can overwrite sensitive files, plant code for RCE.
- **Entry Point**: `--mode=scan <repo-url>` (agent/__main__.py:1219-1315)
- **Data Flow**: `args.targets[0]` (agent/__main__.py:797) → `shallow_clone(repo_url, ...)` (agent/__main__.py:902) → `_derive_repo_name(repo_url)` (clone.py:81) → `target = base / name` (clone.py:81) → `git clone ... target` (clone.py:118-119)
- **Root Cause**: `_derive_repo_name()` regex `[^A-Za-z0-9._-]` permits `.` allowing `..` directory traversal sequence to pass unsanitized into filesystem path.
- **Exploitability**: Practical — single CLI argument, no auth required, immediate filesystem impact.
- **Severity**: High

### CANDIDATE (input #1, vulnhunter-agent/agent/_github.py:35-56, CWE-22 Path Traversal)
- **Gate 0 (intended behavior?)**: NO — `parse_owner_repo()` extracts owner/repo for publish path construction; `..` as owner/repo is not a designed feature.
- **Gate 1 (reachable?)**: YES — `publish_results()` called from `_run_scan_flow()` (agent/__main__.py:940) when `publish.enabled=true` or `--publish`; production reachable.
- **Gate 2a (attacker-controlled?)**: YES — Source repo URL is attacker-controlled CLI input #1.
- **Gate 2b (sanitization?)**: NO — `parse_owner_repo()` splits path by `/` and takes first two non-empty segments; `https://github.com/../../../etc/passwd` yields `('..', '..')`. No `..` filtering.
- **Gate 3 (new capability?)**: YES — Attacker controls `source_owner`/`source_name` → `target = dest_clone / source_owner / source_name / ...` (publish.py:331-338) escapes temp directory → arbitrary file write in `workdir` parent directories during publish.
- **Entry Point**: `--mode=scan <repo-url> --publish` (agent/__main__.py:1219-1315)
- **Data Flow**: `args.targets[0]` (agent/__main__.py:797) → `publish_results(source_repo_url=repo_url, ...)` (agent/__main__.py:940) → `_parse_owner_repo(source_repo_url)` (publish.py:242) → `parse_owner_repo()` (_github.py:35-56) → `target = dest_clone / source_owner / ...` (publish.py:331-338) → `shutil.copytree(results_dir, target)` (publish.py:343)
- **Root Cause**: `parse_owner_repo()` does not validate path segments against directory traversal sequences (`..`).
- **Exploitability**: Requires `--publish` enabled; practical when enabled.
- **Severity**: High

### NO-MATCH (input #1)
- Input #1 does not reach SQL injection, command injection (argv protected by `--` separator and `_reject_option_like`), XSS, XXE, LDAP, code eval/SSTI, file upload, or API query language sinks in this codebase.

---

## Input #3: CLI argument (config path) - `args.config` at agent/__main__.py:117-121

### NO-MATCH (input #3)
- Config path is used only to locate/load TOML file via `tomllib.load()` (config.py:402) — safe deserialization. The path itself does not reach INJ-class sinks. Config *values* (input #7) are traced separately.

---

## Input #4: CLI argument (model override) - `args.model` at agent/__main__.py:122-126

### NO-MATCH (input #4)
- Model string flows to `_model_tag()` (runner.py:102-129) for tag derivation via regex, then to `ClaudeAgentOptions(model=...)` (runner.py:693) — no INJ-class sinks reached.

---

## Input #5: CLI argument (clone dir) - `args.clone_dir` at agent/__main__.py:131-135

### CANDIDATE (input #5, vulnhunter-agent/agent/clone.py:44-53, CWE-22 Path Traversal)
- **Gate 0 (intended behavior?)**: NO — Clone base directory is operator configuration; combining it with a repo-name-derived `..` to escape the base is not a designed feature.
- **Gate 1 (reachable?)**: YES — `shallow_clone()` uses `args.clone_dir or config.scan.clone_base_dir` (agent/__main__.py:901) as `clone_base_dir`.
- **Gate 2a (attacker-controlled?)**: YES — `--clone-dir` is direct CLI input; threat model confirms attacker controls input #5.
- **Gate 2b (sanitization?)**: NO — Same `_derive_repo_name()` flaw as Input #1. `base = Path(clone_base_dir).expanduser().resolve()` (clone.py:79) resolves the base, but `target = base / ".."` still escapes it.
- **Gate 3 (new capability?)**: YES — Attacker specifies `--clone-dir /safe/path` and repo URL `https://github.com/attacker/..` → clone writes to `/safe/path/..` (parent of intended base).
- **Entry Point**: `--mode=scan <repo-url> --clone-dir <path>` (agent/__main__.py:1219-1315)
- **Data Flow**: `args.clone_dir` (agent/__main__.py:901) → `shallow_clone(clone_base_dir=..., repo_url=...)` → `_derive_repo_name(repo_url)` → `target = base / name` → `git clone ... target`
- **Root Cause**: `_derive_repo_name()` permits `..`; `Path.resolve()` on base does not prevent `base / ".."` traversal.
- **Exploitability**: Practical — two CLI arguments, no auth required.
- **Severity**: High

---

## Input #7: Config file (TOML) values at config.py:312-335

### CANDIDATE (input #7, vulnhunter-agent/agent/auth.py:82-92, CWE-918 SSRF)
- **Gate 0 (intended behavior?)**: NO — OAuth token refresh contacts a configured endpoint; pointing it at internal metadata services (e.g., `http://169.254.169.254/...`) is not a designed feature.
- **Gate 1 (reachable?)**: CONDITIONAL — Only when `anthropic.auth_mode = "bedrock_oauth"` (config.py:412-421). If configured, `OAuthTokenManager._refresh()` is called on token expiry.
- **Gate 2a (attacker-controlled?)**: YES — Threat model confirms attacker controls input #7 (config values). `oauth.token_endpoint` loaded from TOML/env (config.py:444-446).
- **Gate 2b (sanitization?)**: NO — `token_endpoint` used directly in `httpx.Client.post(self._oauth.token_endpoint, ...)` (auth.py:83-84). No host allowlist, no SSRF protection.
- **Gate 3 (new capability?)**: YES — Attacker sets `token_endpoint = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"` → agent sends credentials request to AWS IMDS → steals instance role credentials. Full SSRF with cloud metadata access.
- **Entry Point**: `--mode=scan` with `anthropic.auth_mode = "bedrock_oauth"` in config (agent/__main__.py:1219-1315)
- **Data Flow**: `config.oauth.token_endpoint` (config.py:444-446) → `OAuthTokenManager(config.oauth, ...)` (auth.py:62) → `_refresh()` (auth.py:80-113) → `httpx.Client.post(token_endpoint, ...)` (auth.py:83-84)
- **Root Cause**: No validation of `oauth.token_endpoint` against an allowlist; internal/cloud metadata IPs not blocked.
- **Exploitability**: Requires `bedrock_oauth` mode; practical when enabled.
- **Severity**: High+

### CANDIDATE (input #7, vulnhunter-agent/agent/publish.py:84-91, CWE-918 SSRF)
- **Gate 0 (intended behavior?)**: NO — Publish stage contacts GitHub API; redirecting it to internal hosts is not a designed feature.
- **Gate 1 (reachable?)**: CONDITIONAL — Only when `publish.enabled=true` (config or `--publish`).
- **Gate 2a (attacker-controlled?)**: YES — `config.github.host` and `publish.destination_repo` from config (input #7).
- **Gate 2b (sanitization?)**: NO — `_validate_token_compatibility()` (publish.py:188-211) only checks that destination host *matches* `config.github.host`; if attacker controls both, they match. No allowlist of permitted hosts.
- **Gate 3 (new capability?)**: YES — Attacker sets `github.host = "internal-service.corp"` and `publish.destination_repo = "https://internal-service.corp/owner/repo"` → `ensure_destination_repo()` makes authenticated requests to internal host → SSRF with operator's GitHub token.
- **Entry Point**: `--mode=scan --publish` with malicious config (agent/__main__.py:1219-1315)
- **Data Flow**: `config.github.host` + `publish.destination_repo` (config.py:580-587, 590-614) → `ensure_destination_repo(publish, config)` (publish.py:246) → `api_base(config.github.host)` (_github.py:24-32) → `httpx.Client.get(f"{api}/repos/{owner}/{name}")` (publish.py:91)
- **Root Cause**: Host validation only enforces consistency between two attacker-controlled values, not safety.
- **Exploitability**: Requires `--publish`; practical when enabled.
- **Severity**: High

### CANDIDATE (input #7, vulnhunter-agent/agent/__main__.py:576-577, CWE-918 SSRF)
- **Gate 0 (intended behavior?)**: NO — Preflight token check validates tokens against GitHub; contacting arbitrary hosts is not a designed feature.
- **Gate 1 (reachable?)**: YES — `_preflight_standalone_tokens()` called from `_run_scan_flow()` (agent/__main__.py:809-811) when not in broker mode; default production path.
- **Gate 2a (attacker-controlled?)**: YES — `config.github.host` from config (input #7).
- **Gate 2b (sanitization?)**: NO — `api = api_base(config.github.host)` (_github.py:24-32) → `httpx.Client.get(f"{api}/installation/repositories")` (agent/__main__.py:577). No host allowlist.
- **Gate 3 (new capability?)**: YES — Attacker sets `github.host = "internal-service.corp"` → preflight sends token to internal host → token leakage + SSRF.
- **Entry Point**: `--mode=scan` (default, non-broker mode) (agent/__main__.py:1219-1315)
- **Data Flow**: `config.github.host` (config.py:580-581) → `api_base(config.github.host)` (agent/__main__.py:557) → `httpx.Client.get(...)` (agent/__main__.py:576-577)
- **Root Cause**: `github.host` used directly in HTTP requests without allowlist validation.
- **Exploitability**: Practical — runs on every scan in standalone mode.
- **Severity**: High

### CANDIDATE (input #7, vulnhunter-agent/agent/audit.py:327-347, CWE-22 Path Traversal)
- **Gate 0 (intended behavior?)**: NO — Audit logs write to configured paths; path traversal to overwrite `/etc/passwd` is not a designed feature.
- **Gate 1 (reachable?)**: YES — `writer_from_config()` called from `_amain()` (agent/__main__.py:781) and `_amain_verify()` (agent/__main__.py:1113); audit enabled by default.
- **Gate 2a (attacker-controlled?)**: YES — `audit.events_path` and `audit.findings_path` from config (input #7) (config.py:811-825).
- **Gate 2b (sanitization?)**: NO — `AuditPaths.from_config()` uses `Path(...).expanduser().resolve()` (audit.py:178-179). `.resolve()` normalizes `..` but does NOT restrict to a safe directory; `../../../etc/passwd` resolves to `/etc/passwd`.
- **Gate 3 (new capability?)**: YES — Attacker sets `events_path = "../../../etc/passwd"` → audit writer opens `/etc/passwd` for append → corrupts system files, potential DoS or privilege escalation via log injection.
- **Entry Point**: `--mode=scan` or `--mode=verify` (agent/__main__.py:1219-1315)
- **Data Flow**: `config.audit.events_path` (config.py:811-812) → `AuditPaths.from_config()` (audit.py:176-180) → `_open_append(path)` (audit.py:327-347) → `os.open(path, O_WRONLY|O_APPEND|O_CREAT, 0o600)` (audit.py:339)
- **Root Cause**: `Path.resolve()` normalizes but does not confine paths to a configured safe directory.
- **Exploitability**: Practical — audit runs by default on every invocation.
- **Severity**: High

### CANDIDATE (input #7, vulnhunter-agent/agent/publish.py:298-299, 370-373, CWE-88 Argument Injection)
- **Gate 0 (intended behavior?)**: NO — Branch name is a Git refspec; option-like branch names (e.g., `--upload-pack=cmd`) are not a designed feature.
- **Gate 1 (reachable?)**: CONDITIONAL — Only when `publish.enabled=true`.
- **Gate 2a (attacker-controlled?)**: YES — `publish.branch` from config (input #7) (config.py:597).
- **Gate 2b (sanitization?)**: NO — `publish.branch` used directly in `git fetch origin {branch}` (publish.py:299) and `git push origin HEAD:{branch}` (publish.py:373) WITHOUT `--` end-of-options separator. A branch name starting with `-` is interpreted as a git option.
- **Gate 3 (new capability?)**: YES — Attacker sets `branch = "--upload-pack=/tmp/malicious.sh"` → `git fetch`/`git push` executes attacker-controlled command via git's `--upload-pack` option → RCE.
- **Entry Point**: `--mode=scan --publish` with malicious config (agent/__main__.py:1219-1315)
- **Data Flow**: `config.publish.branch` (config.py:597) → `publish_results(publish, ...)` (agent/__main__.py:940) → `subprocess.run([_GIT_EXECUTABLE, "fetch", "--depth=1", "origin", publish.branch])` (publish.py:298-299) AND `push_cmd += ["origin", f"HEAD:{publish.branch}"]` (publish.py:370-373)
- **Root Cause**: Git refspec arguments passed without `--` separator; no validation that branch name doesn't start with `-`.
- **Exploitability**: Requires `--publish`; practical when enabled. Git `--upload-pack` allows arbitrary command execution.
- **Severity**: High+

---

## CROSS-CLASS Findings (flagged for NAV group)

### CROSS-CLASS (input #1, vulnhunter-agent/agent/clone.py:98-103, suspected class: NAV, CWE-441 Confused Deputy)
- `inject_token()` attaches operator's GitHub token to any repo URL matching `github.host` when `allowed_path_prefixes=None` (default for target repo). Attacker controls repo URL (input #1) → can specify any same-host repo (e.g., `github.com/victim/private-repo`) → operator's token injected → confused deputy: agent clones attacker-chosen repo with operator's credentials. NAV gate: Resource ID Gate (CWE-639) — repo URL acts as resource identifier without ownership check.

### CROSS-CLASS (input #7, vulnhunter-agent/agent/config.py:580-587, suspected class: NAV, CWE-915 CWE-639)
- `github.scan_token` and `github.reports_token` from config (input #7) used without scope validation. Tokens injected based on host match only (CWE-441). No per-repo authorization. NAV gates: Request Body Gate (CWE-915) for config-as-input, Resource ID Gate (CWE-639) for repo URLs used as resource identifiers.

---

## SAFE Dispositions (for INJ-class sinks only)

### SAFE (input #1, reason: command injection prevented by argv list + `--` separator + `_reject_option_like`)
- `shallow_clone()` uses `subprocess.run([_GIT_EXECUTABLE, "clone", "--progress", "--depth", "1", "--", effective_url, str(target)])` (clone.py:118-119). `_GIT_EXECUTABLE` resolved at module load via `shutil.which("git")` (clone.py:23). `--` end-of-options separator prevents option injection. `_reject_option_like(effective_url, "clone URL")` (clone.py:109) rejects leading `-`. No shell=True.

### SAFE (input #1, reason: command injection prevented by static argv)
- `clone_at_commit()` uses static argv with `--` separator and validated commit SHA (hex-only regex `^[0-9a-f]{7,40}$`, clone.py:28).
- `_run_git()` in runner.py uses static argv: `["rev-parse", "--abbrev-ref", "HEAD"]`, `["remote", "get-url", "origin"]`, `["rev-parse", "HEAD"]` (runner.py:289-290, 297, 380).
- `_short_sha()` in __main__.py uses static argv (agent/__main__.py:412-418).
- `publish.py:_run()` uses static argv constructed by callers; `authed_url` validated as HTTPS URL.

### SAFE (input #1, reason: no SQL/XML/LDAP/code-eval sinks reached)
- No SQL databases, XML parsers, LDAP clients, or code evaluation (`eval`/`exec`/`vm.runInNewContext`) in traced code paths.

### SAFE (input #3, reason: TOML deserialization safe)
- `tomllib.load()` (config.py:402) — standard library, no code execution.

### SAFE (input #4, reason: model string only used for tag derivation and SDK option)
- `_model_tag()` uses regex extraction (runner.py:102-129); passed to `ClaudeAgentOptions(model=...)` (runner.py:693) — no injection sink.

### SAFE (input #5, reason: clone base dir resolved but combined with unsafe repo name)
- `Path(clone_base_dir).expanduser().resolve()` (clone.py:79) resolves base safely, but `target = base / _derive_repo_name(repo_url)` re-introduces traversal via repo name (see CANDIDATE above).

### SAFE (input #7, reason: most config values used in type-safe contexts)
- `scan.clone_timeout_seconds`, `scan.async_agent_stall_timeout_ms` — integers used as timeouts.
- `github.scan_token`/`reports_token` — strings used in URL basic-auth (validated by `inject_token` host match).
- `scan.allowed_tools` — list of strings passed to SDK allow-list.
- `scan.no_proxy` — string used as environment variable.
- `verify.repo_aliases` / `allowed_clone_hosts` — validated in verify mode (separate partition).
- `audit.app_id`/`actor` — strings in JSONL output (redacted by `_redact`).

---

## Summary

| Input | Disposition | Vulnerability Class | Sink Location |
|-------|-------------|---------------------|---------------|
| #1 | CANDIDATE | CWE-22 Path Traversal | clone.py:44-53 (`_derive_repo_name`) |
| #1 | CANDIDATE | CWE-22 Path Traversal | _github.py:35-56 (`parse_owner_repo`) |
| #3 | NO-MATCH | — | — |
| #4 | NO-MATCH | — | — |
| #5 | CANDIDATE | CWE-22 Path Traversal | clone.py:44-53 (`_derive_repo_name`) |
| #7 | CANDIDATE | CWE-918 SSRF | auth.py:82-92 (`OAuthTokenManager._refresh`) |
| #7 | CANDIDATE | CWE-918 SSRF | publish.py:84-91 (`ensure_destination_repo`) |
| #7 | CANDIDATE | CWE-918 SSRF | __main__.py:576-577 (`_preflight_standalone_tokens`) |
| #7 | CANDIDATE | CWE-22 Path Traversal | audit.py:327-347 (`_open_append`) |
| #7 | CANDIDATE | CWE-88 Argument Injection | publish.py:298-299, 370-373 (`git fetch`/`push` branch) |
| #1 | CROSS-CLASS(NAV) | CWE-441 Confused Deputy | clone.py:98-103 (`inject_token`) |
| #7 | CROSS-CLASS(NAV) | CWE-915/639 AuthZ Gaps | config.py:580-587 (token scope) |

**Total INJ Candidates: 7** (3 Path Traversal, 3 SSRF, 1 Argument Injection)
**Cross-class flags for NAV: 2**