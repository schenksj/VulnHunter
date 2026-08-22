# Phase 1: Reconnaissance - Attack Surface Report

**Languages**: Python (primary), Go (test fixture only)

**Frameworks**: 
- Claude Agent SDK (v0.2.121) - for driving /vulnhunt skill
- httpx (v0.28.1) - HTTP client for GitHub API and Anthropic API
- argparse - CLI argument parsing
- asyncio - async orchestration
- tenacity - retry logic
- pydantic (v2.13.4) - config validation
- tomllib - TOML config parsing

**Input Inventory**: 12 inputs across 4 entry points

## Input Inventory Table

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI argument (repo URL) | agent/__main__.py:109-115 | `args.targets[0]` | `--mode=scan` | unauthenticated (local CLI) |
| 2 | CLI argument (issue URLs) | agent/__main__.py:109-115 | `args.targets` | `--mode=verify` | unauthenticated (local CLI) |
| 3 | CLI argument (config path) | agent/__main__.py:117-121 | `args.config` | both modes | unauthenticated (local CLI) |
| 4 | CLI argument (model override) | agent/__main__.py:122-126 | `args.model` | both modes | unauthenticated (local CLI) |
| 5 | CLI argument (clone dir) | agent/__main__.py:131-135 | `args.clone_dir` | scan mode | unauthenticated (local CLI) |
| 6 | CLI argument (GitHub tokens via env) | config.py:424-426, 580-586 | `ANTHROPIC_API_KEY`, `VULNHUNT_GITHUB_SCAN_TOKEN`, `VULNHUNT_GITHUB_REPORTS_TOKEN` | both modes | privileged (secrets) |
| 7 | Config file (TOML) | config.py:312-335 | `config.toml` values | both modes | internal (file-based) |
| 8 | GitHub API response (repo data) | clone.py:98-103, _url.py:80-126 | `effective_url` with injected token | clone stage | internal (API response) |
| 9 | GitHub API response (issue data) | issues_fetch.py, issues_remote_report.py | API response bodies | issues stage | internal (API response) |
| 10 | Anthropic API response | _llm.py, runner.py | SDK message stream | scan/verify | internal (API response) |
| 11 | File system (cloned repo) | runner.py:897-919, clone.py | `clone_dir` contents | scan stage | internal (local FS) |
| 12 | File system (results dir) | runner.py:228-244, 618 | `results_dir` contents | all stages | internal (local FS) |

## Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=scan` (CLI) | NONE (local CLI) | NONE (local user) | NONE (local FS access) |
| `--mode=verify` (CLI) | NONE (local CLI) | NONE (local user) | NONE (local FS access) |
| GitHub API calls | NONE (token in URL) | `inject_token()` at _url.py:80-126 | Path prefix allowlist at _url.py:63-77 |
| Anthropic API calls | `make_token_manager()` at auth.py:116-126 | OAuth client_credentials or API key | NONE |

- **Attacker profile (per row):**
  - CLI entry points: Any local user with CLI access (unauthenticated local)
  - GitHub API: Any party with valid token (token bearer); confused deputy possible if token injected into attacker-chosen repo on same host
  - Anthropic API: Any party with valid API key or OAuth credentials
  - File system: Any process with local FS access to clone/results dirs

- **Attacker controls:** Inputs #1-5 (CLI args), #6 (env vars if attacker controls environment), #7 (config file if writable)
- **Attacker does NOT control:** Inputs #8-12 (API responses, local FS state created by agent)
- **Existing attacker capabilities (per row):**
  - CLI: Can specify any repo URL, any config path, any model override
  - GitHub API: Can clone any repo the token has access to; can post issues to target repo
  - Anthropic API: Can invoke /vulnhunt skill with arbitrary prompts
  - File system: Can read/write clone and results directories

## Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI → Internal | agent/__main__.py:1219-1315 | User-provided args | argparse validation, `_validate_modes()` at __main__.py:454-497 |
| Config → Internal | config.py:392-872 | TOML file + env vars | `_resolve()` with type coercion, required field checks |
| GitHub URL → Token injection | _url.py:80-126 | Repo URL + token | Host match, no existing auth, path prefix allowlist |
| GitHub API → Internal | clone.py:98-103, issues_fetch.py | API responses | HTTP status checks, JSON parsing |
| Anthropic SDK → Internal | runner.py:1014-1192 | SDK message stream | Message type discrimination, error classification |
| Local FS → Internal | runner.py:228-244, clone.py | Cloned repo, results dir | Path existence, mtime sorting, dir naming pattern |

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| `_url.py` | URL token injection & redaction | agent/_url.py |
| `auth.py` | Token management (API key / OAuth) | agent/auth.py |
| `config.py` | Configuration loading & validation | agent/config.py |
| `clone.py` | Git shallow clone operations | agent/clone.py |
| `runner.py` | SDK session orchestration | agent/runner.py |
| `_stream_events.py` | SDK event logging | agent/_stream_events.py |
| `_transient.py` | Transient error classification | agent/_transient.py |
| `audit.py` / `audit_extract.py` | Audit event emission | agent/audit.py, agent/audit_extract.py |
| `token_client.py` | GitHub token broker | agent/token_client.py |
| `repo_properties.py` | GitHub custom properties | agent/repo_properties.py |

## Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Markers |
|---|---|---|---|---|---|
| SG-1 | #1, #3, #4, #5, #7 | `--mode=scan` | agent/__main__.py, agent/runner.py, agent/clone.py | _url.py, auth.py, config.py, audit.py | PRODUCTION |
| SG-2 | #2, #3, #4, #7 | `--mode=verify` | agent/__main__.py, agent/verify.py, agent/verify_runner.py | _url.py, auth.py, config.py, audit.py | PRODUCTION |
| SG-3 | #6, #8 | GitHub API (clone) | agent/clone.py, agent/_url.py | auth.py, config.py | PRODUCTION |
| SG-4 | #9 | GitHub API (issues) | agent/issues_fetch.py, agent/issues_remote_report.py | auth.py, config.py, _url.py | PRODUCTION |
| SG-5 | #10 | Anthropic SDK | agent/runner.py, agent/_stream_events.py | auth.py, config.py | PRODUCTION |
| SG-6 | #11, #12 | Local FS (clone/results) | agent/runner.py, agent/clone.py | config.py | PRODUCTION |

## Production Reachability Annotation

All partitions are **PRODUCTION** - no dev-only gates found in the codebase. The CLI is the primary production entry point.

## Authorization & Classification Gate Audit

No `.contains()`, `includes()`, `indexOf()`, `has()` patterns found in authorization helpers. The codebase uses explicit path prefix matching in `_url.py:_path_is_authorized()` (line 63-77) which is a proper prefix match, not substring.

## Authentication Path Enumeration

Two authentication modes for Anthropic:
1. **API Key** (`auth_mode=api_key`): Direct API key from config/env - no cryptographic verification beyond API acceptance
2. **Bedrock OAuth** (`auth_mode=bedrock_oauth`): Client credentials flow against token endpoint - token cryptographically verified by Bedrock proxy

GitHub authentication:
- **scan_token**: Used for cloning target repo + posting issues
- **reports_token**: Used for publishing results + downloading prior reports
- **broker_token_dir**: File-based token broker (external process writes tokens)

Token injection is scoped by host and path prefix (`_url.py:80-126`) - confused deputy guard.

## Build-Time Code Swapping Detection

No build-time code swapping detected. No Makefile, build scripts, or parallel directory structures (prod-impl/mock-impl) found. The codebase is pure Python with direct source execution.

## Sink Inventory (Pre-Pass)

### Command Injection (subprocess)
- `clone.py:118-123` - `subprocess.run([_GIT_EXECUTABLE, "clone", ...])` - **Guarded**: `_GIT_EXECUTABLE` resolved at module load via `shutil.which()`, `--` end-of-options separator, `_reject_option_like()` validates URL
- `clone.py:250-265` - `subprocess.run([_GIT_EXECUTABLE, "fetch", ...])` - **Guarded**: Same protections
- `clone.py:275-282` - `subprocess.run([_GIT_EXECUTABLE, "checkout", ...])` - **Guarded**: Commit SHA validated via regex `^[0-9a-f]{7,40}$`
- `runner.py:375-381` - `subprocess.run([_GIT_EXECUTABLE, "rev-parse", ...])` - **Guarded**: Static argv
- `runner.py:412-418` - `subprocess.run([_GIT_EXECUTABLE, "remote", "get-url", ...])` - **Guarded**: Static argv
- `__main__.py:412-418` - `subprocess.run([_GIT_EXECUTABLE, "rev-parse", ...])` - **Guarded**: Static argv

### HTTP/URL Construction
- `_url.py:121-126` - `urlunparse(parsed._replace(netloc=netloc))` with token injection - **Guarded**: Host match, no existing auth, path prefix allowlist
- Multiple httpx.Client calls throughout - **Guarded**: Token injected only for matching host

### File System Operations
- `clone.py:81` - `base.mkdir(parents=True, exist_ok=True)` - **Guarded**: Path derived from repo URL via `_derive_repo_name()` with sanitization
- `runner.py:618` - `results_dir.mkdir(exist_ok=False)` - **Guarded**: Timestamp-based unique name
- `runner.py:228-244` - `_find_results_dir()` - **Guarded**: Pattern match on `_VULNHUNT_RESULTS_`

### Deserialization
- `config.py:401-402` - `tomllib.load(fh)` - **Guarded**: TOML is safe (no code execution)
- `issues_extract.py` - JSON parsing of GitHub API responses - **Guarded**: Standard json.loads

### Crypto/Token Handling
- `auth.py:82-113` - OAuth token refresh - **Guarded**: TLS verification via `resolve_verify()`
- `token_client.py` - GitHub token broker - **Guarded**: File-based, scoped by role

## Indirect Dispatch Detection

No dynamic dispatch patterns found (no function maps, callback registration, factory patterns with user-controlled selection). The codebase uses static function calls and async/await.

## Summary

**Total Inputs**: 12 across 4 entry points
**Production Partitions**: 6 (all PRODUCTION)
**Dangerous Sinks Identified**: 10+ (all guarded with appropriate validations)
**Primary Attack Surface**: CLI arguments (repo URL, config path), GitHub token injection, Anthropic SDK message handling

The codebase demonstrates strong defensive coding practices:
- All subprocess calls use absolute executable paths resolved at module load
- End-of-options separator (`--`) used for git commands
- Option-like argument rejection (`_reject_option_like`)
- Commit SHA validation via strict regex
- Token injection scoped by host and path prefix
- TLS verification for OAuth token endpoint
- No eval/exec/shell=True/pickle/yaml.load dangerous patterns
