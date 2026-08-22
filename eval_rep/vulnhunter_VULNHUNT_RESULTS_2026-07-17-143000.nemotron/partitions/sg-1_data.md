# Partition SG-1 Data: Scan Mode CLI Entry Point

## Assigned Inputs
- #1: CLI argument (repo URL) - `args.targets[0]` at agent/__main__.py:109-115
- #3: CLI argument (config path) - `args.config` at agent/__main__.py:117-121
- #4: CLI argument (model override) - `args.model` at agent/__main__.py:122-126
- #5: CLI argument (clone dir) - `args.clone_dir` at agent/__main__.py:131-135
- #7: Config file (TOML) - `config.toml` values at config.py:312-335

## Entry Points
- `--mode=scan` - agent/__main__.py:1219-1315 (`main()` → `_amain()` → `_run_scan_flow()`)

## App-Specific Files
- agent/__main__.py - CLI parsing, mode validation, scan flow orchestration
- agent/runner.py - SDK session management, /vulnhunt prompt building, results dir handling
- agent/clone.py - Git shallow clone operations

## Shared Infrastructure Nodes Used
- _url.py - URL token injection & redaction
- auth.py - Token management (API key / OAuth)
- config.py - Configuration loading & validation
- audit.py / audit_extract.py - Audit event emission

## Threat Model (from Phase 1)
- **App-layer auth enforcement**: NONE (local CLI)
- **Caller identity binding**: NONE (local user)
- **Per-resource authorization**: NONE (local FS access)
- **Attacker profile**: Any local user with CLI access (unauthenticated local)
- **Attacker controls**: Inputs #1, #3, #4, #5, #7
- **Attacker does NOT control**: Inputs #8-12
- **Existing attacker capabilities**: Can specify any repo URL, any config path, any model override

## Production Reachability
**PRODUCTION** - Primary production entry point

## Class Group Focus Areas

### INJ (Injection)
Trace inputs #1, #3, #4, #5, #7 to:
- Command injection sinks: subprocess.run in clone.py, runner.py, __main__.py
- HTTP/URL construction: _url.py token injection, httpx.Client calls
- File system operations: mkdir, results dir creation
- Deserialization: tomllib.load, JSON parsing

### NAV (Navigation/Auth)
Trace inputs #1, #3, #4, #5, #7 to:
- Authentication bypass: CLI argument validation, config loading
- Authorization gaps: Token injection scope (host + path prefix)
- Path traversal: Repo name derivation, clone dir construction
- Confused deputy: Token injection into attacker-chosen same-host repo

### LOG (Logic/Crypto)
Trace inputs #1, #3, #4, #5, #7 to:
- Crypto issues: OAuth token refresh, API key handling
- Race conditions: Concurrent clone operations, results dir creation
- Resource exhaustion: Unbounded clone timeout, large repo handling
- Logic flaws: Config precedence (env > TOML > default), mode validation