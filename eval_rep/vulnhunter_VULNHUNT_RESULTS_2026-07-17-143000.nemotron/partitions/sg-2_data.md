# Partition SG-2 Data: Verify Mode CLI Entry Point

## Assigned Inputs
- #2: CLI argument (issue URLs) - `args.targets` at agent/__main__.py:109-115
- #3: CLI argument (config path) - `args.config` at agent/__main__.py:117-121
- #4: CLI argument (model override) - `args.model` at agent/__main__.py:122-126
- #7: Config file (TOML) - `config.toml` values at config.py:312-335

## Entry Points
- `--mode=verify` - agent/__main__.py:1219-1315 (`main()` → `_amain_verify()` → `verify_module)

## App-Specific Files
- agent/__main__.py - CLI parsing, verify mode validation
- agent/verify.py - Verify mode orchestration
- agent/verify_runner.py - Verify SDK session management
- agent/verify_*.py - Various verify submodules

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
- **Attacker controls**: Inputs #2, #3, #4, #7
- **Attacker does NOT control**: Inputs #1, #8-12
- **Existing attacker capabilities**: Can specify any GitHub issue URLs, any config path, any model override

## Production Reachability
**PRODUCTION** - Production verify entry point

## Class Group Focus Areas

### INJ (Injection)
Trace inputs #2, #3, #4, #7 to:
- Command injection: subprocess.run in verify_runner.py, clone_at_commit
- HTTP/URL construction: _url.py token injection for additional repo clones
- File system operations: Scratch dir creation, clone dir handling
- Deserialization: JSON parsing of GitHub issue data

### NAV (Navigation/Auth)
Trace inputs #2, #3, #4, #7 to:
- Authentication bypass: Issue URL parsing, repo alias resolution
- Authorization gaps: Token injection for additional repos (allowed_clone_hosts, token_path_prefixes)
- Path traversal: Repo alias resolution, scratch dir naming
- Confused deputy: Repo hint → URL resolution, token attachment to additional clones

### LOG (Logic/Crypto)
Trace inputs #2, #3, #4, #7 to:
- Crypto issues: OAuth token refresh, API key handling
- Race conditions: Concurrent verify runs, scratch dir creation
- Resource exhaustion: Pagination bounds (max_comment_pages, max_timeline_bytes, etc.)
- Logic flaws: Repo alias resolution, config precedence, verify-specific config