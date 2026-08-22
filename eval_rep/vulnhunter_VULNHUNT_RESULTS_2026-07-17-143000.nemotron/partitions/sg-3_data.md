# Partition SG-3 Data: GitHub API (Clone Stage)

## Assigned Inputs
- #6: GitHub tokens via env - `ANTHROPIC_API_KEY`, `VULNHUNT_GITHUB_SCAN_TOKEN`, `VULNHUNT_GITHUB_REPORTS_TOKEN` at config.py:424-426, 580-586
- #8: GitHub API response (repo data) - `effective_url` with injected token at clone.py:98-103, _url.py:80-126

## Entry Points
- `shallow_clone()` - agent/clone.py:56-167
- `clone_at_commit()` - agent/clone.py:170-290
- `inject_token()` - agent/_url.py:80-126

## App-Specific Files
- agent/clone.py - Git shallow clone operations, token injection
- agent/_url.py - URL token injection, redaction, path prefix authorization

## Shared Infrastructure Nodes Used
- auth.py - Token management (API key / OAuth)
- config.py - Configuration loading & validation

## Threat Model (from Phase 1)
- **App-layer auth enforcement**: NONE (token in URL)
- **Caller identity binding**: `inject_token()` at _url.py:80-126
- **Per-resource authorization**: Path prefix allowlist at _url.py:63-77
- **Attacker profile**: Any party with valid token (token bearer); confused deputy possible if token injected into attacker-chosen repo on same host
- **Attacker controls**: Input #6 (if attacker controls env), repo URL passed to clone
- **Attacker does NOT control**: GitHub API response, local FS state
- **Existing attacker capabilities**: Can clone any repo the token has access to

## Production Reachability
**PRODUCTION** - Core clone functionality

## Class Group Focus Areas

### INJ (Injection)
Trace inputs #6, #8 to:
- Command injection: subprocess.run git clone/fetch/checkout (argv injection guarded)
- HTTP/URL construction: Token injection into clone URL, URL parsing
- File system operations: Clone dir creation, repo name derivation
- Deserialization: Git config parsing, remote URL parsing

### NAV (Navigation/Auth)
Trace inputs #6, #8 to:
- Authentication bypass: Token injection logic, host matching
- Authorization gaps: Path prefix allowlist for token attachment
- Path traversal: Repo name derivation (`_derive_repo_name()`), clone dir path
- Confused deputy: `allowed_token_path_prefixes` scoping, broker token dir

### LOG (Logic/Crypto)
Trace inputs #6, #8 to:
- Crypto issues: Token handling, TLS verification for OAuth
- Race conditions: Concurrent clones, re-clone logic
- Resource exhaustion: Clone timeout (300s default), large repo handling
- Logic flaws: Token injection conditions, URL normalization, SSH→HTTPS rewrite