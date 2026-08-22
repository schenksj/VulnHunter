# VULN-002: Confused Deputy — scan_token Attached to Attacker-Chosen Repo

## Static Data Flow Trace

### 1. ENTRY: Attacker supplies malicious `repo_url` via scan configuration
- **File**: `vulnhunter-agent/agent/clone.py:98-103` (called from scan orchestration)
- **Attacker-controlled input**: `repo_url` = `https://github.com/attacker/malicious-repo`
- **Context**: The `github_token` (scan_token) is the operator's GitHub PAT with repo-scoped permissions

### 2. PROPAGATION: Token injection without path authorization for target repo
- **File**: `vulnhunter-agent/agent/clone.py:98-103`
```python
effective_url = inject_token(
    repo_url,
    github_token,
    github_host,
    allowed_path_prefixes=allowed_token_path_prefixes,  # None for target repo
)
```
- **File**: `vulnhunter-agent/agent/_url.py:80-126` (`inject_token` function)
- **Critical flaw**: When `allowed_path_prefixes=None` (default for target repo), **no path restriction is applied** — only host match is checked (line 114-115)
- The token is injected as basic-auth: `https://x-access-token:ghp_***@github.com/attacker/malicious-repo`

### 3. SINK: Git clone executes with operator's token on attacker's repo
- **File**: `vulnhunter-agent/agent/clone.py:118-119`
```python
result = subprocess.run(
    [_GIT_EXECUTABLE, "clone", "--progress", "--depth", "1", "--", effective_url, str(target)],
    ...
)
```
- **Concrete dangerous value**: `https://x-access-token:ghp_OPERATOR_TOKEN@github.com/attacker/malicious-repo`

### 4. IMPACT: Attacker Receives Operator's GitHub Token
- **What attacker gains**: 
  - Full GitHub PAT (`scan_token`) with all its scopes (repo, workflow, admin:repo_hook, etc.)
  - Token is sent in HTTP Authorization header to `github.com` during clone
  - Attacker's server logs capture the token → attacker can now act as the operator
  - Can create/delete repos, modify workflows, read private repos, create webhooks
- **Attack scenario**: 
  1. Attacker creates repo `https://github.com/attacker/malicious-repo`
  2. Triggers scan against this repo (via PR, issue, or direct API call)
  3. Agent clones repo with operator's token attached
  4. Attacker's GitHub Enterprise / self-hosted runner / proxy captures the token
  5. Attacker uses token to compromise operator's GitHub organization
- **Severity**: High (confused deputy — operator's credentials used against attacker-chosen target)

## Reproduction Steps
1. Configure agent with a valid `scan_token` (GitHub PAT)
2. Initiate scan against `https://github.com/attacker/evil-repo`
3. Observe clone request includes `Authorization: token ghp_OPERATOR_TOKEN` header
4. Attacker's server receives the token

## Why This Is Exploitable
- `allowed_path_prefixes=None` for the primary target repo means **no path authorization**
- The confused deputy guard (`allowed_path_prefixes`) only applies to *additional* repos, not the main target
- Host check (`github.com`) passes → token injected → attacker receives it
- No validation that the target repo belongs to the operator's organization