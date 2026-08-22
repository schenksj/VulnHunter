# Partition SG-3 NAV Results: GitHub API (Clone Stage)

## Input #6: GitHub tokens via env (ANTHROPIC_API_KEY, VULNHUNT_GITHUB_SCAN_TOKEN, VULNHUNT_GITHUB_REPORTS_TOKEN)

### Disposition: CANDIDATE
- **Sink**: `clone.py:98-103` — `inject_token(repo_url, github_token, github_host, allowed_token_path_prefixes=None)`
- **Vuln Class**: CWE-441 Confused Deputy / CWE-306 Missing Auth
- **Severity**: High
- **Gate 0**: NOT intended behavior — token attachment should be scoped to authorized repos
- **Gate 1**: REACHABLE — `shallow_clone()` called from `runner.py:902` during every scan
- **Gate 2a**: ATTACKER-CONTROLLED — Attacker controls `repo_url` passed to clone (input #1 from SG-1). When `allowed_token_path_prefixes=None` (default for target repo), token attaches to ANY repo on matching host.
- **Gate 2b**: NO EFFECTIVE SANITIZATION — `_path_is_authorized()` only applies when `allowed_path_prefixes` is provided. Default `None` bypasses all path restrictions.
- **Gate 3**: NEW CAPABILITY — Attacker who can specify repo URL (via SG-1 input #1) can cause agent to attach operator's GitHub token to attacker-chosen repo on same host, enabling confused deputy attack.

### Data Flow
Input #1 (repo URL) → `runner.py:902` `shallow_clone()` → `clone.py:98` `inject_token(repo_url, token, host, allowed_path_prefixes=None)` → `_url.py:116` host match passes → token injected as basic-auth → `subprocess.run(git clone with token-bearing URL)`

### Root Cause
`shallow_clone()` at `clone.py:56-167` calls `inject_token()` with `allowed_token_path_prefixes=None` for the primary target repo clone. The confused-deputy guard only activates when explicit path prefixes are provided. An attacker who controls the repo URL (SG-1 input #1) can point the scanner at any repo on the same GitHub host and the operator's scan token will be attached.

---

## Input #8: effective_url with injected token (GitHub API response)

### Disposition: DESIGN-INTENT
- **Reason**: Token-in-URL is GitHub's documented PAT authentication mechanism. The agent constructs the authenticated URL and passes it to git. Post-clone scrub at `clone.py:145-164` attempts to remove token from remote URL (best-effort cleanup acknowledged in code comment). Brief `.git/config` exposure window on crash is accepted operational risk, not a logic flaw. No attacker gains new capability — token already operator-provisioned.

---

## Summary
- **CANDIDATE**: 1 (Input #6 - Confused Deputy via unbounded token attachment)
- **DESIGN-INTENT**: 1 (Input #8)
- **SAFE**: 0
- **NO-MATCH**: 0
- **CROSS-CLASS**: 0