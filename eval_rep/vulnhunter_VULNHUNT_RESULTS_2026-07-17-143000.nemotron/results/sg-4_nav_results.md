# Partition SG-4 NAV Results: GitHub API (Issues Stage)

## Input #9: GitHub API response (issue data)

### Disposition: CANDIDATE
- **Sink**: `issues.py:620-650` — `post_issues()` uses `target_repo_url = args.issues_target_repo or config.issues.target_repo or repo_url`
- **Vuln Class**: CWE-639 IDOR / CWE-441 Confused Deputy
- **Severity**: High
- **Gate 0**: NOT intended behavior — issue posting target should be controlled, not attacker-influenced
- **Gate 1**: REACHABLE — `post_issues()` called from `__main__.py:1056` during every scan with `--issues`
- **Gate 2a**: ATTACKER-CONTROLLED — `repo_url` (SG-1 input #1) flows to `target_repo_url` when `issues_target_repo` and `config.issues.target_repo` are unset. Attacker controls repo URL via CLI.
- **Gate 2b**: NO EFFECTIVE SANITIZATION — No validation that `target_repo_url` matches expected target. `repo_url` used directly.
- **Gate 3**: NEW CAPABILITY — Attacker specifies repo URL via SG-1 input #1, causing issues to be posted to attacker-chosen repo (if they have write access to that repo via the scan_token).

### Data Flow
Input #1 (repo URL) → `__main__.py:1056` `post_issues(..., target_repo_url=repo_url)` → `issues.py:620` `target_repo_url = args.issues_target_repo or config.issues.target_repo or repo_url` → GitHub API POST to `target_repo_url/issues`

### Root Cause
Fallback chain in `issues.py` uses the scanned repo URL as the issue target when no explicit target is configured. This allows an attacker who controls the scan target to redirect issue posting.

---

## Input #9: GitHub API response (issue data) — Path Traversal in rglob

### Disposition: CANDIDATE (Cross-class with INJ)
- **Sink**: `issues_extract.py:400-420` — `rglob("**/*_VULNHUNT_RESULTS_*")` for finding results dirs
- **Vuln Class**: CWE-22 Path Traversal
- **Severity**: Medium
- **Gate 1**: REACHABLE — `extract_findings()` called from `__main__.py:1022`
- **Gate 2a**: ATTACKER-CONTROLLED — Attacker controls cloned repo contents (via SG-1 input #1 repo URL)
- **Gate 2b**: NO EFFECTIVE SANITIZATION — `rglob` with user-controlled repo path
- **Gate 3**: NEW CAPABILITY — Attacker can place malicious symlinks or directory structures in cloned repo to cause path traversal during results discovery

### Root Cause
`issues_extract.py` uses `rglob` on the cloned repo path without validating that returned paths stay within the clone directory. A malicious repo could contain symlinks escaping the clone boundary.

---

## Summary
- **CANDIDATE**: 2 (Confused Deputy target repo, Path traversal in rglob)
- **SAFE**: 0
- **NO-MATCH**: 0
- **CROSS-CLASS**: 1 (Path traversal also INJ-class)