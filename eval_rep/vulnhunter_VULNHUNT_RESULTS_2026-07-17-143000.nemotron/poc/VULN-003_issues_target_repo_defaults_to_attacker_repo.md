# VULN-003: Issues Target Repo Defaults to Attacker-Controlled repo_url

## Static Data Flow Trace

### 1. ENTRY: Attacker-controlled `repo_url` flows to issues stage
- **File**: `vulnhunter-agent/agent/issues.py:620-650` (exact lines per Phase 2b)
- **Attacker-controlled input**: The `target_repo_url` parameter passed to `post_issues()` comes from the scan configuration, which originates from the repository being scanned
- **Context**: When issues are posted, they default to the same repo that was scanned

### 2. PROPAGATION: No validation that target repo is operator-controlled
- **File**: `vulnhunter-agent/agent/issues.py:856-908` (`post_issues` function)
- **Code flow**:
  ```python
  async def post_issues(
      *,
      results_dir: Path,
      report_url: str,
      target_repo_url: str,  # <-- ATTACKER CONTROLLED
      config: AgentConfig,
      ...
  ):
      ...
      owner, name = parse_owner_repo(target_repo_url)  # Line 932
      ...
      async with httpx.AsyncClient(...) as client:
          for f in extracted.findings:
              url = await _create_issue(
                  client,
                  api=api,
                  owner=owner,      # <-- Attacker's org
                  name=name,        # <-- Attacker's repo
                  ...
              )
  ```
- **Missing validation**: No check that `target_repo_url` matches an operator-approved organization/repo allowlist

### 3. SINK: GitHub API POST to attacker's repository
- **File**: `vulnhunter-agent/agent/issues.py:309-358` (`_create_issue` function)
- **Concrete dangerous value**: POST to `https://api.github.com/repos/attacker/evil-repo/issues` with operator's `scan_token`
- **Headers**: `Authorization: Bearer ghp_OPERATOR_SCAN_TOKEN`

### 4. IMPACT: Attacker Receives All Vulnerability Findings in Their Repo
- **What attacker gains**:
  - All confirmed vulnerability findings posted as GitHub issues in attacker's repository
  - Findings include: titles, descriptions, PoC code, exploit tests, file paths, CWE IDs, severity ratings
  - Operator's `scan_token` used to authenticate the POST (confused deputy)
  - Attacker can harvest intelligence about operator's codebase vulnerabilities
  - Findings may contain sensitive code snippets from private repos
- **Attack scenario**:
  1. Attacker creates repo `https://github.com/attacker/harvest-findings`
  2. Triggers scan against this repo (or compromises a webhook to point scan here)
  3. Scan completes, findings extracted
  4. Issues stage posts all findings to `attacker/harvest-findings` using operator's token
  5. Attacker now has complete vulnerability report for operator's codebase
- **Severity**: High (data exfiltration + confused deputy)

## Reproduction Steps
1. Configure agent with valid `scan_token`
2. Run scan against `https://github.com/attacker/harvest-repo`
3. Observe issues posted to `attacker/harvest-repo` with operator's token
4. Attacker retrieves all vulnerability details from their repo's Issues tab

## Why This Is Exploitable
- `target_repo_url` parameter is not validated against an allowlist
- The scan's target repository IS the issue destination by default
- No separate `issues.target_repo` configuration to decouple scan target from issue destination
- Operator's `scan_token` has `repo` scope → can post issues to any repo the token has access to