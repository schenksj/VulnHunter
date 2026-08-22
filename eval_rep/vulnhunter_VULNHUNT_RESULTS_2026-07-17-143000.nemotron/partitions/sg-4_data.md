# Partition SG-4 Data: GitHub API (Issues Stage)

## Assigned Inputs
- #9: GitHub API response (issue data) - API response bodies at issues_fetch.py, issues_remote_report.py

## Entry Points
- `issues_fetch.py` - GitHub issue fetching and pagination
- `issues_remote_report.py` - Downloading published reports from GitHub
- `issues.py` - Issue posting and deduplication

## App-Specific Files
- agent/issues_fetch.py - Fetching issues, comments, timeline events
- agent/issues_remote_report.py - Downloading published scan reports
- agent/issues.py - Posting issues, deduplication logic
- agent/issues_dedup.py - Semantic deduplication via LLM
- agent/issues_extract.py - Finding extraction from results dir

## Shared Infrastructure Nodes Used
- auth.py - Token management
- config.py - Configuration loading
- _url.py - URL handling
- audit.py - Audit event emission

## Threat Model (from Phase 1)
- **App-layer auth enforcement**: NONE (token in URL)
- **Caller identity binding**: GitHub token authentication
- **Per-resource authorization**: Repository-level (target_repo, destination_repo)
- **Attacker profile**: Any party with valid GitHub token
- **Attacker controls**: Input #9 (API response data)
- **Attacker does NOT control**: Local processing logic
- **Existing attacker capabilities**: Can read/write issues on target repos

## Production Reachability
**PRODUCTION** - Issues publishing and report downloading

## Class Group Focus Areas

### INJ (Injection)
Trace input #9 to:
- HTTP/URL construction: GitHub API URL building, pagination
- File system operations: Report download, results dir handling
- Deserialization: JSON parsing of GitHub API responses (issues, comments, timeline)
- LLM injection: Semantic dedup prompts with issue content

### NAV (Navigation/Auth)
Trace input #9 to:
- Authentication bypass: Token usage for different operations (scan vs reports)
- Authorization gaps: Target repo determination, dedup label scoping
- Path traversal: Report download path, rel_path_in_dest handling
- Confused deputy: Cross-repo issue posting, report downloading

### LOG (Logic/Crypto)
Trace input #9 to:
- Crypto issues: Token handling, TLS for GitHub API
- Race conditions: Concurrent issue posting, dedup fetching
- Resource exhaustion: Pagination bounds (max_comment_pages, max_timeline_bytes, max_event_pages)
- Logic flaws: Semantic dedup logic, finding extraction, report URL building