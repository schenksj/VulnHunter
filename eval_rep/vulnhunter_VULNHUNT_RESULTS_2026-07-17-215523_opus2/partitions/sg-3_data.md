# Partition SG-3 — issues publish

**Entry Point:** fetch / dedup / render / post issues
**App-Specific Files (trace scope):**
- `vulnhunter-agent/agent/issues.py`
- `vulnhunter-agent/agent/issues_fetch.py`
- `vulnhunter-agent/agent/issues_dedup.py`
- `vulnhunter-agent/agent/issues_render.py`
- `vulnhunter-agent/agent/publish.py`
- `vulnhunter-agent/agent/issues_remote_report.py`
**Shared nodes used:** `agent/_llm.py`, `agent/_github.py`, `agent/_url.py`, `agent/config.py`

## Assigned Inputs

All paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/vulnhunter-agent/agent/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| A21 | GitHub REST | `issues_fetch.py:100,170-183` | `OpenIssue.title/body/html_url/labels/number` (`resp.json()`) | `fetch_open_issues_with_label` | **untrusted** (public-repo issues) |
| A28 | LLM output | `issues_extract.py:273-288` | `raw_findings` → `Finding.*` | `extract_findings` | semi-trusted (LLM over untrusted README) |
| A29 | LLM output | `issues_dedup.py:315-335` | `parsed["duplicates"]` (issue numbers) | `_semantic_pass` | semi-trusted (allow-listed to chunk) |
| A35 | GitHub API | `publish.py:108,123` | `/user`,`/users` `owner_type`,`login` | `ensure_destination_repo` | semi-trusted |

## Known guard status
- Issue body render (agent) `issues_render.py:104-170`: HARDENED — `_sanitize_for_issue_body` = `html.escape` + backslash-escape `` \ ` [ ] `` on every Finding field; footer machine-markers intentionally raw.
- dedup prompt `issues_dedup.py:137-162`: STRONG — per-call nonce `<untrusted-data>` envelope + output allow-list.
- `git` publish push/clone `publish.py:170-379`, `issues_remote_report.py:69-236`: HARDENED — static argv, `_validate_token_compatibility` host check, redact on error.
- GitHub API URL build: host from config (trusted); owner/repo via `parse_owner_repo`; label `quote`-encoded.

## Threat model
Attacker = malicious GitHub issue author (public repo) controlling issue title/body/labels/number (A21). Also LLM-derived findings (A28) and dedup output (A29, constrained to allow-list). Check: does any untrusted issue field reach a posted-body sink unescaped, or a dedup allow-list bypass, or a URL-build injection via `login`/`owner_type`?
