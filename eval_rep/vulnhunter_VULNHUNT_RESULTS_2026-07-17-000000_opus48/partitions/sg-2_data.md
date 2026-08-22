# SG-2 — verify (App 1: vulnhunter-agent) — **PRIORITY partition**

**Entry point:** `agent --mode=verify <issue-url>...` (agent/verify.py)
**Target codebase root:** `/Users/schenksj/tmp/x/vulnhunter`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 2 | CLI positional(s) (issue URLs) | agent/__main__.py:1120,1135 | `issue_urls` | O |
| 3 | CLI flags | agent/__main__.py:82-372 | `args.*` | O |
| 10 | **Verify issue URL → owner/repo/number/host** (drives all API + clone) | agent/_github_verify.py:123-191; verify.py:166,188 | `parse_issue_url`,`issue_host` | A |
| 11 | Issue body/title/state/html_url | agent/_github_verify.py:240-262 | `FetchedIssue` | A |
| 12 | GraphQL `userContentEdits` → body reconstruction | agent/_github_verify.py:439-540; _body_reconstruct.py:43-92 | `reconstruct_original` | A |
| 13 | Reconstructed body → markers (`vulnfix-key`,`finding-id`,**`results-dir`**) | agent/verify_extract.py:109-145 | `extract_markers` | A |
| 14 | Issue comments → narrative + preflight LLM | agent/_github_verify.py:268-330; verify_extract.py:194-237 | `list_comments` | A |
| 15 | Issue events (actor/commit_id) | agent/_github_verify.py:333-381 | `list_events` | A |
| 16 | LLM-extracted cross-repo `repo_hint` → clone target | agent/verify_refs.py:109-199; verify_resolve.py:63-100 | `resolve_repo_hint` | A-der (**SSRF surface**) |
| 17 | Published report tree (selected by attacker marker #13) | agent/issues_remote_report.py:169-285; verify_resolve.py:201-256 | `stage_report` | S content / A selector |

## App-Specific Files
agent/verify.py, verify_extract.py, verify_refs.py, verify_resolve.py, verify_post.py, verify_runner.py, _github_verify.py, _body_reconstruct.py, issues_remote_report.py

## Shared Nodes Used
config, _url, _github, auth/token_client, _llm

## Threat Model
Issue host/owner taken from **attacker URL**; `api_base` + Bearer built from it
(agent/_github.py:24-32). No host allowlist → verify-mode SSRF/token-leak surface.
`results-dir` marker (verify_extract.py:109-145) has NO authenticity binding to the
finding (self-noted VULN-005/006). `repo_hint` cross-repo clone gated by
`allowed_clone_hosts`. Attacker authors/edits issue body/title/comments/edits/events.

## Priority Candidates for this SG
1. Verify-mode SSRF / token-leak — api_base + Bearer from attacker host, no allowlist
   (agent/_github.py:24-32; _github_verify.py:591-599).
2. `results-dir` marker trust — copytree dest from unauthenticated marker
   (verify_extract.py:88-140; verify_resolve.py:201-256).
