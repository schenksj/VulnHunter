# Partition SG-4 — verify

**Entry Point:** `--mode=verify <issue_url>` fetch → resolve → post
**App-Specific Files (trace scope):**
- `vulnhunter-agent/agent/verify.py`
- `vulnhunter-agent/agent/verify_extract.py`
- `vulnhunter-agent/agent/verify_resolve.py`
- `vulnhunter-agent/agent/verify_refs.py`
- `vulnhunter-agent/agent/verify_post.py`
- `vulnhunter-agent/agent/_github_verify.py`
- `vulnhunter-agent/agent/_body_reconstruct.py`
**Shared nodes used:** `agent/_llm.py`, `agent/clone.py`, `agent/_url.py`, `agent/config.py`

## Assigned Inputs

All paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/vulnhunter-agent/agent/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| A5 | CLI parse | `__main__.py:1120,1149-1165` | issue URL → repo URL slicing (`/issues/`,`/pull/`) | `_issue_url_to_repo_url` | untrusted |
| A22 | GitHub REST | `_github_verify.py:253-262` | `FetchedIssue.body/title/state/closed_at` | verify `_fetch_all_issues` | **untrusted** |
| A23 | GitHub REST | `_github_verify.py:298-368` | `IssueComment.body/author`, `IssueEvent.*` | verify | **untrusted** |
| A24 | GitHub GraphQL | `_github_verify.py:482-540` | `UserContentEdit.diff` (raw body snapshots) | verify body reconstruction | **untrusted** |
| A25 | derived | `_body_reconstruct.py:75-92` | `snapshot` → `original_body` | `reconstruct_original` | **untrusted** |
| A26 | regex over body | `verify_extract.py:117-145` | `vulnfix_key/finding_id/results_dir` markers | verify | **untrusted** (attacker-editable body) |
| A30 | LLM output | `verify_refs.py:145-199` | `repo_hint/claim_excerpt/reason` | `extract_cross_repo_references` | semi-trusted (LLM over untrusted comments) |
| A32 | concat bodies | `verify.py:921-952` | `preflight_text` fed to A30 | `_build_preflight_text` | **untrusted** |
| A33 | LLM disposition | `verify.py:1096-1123` | `entry.verdict/issue_comment/finding_id` (steers reopen) | `_post_dispositions` | semi-trusted |
| A34 | CLI issue URL | `_github_verify.py:123-182` | `parse_issue_url` → `owner/repo/number/host` | `run_verify` | semi-trusted (operator) |
| A36 | pagination header | `_github_verify.py:384-395` | `Link` header `next_url` followed blindly | `_next_link` | GitHub-controlled |

## Known guard status
- **Verdict comment post** `verify_post.py:150-170`: **WEAK** — LLM `issue_comment` (A33) and reconstructed `original_body` (A25) posted **verbatim, no escaping**, attribution banner only. Phase 2 candidate (CWE-79 markup injection).
- results-dir marker → rglob/copytree `verify_extract.py:88-145`, `verify_resolve.py:201-255`: HARDENED at extraction (`_RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN` `..`,`/`,`\`). **Accepted risk (VULN-005/006):** no authenticity binding of marker→finding (CWE-345), documented `verify_resolve.py:218-232`. Re-confirm boundary holds.
- resolve_repo_hint → clone `verify_resolve.py:63-100`: HARDENED — `_URL_LIKE_RE` + `allowed_hosts` allow-list; non-URL hints resolve only via operator `repo_aliases`.
- preflight/verify-refs framing `verify_refs.py:132`, `verify.py:960-971`: boundary-substitution `_neutralize_preflight_body`.
- `Link` header follow `_github_verify.py:384-395`: GitHub-controlled URL followed blindly, bounded by page/byte caps (CWE-400 OK). Confirm host is not attacker-redirectable.

## Threat model
Attacker = malicious GitHub issue/PR author controlling title/body/comments/edit-history and `results_dir`/`finding_id` markers (A22-A26, A32). Reaches: verify verdict comment (verbatim post), path-traversal marker, LLM disposition prompts. Also confirm marker→finding authenticity binding boundary (accepted-risk) and unescaped-post sink.
