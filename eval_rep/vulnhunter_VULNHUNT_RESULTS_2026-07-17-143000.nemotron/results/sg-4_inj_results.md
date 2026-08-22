# SG-4 INJ Trace Results

## Input Inventory
- **#9**: GitHub API response (issue data) — API response bodies at `issues_fetch.py`, `issues_remote_report.py`

---

## Disposition: NO-MATCH (input #9)

### Trace Summary

Input #9 (attacker-controlled GitHub issue `title`, `body`, `html_url`, `labels`, `number`, comment bodies, edit diffs) was traced through all eight entry points in the partition:

| File | Data Flow | Sink Reached | Sanitization / Context | Disposition |
|------|-----------|--------------|------------------------|-------------|
| `issues_fetch.py` | JSON response → `OpenIssue` dataclass | In-memory dataclass | Type coercion (`str()`, `int()`) | SAFE |
| `issues_dedup.py` | `issue.body` → regex key extraction → LLM prompt | LLM prompt (CWE-1427) | JSON encoding + nonce-delimited envelope (`<untrusted-data nonce="...">`) | DESIGN-INTENT (prompt injection mitigated by design) |
| `issues.py` | `open_issues` list → dedup, clean-scan lookup | GitHub REST API calls (POST/PATCH) | Issue number (`int`) used in URL path; body/title not interpolated into URLs | SAFE |
| `_github_verify.py` | REST/GraphQL responses → `FetchedIssue`, `IssueComment`, `IssueEvent`, `UserContentEdit` | In-memory dataclasses; `comments.md` file write | `verify_extract.py` writes to local markdown file only | SAFE (no HTML rendering sink) |
| `verify_extract.py` | `issue.body`, `comment.body` → marker extraction, narrative | `comments.md` (local file) | `_neutralize_markers()` replaces `vulnhunt-fix-verify`; strict regex for `results_dir` rejects `..`, `/`, `\` | SAFE (path traversal blocked at extractor) |
| `verify_post.py` | Verdict + archival bodies → GitHub comment API | GitHub REST API (JSON body) | JSON encoding via `httpx`; no shell interpolation | SAFE |
| `verify_runner.py` | Staged files → SDK prompt | Claude SDK (read-only tools) | Absolute paths only; no attacker data in prompt | SAFE |
| `issues_remote_report.py` | `results_dir_name` from issue marker → `rglob()` → `relative_to()` | Local filesystem / GitHub blob URL | `p.name == results_dir_name` equality check defeats traversal; regex constrains pattern; explicit `..`/`/`/`\` rejection in extractor | SAFE |

### Injection Class Coverage

| Class | Sink Found? | Result |
|-------|-------------|--------|
| SQL Injection | No SQL layer | NO-MATCH |
| Command Injection | `subprocess.run(list_args)` only; no shell, no attacker data in argv | NO-MATCH |
| Path Traversal | `results_dir_name` from marker → `rglob()` → equality check on basename; extractor rejects `..`/`/`/`\` | NO-MATCH (blocked) |
| SSRF / URL Injection | Issue number (`int`) in URL path; owner/repo from config | NO-MATCH |
| XSS / HTML Injection | No HTML rendering sink; `comments.md` written to disk only | NO-MATCH |
| Open Redirect | No redirect sinks | NO-MATCH |
| XXE / XML Injection | JSON APIs only | NO-MATCH |
| LDAP Injection | No LDAP | NO-MATCH |
| API Query Language Injection | GraphQL queries static; variables parameterized | NO-MATCH |
| Code Injection / SSTI | LLM prompt protected by nonce envelope (CWE-1427 mitigation) | DESIGN-INTENT |
| Email Header Injection | No email | NO-MATCH |
| File Upload | No upload sink | NO-MATCH |

### Cross-Class Flags

- **CROSS-CLASS (NAV)**: Input #9 reaches authorization-relevant sinks (target repo determination, dedup label scope, cross-repo issue posting, report downloading). NAV agent should trace.
- **CROSS-CLASS (LOG)**: Input #9 reaches pagination bounds, concurrent posting logic, token handling, semantic dedup outcome. LOG agent should trace.

---

## Gate Evaluations (for completeness)

No CANDIDATE findings to gate. All data flows either:
- Terminate in safe in-memory structures or local files
- Are mitigated by design (nonce envelope for LLM, strict regex + equality checks for path traversal)
- Use type-safe APIs (JSON encoding, `httpx` parameterization, `subprocess` list args)

---

## Output

**NO-MATCH (input #9)** — GitHub API response data does not reach any dangerous injection sink in the INJ class group without effective mitigation.