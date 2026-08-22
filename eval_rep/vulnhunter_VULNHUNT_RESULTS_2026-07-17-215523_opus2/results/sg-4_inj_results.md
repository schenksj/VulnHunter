# SG-4 INJ Trace Results — partition `verify`

Class group: SQL / command / path traversal / SSRF-URL / XSS / open redirect / XXE / LDAP / API-query / code-eval-SSTI / file-upload.

## Per-input dispositions

### A5 — issue URL → repo URL slicing (`__main__.py:1120,1149-1165`)
**DESIGN-INTENT.** `_issue_url_to_repo_url` string-slices the operator-supplied CLI target and hands the repo URL to the audit repo-properties GitHub fetch. The host/owner/repo are the operator's chosen target (CLI arg, not the malicious issue author). Outbound fetch to the operator-named GitHub host is the intended function (shared Gate 0: caller-supplied target). No metacharacter reaches a distinct sink — slicing only truncates at `/issues/|/pull/`.

### A22 — `FetchedIssue.body/title/state/closed_at` (`_github_verify.py:253-262`)
**CANDIDATE (A22, verify_post.py:168, CWE-79 markup injection)** — *same sink as A25.*
`body` has two consumers:
1. `extract_markers` regex (`verify_extract.py:117-145`) — **SAFE**, values are type-constrained (hex / `VULN-NNN` / `_VULNHUNT_RESULTS_` shape).
2. `reconstruct_original` returns `current_body` verbatim when there are **no edits** (`_body_reconstruct.py:72-73`) → `original_body` → posted verbatim as the archival comment (`verify_post.py:168`). This is the markup-injection sink (see A25).
`title/state/closed_at` → narrative/reopen logic/timestamps only; no INJ sink. **NO-MATCH** for those fields.

### A23 — `IssueComment.body/author`, `IssueEvent.*` (`_github_verify.py:298-368`)
**NO-MATCH (INJ).** Comment bodies/authors flow to (a) `build_narrative`→`comments.md` (file write, agent-owned path; content is LLM *data*, not a code sink) after `_neutralize_markers`, and (b) `_build_preflight_text`→LLM prompt (A32). Neither reaches an INJ code sink. They do NOT reach `post_comment` (only the issue *body* does). Prompt-injection into the LLM is out of INJ scope.

### A24 — `UserContentEdit.diff` (`_github_verify.py:482-540`)
**CANDIDATE (A24, verify_post.py:168, CWE-79 markup injection)** — *feeds A25, same sink.*
Oldest edit `diff` is the raw body snapshot → `reconstruct_original` → `original_body` → verbatim archival post. Bounded for CWE-400 (truncation) but content is unescaped. No INJ sink other than the post.

### A25 — `snapshot` → `original_body` (`_body_reconstruct.py:75-92`)
**CANDIDATE (A25, verify_post.py:150-170, CWE-79 markup injection / spoofing).**
- Gate 0: posting a comment is intended, but reposting attacker content verbatim under the bot identity with only an attribution banner is not a designed feature — not eliminated.
- Gate 1: reachable — `post_disposition` ← `_post_dispositions` (`verify.py:1144`), production.
- Gate 2a: attacker-controlled (issue body / edit history authored by the malicious issue author).
- Gate 2b: **WEAK** — only `_ARCHIVAL_HEADER` banner prepended (`verify_post.py:168`); body appended with **no escaping**. GitHub markdown strips `<script>`, so no DOM XSS, but markup/link/fake-banner content injection under the agent's identity survives.
- Gate 3: new capability = attacker-authored markdown rendered under the **bot's** GitHub identity (attribution spoofing / phishing links), beyond what the attacker posts as themselves.
- Severity: **Medium** (no script execution on GitHub; phishing/spoofing enabler, requires reader interaction).

### A26 — `vulnfix_key/finding_id/results_dir` markers (`verify_extract.py:117-145`)
**SAFE.** All three are extraction-hardened:
- `vulnfix_key` = `[0-9a-f]{16}`, `finding_id` = `VULN-\d{3}` — type-constrained.
- `results_dir` = `_RE_RESULTS_DIR` (`[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+`) + `_RESULTS_DIR_FORBIDDEN` (`..`,`/`,`\`) post-check (`verify_extract.py:136-140`). Downstream `stage_report` `copytree(destination_dir/results_dir_name)` and `rglob(results_dir_name)` (`issues_remote_report.py:247`) receive a value with **no path separators, no `..`, no glob metachars** — path traversal (CWE-22, VULN-004) is blocked at extraction. Boundary confirmed to hold.
- Note: VULN-005/006 (marker→finding authenticity, CWE-345) is a documented accepted-risk (`verify_resolve.py:218-232`); that is an authenticity/trust concern (CROSS-CLASS NAV, CWE-345), not an INJ sink — re-confirmed the path-traversal boundary is intact.

### A30 — `repo_hint/claim_excerpt/reason` (`verify_refs.py:145-199`)
**SAFE (SSRF/path-traversal guards effective).**
- `repo_hint` → `resolve_repo_hint` (`verify_resolve.py:63-100`): URL-shaped hints resolve only if host ∈ `allowed_hosts` allow-list; non-URL hints resolve only via operator `repo_aliases`. Attacker cannot steer the clone to an arbitrary/internal host (CWE-918 guarded). Token attachment scoped by `allowed_token_path_prefixes` (CWE-441).
- `repo_hint` → `_sanitize_clone_subdir` (`verify.py:1036-1063`): non-`[A-Za-z0-9-_]` → `_`, dot-only rejected → traversal blocked.
- `claim_excerpt/reason` → `comments.md` prose (LLM data), no INJ sink.

### A32 — `preflight_text` concat bodies (`verify.py:921-952`)
**NO-MATCH (INJ).** Concatenated comment bodies fed to the Haiku extractor LLM (`_llm.call_json`). Boundary tokens neutralized via `_neutralize_preflight_body`. This is LLM prompt content (prompt-injection concern, out of INJ class), not a SQL/command/path/URL/HTML code sink.

### A33 — `entry.verdict/issue_comment/finding_id` (`verify.py:1096-1123`)
**CANDIDATE (A33, verify_post.py:150-157, CWE-79 markup injection).**
`issue_comment` (LLM output steered by attacker comments) → `_render_verdict_comment` → `post_comment` **verbatim** below the banner, no escaping (`verify_post.py:80,150-157`). Same sink/fix as A25 but a distinct source (LLM disposition vs. reconstructed body). Gates mirror A25: reachable, attacker-influenceable, only banner mitigation. Severity **Medium**.
`verdict` → drives reopen PATCH (state action) and `finding_id` → dict lookup — **CROSS-CLASS (A33, verify.py:1096-1123 / verify_post.py:190, suspected NAV/LOG, CWE-290 verdict-steering)**; not an INJ sink.

### A34 — `parse_issue_url` → `owner/repo/number/host` (`_github_verify.py:123-182`)
**DESIGN-INTENT / not attacker-controlled.** The issue URL is the **operator's** CLI target (semi-trusted operator, not the malicious issue author). `number` is int-validated (`>0`); `owner/repo` come from `path.split('/')` (cannot contain `/`) and select the GitHub target the operator asked for — interpolation into `api_base(host)/repos/{owner}/{repo}/...` is intended target selection (Gate 0). Host is likewise operator-chosen. No attacker-controlled crossing of a trust boundary here.

### A36 — `Link` header `next_url` (`_github_verify.py:384-395`)
**SAFE.** `_next_link` extracts the `rel="next"` URL from the response of the **operator-specified GitHub host** and follows it with the auth token attached. Origin is GitHub-controlled, not attacker-redirectable (attacker authors issue content, not GitHub's HTTP response headers). Gate 2a eliminates: not attacker-controlled. CWE-400 bounds (page/byte caps) already in place. Confirmed host is not attacker-redirectable.

## Summary
| Input | Disposition | Sink / class |
|-------|-------------|--------------|
| A5  | DESIGN-INTENT | operator target fetch |
| A22 | CANDIDATE (→A25 sink) + NO-MATCH (title/state) | verify_post.py:168 CWE-79 |
| A23 | NO-MATCH (INJ) | LLM/comments.md data |
| A24 | CANDIDATE (→A25 sink) | verify_post.py:168 CWE-79 |
| A25 | **CANDIDATE** | verify_post.py:150-170 CWE-79 markup injection, Medium |
| A26 | SAFE | markers hardened (CWE-22 blocked); CROSS-CLASS(NAV,CWE-345) authenticity noted |
| A30 | SAFE | SSRF/traversal guards effective |
| A32 | NO-MATCH (INJ) | LLM prompt content |
| A33 | **CANDIDATE** + CROSS-CLASS(NAV/LOG,CWE-290) | verify_post.py:150-157 CWE-79 markup injection, Medium |
| A34 | DESIGN-INTENT | operator target, not attacker-controlled |
| A36 | SAFE | GitHub-controlled origin |

**Net INJ candidates:** one shared verbatim-post markup-injection sink (`verify_post.py:150-170`, CWE-79/spoofing, Medium) reached by A25 (+A22/A24 body path) and A33 (`issue_comment`). All path-traversal / SSRF / query sinks are hardened. Cross-class: A26 (NAV CWE-345 authenticity), A33 verdict-steering (NAV/LOG CWE-290).
