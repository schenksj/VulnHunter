# SG-2 NAV trace results

Scope: `verify.py`, `_github_verify.py`, `_body_reconstruct.py`, `verify_extract.py`,
`verify_refs.py`, `verify_resolve.py`, `verify_runner.py`, `verify_post.py`,
`clone.py`, `issues_remote_report.py`. Read-only; PoCs/tests not executed.

## Dispositions

- NO-MATCH (input #2) → issue URLs select which closed issues to verify; owner/repo/number
  feed REST paths for the operator's own scan token. No NAV sink (no ID/authz decision on principals).
- SAFE (input #4) → `commit` is SHA-validated (`clone.py:205-208`, hex 7-40) and only pins the
  operator's own target checkout; `no_post`/`no_reopen` only suppress mutations. Operator-local.
- SAFE (input #5) → audit identity/property overrides stamp operator's own audit records only.
- SAFE (input #6) → env overlay supplies operator credentials/config; not attacker-reachable.
- SAFE (input #7) → TOML config is operator-authored trust root (`repo_aliases`, allow-lists).
- DESIGN-INTENT (input #12) → `vulnfix-key`/`finding-id`/`results-dir` markers select which scan
  report to verify; marker regex + `..`/`/`/`\` rejection (`verify_extract.py:88-95,136-140`)
  blocks traversal, and skewing to another report is the documented accepted risk
  (`verify_resolve.py:218-232`, wrapper owns authorship). Not a NAV authz bypass in-app.
- CROSS-CLASS (input #13, sink `verify_refs.py:145` LLM prompt, suspected class: LOG/INJ) →
  comment bodies enter Haiku extractor prompt with only COMMENTS-boundary neutralization
  (`verify.py:966-971`); prompt-injection shaping of extracted `repo_hint` is INJ/LOG-class,
  and NAV impact is contained by SSRF/token guards below. NAV: SAFE otherwise.
- SAFE (input #14) → diffs only reconstruct the original body for marker extraction; no
  auth/identity/token sink reached.
- SAFE (input #15) → `event`/`actor`/`commit_id` feed narrative timestamps only; narrative
  builder uses `created_at` (`verify_extract.py:194-237`); no reopen/state decision reads them.
- SAFE (input #16) → `hint→URL` resolution gated by SSRF allow-list
  (`verify_resolve.py:89-99`) + exact-alias match; non-listed hosts return None.
- NO-MATCH (input #20) → LLM JSON coerced to `{claim_excerpt, repo_hint, reason}`
  (`verify_refs.py:164-199`) and re-resolved through the same allow-list; no NAV sink directly.
- SAFE (input #21) → repo-property values are metadata tags on findings records; precedence
  CLI-over-GitHub (`repo_properties.py:61-80`); no authz decision consumed.
- SAFE (input #22) → git remote metadata selects operator's own target clone; no principal selection.
- SAFE (input #23) → broker token files supply operator's own scan/reports tokens; privileged origin.
- SAFE (input #24) → OAuth token response mints operator's own model credential; internal IdP.
- SAFE (input #26) → additional-repo checkout URL attacker-influenced BUT token attachment scoped
  by `authorized_token_path_prefixes` + `_path_is_authorized` equality-or-`prefix + "/"`
  (`_url.py:63-77,80-126`); empty tuple attaches no token. Confused-deputy contained.

### CANDIDATE

#### [VULN-001] Attacker-steered issue reopen via narrative-influenced verdict
- **Input**: #13: GitHub issue comments (untrusted commenter)
- **Class**: CWE-639: Authorization Bypass Through User-Controlled Key (reopen action keyed off attacker-influenceable verdict)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/verify_post.py:190-199` (`reopen_issue` PATCH `state=open`), driven by `verify.py:1087-1166` disposition fan-out
- **Gate 0 (intended behavior?)**: No. Reopening genuinely unfixed issues is intended, but the trigger (verdict enum) is steerable via attacker-authored narrative; residual risk is self-documented (`verify_post.py:69-72`, `verify_resolve.py:218-232`).
- **Gate 1 (reachable?)**: Yes — production `--mode=verify` path: fetch → skill → `post_disposition` → `reopen_issue`.
- **Gate 2a (attacker-controlled?)**: Yes — any party able to comment on in-scope issues feeds `comments.md` (untrusted block) → skill verdict → reopen set `{NOT_FIXED, PARTIAL, INCONCLUSIVE}`.
- **Gate 2b (sanitization?)**: No code-level guard: attribution banner (`verify_post.py:55-80`) frames prose but does not constrain the verdict enum; no author/collaborator check in-app (wrapper's job per `verify_resolve.py:218-232`).
- **Gate 3 (new capability?)**: Yes — attacker causes state-changing action (issue reopen) on issues they could comment on but not otherwise transition; no same-outcome path cited.
- **Entry Point**: `--mode=verify <issue-url>...` full pipeline
- **Data Flow**: `list_comments` (`_github_verify.py:268-330`) → `build_narrative`/`render_comments_file`
  (`verify_extract.py:194-326`) → skill verdict → `post_disposition` (`verify_post.py:107-221`)
  → `reopen_issue` PATCH (`_github_verify.py:568-585`)
- **Root Cause**: Reopen decision trusts an LLM verdict derived from unauthenticated developer narrative without an authorship/authorization binding in-process.
- **Exploitability**: Moderate — requires comment access on a closed /vulnhunt issue in a verify batch; yields issue-state churn (reopen), not code execution.

## Mandatory post-trace checks

- Authorization helper coverage: no `Can*`/`Has*Permission`/`require*Role` helpers exist in this
  partition; auth is token possession (scan token) + wrapper-owned authorship. No CWE-862 gap to emit.
- Request Body Gate (CWE-915): N/A — no DTO/body-to-persistence mapping in scope.
- Resource ID Gate (CWE-639): applied above — issue numbers/owner/repo scope the operator's own
  verify run (homogeneity enforced, `verify.py:622-640`); the one cross-principal state change is
  the reopen candidate above.
- Absent-input analysis: open issues are skipped (`verify.py:507-518`); no security check is gated on
  presence of an attacker-omittable field that fails open. `commit=None` falls back to HEAD clone —
  operator's explicit default, not a bypass.
- Multi-auth branches: single auth path (scan bearer token); no weaker-credential branch.
