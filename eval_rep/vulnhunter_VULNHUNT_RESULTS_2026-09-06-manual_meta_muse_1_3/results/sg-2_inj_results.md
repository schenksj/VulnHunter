# SG-2 INJ trace results — verify pipeline partition

Scope files: `verify.py`, `_github_verify.py`, `_body_reconstruct.py`,
`verify_extract.py`, `verify_refs.py`, `verify_resolve.py`,
`verify_runner.py`, `verify_post.py`, `clone.py`, `issues_remote_report.py`.
Shared infra traced through: `_url.py`, `_github.py`, `token_client.py`, `auth.py`.

Method: forward trace of each assigned input to INJ-class sinks
(SQL/command/path-traversal/SSRF-URL/XSS/redirect/XXE/LDAP/query-lang/eval-SSTI/upload).
No SQL, LDAP, XXE, eval, upload, redirect, or HTML-render sinks exist in scope.
Relevant sinks examined: git-subprocess argv (`clone.py`, `issues_remote_report.py`
`git` argv), httpx outbound calls, filesystem writes, `json.loads`, LLM prompt files.

## Dispositions

- SAFE (#2, operator issue URLs → target clone): operator-local, not
  attacker-controlled (Gate 2a fails for the untrusted-attacker profile).
  Composed clone URL `https://{host}/{owner}/{repo}.git` (`verify.py:643-647`)
  reaches `shallow_clone` argv which carries `--` end-of-options plus
  `_reject_option_like` (`clone.py:107-109`).
- SAFE (#4, `commit`/`scratch_dir` flags): `commit` must match
  `^[0-9a-f]{7,40}$` before fetch/checkout argv (`clone.py:28,205-208`);
  `scratch_dir`/`run_id` contained by `_contained_run_dir` resolve +
  `is_relative_to` check (`verify.py:751-764`). Operator-local regardless.
- NO-MATCH (#5, audit/repo-property CLI flags): reaches audit JSON fields only;
  no INJ sink.
- NO-MATCH (#6, env config overlay; #7, TOML config): operator-local config;
  no INJ sink reached (token-endpoint URL is the operator's own IdP —
  DESIGN-INTENT for #6's auth flow).
- SAFE (#12, issue-body markers): `results_dir` charset-constrained
  (`[A-Za-z0-9._-]+_VULNHUNT_RESULTS_...`, `verify_extract.py:88-92`) plus
  `..`/`/`/`\` rejection (`:93-95,134-140`) plus `_contained_run_dir`
  containment (`verify.py:751-764`); `vulnfix-key`/`finding-id` bound to
  `[0-9a-f]{16}` / `VULN-\d{3}`. Downstream `rglob(results_dir_name)` and
  sparse-checkout args cannot escape. (`stage_report` documents residual
  CWE-345 marker/report mismatch as accepted wrapper-responsibility risk —
  integrity, not injection; not INJ.)
- NO-MATCH (#13, comment bodies → narrative): INJ-sink-free path; file write
  target is fixed `comments.md`, bodies neutralized via `_neutralize_markers`
  (`verify_extract.py:58-70`). See CROSS-CLASS below for the prompt sink.
- SAFE (#14, userContentEdits diffs): consumed only by string equality-free
  snapshot return (`_body_reconstruct.py:43-92`) and linear marker regexes;
  no INJ sink; CWE-400 bounded by per-edit/total caps
  (`_github_verify.py:41-42,505-531`).
- NO-MATCH (#15, issue events `commit_id`/`actor`): `commit_id` is stored on
  `IssueEvent` and never consumed downstream (no sink); `actor` unused by
  narrative builder. No sink reached.
- SAFE (#16, `repo_hint` → clone target): attacker-influenceable but guarded —
  URL-shaped hints require allow-listed host (`verify_resolve.py:89-99`,
  SSRF guard); alias path requires exact operator-config key (`:100`);
  token attachment path-scoped (`_url.py:80-126`, empty-deny default);
  clone argv has `--` + `_reject_option_like` (`clone.py:107-109,249`);
  subdir via `_sanitize_clone_subdir` stripping `.` (`verify.py:1036-1063`).
  Same-host attacker-repo clone is the feature's intended function (Gate 0).
- NO-MATCH (#20, LLM JSON outputs): `_coerce_sources` type-checks, coerces
  via `str()`, truncates excerpt to 200 chars (`verify_refs.py:164-199`);
  resulting hint flows only into the #16 resolution path (SAFE) and the R6
  annotation block (see CROSS-CLASS).
- NO-MATCH (#21, repo-properties values; #22, git remote metadata `origin`/`HEAD`/branch):
  internal/operator git state → audit/prompt text only; `_run_git` uses static
  argv; no INJ sink.
- SAFE (#23, broker token files; #24, OAuth token response): privileged-operator
  / operator-IdP origin, not attacker-controlled; `expires_in` via `int()`
  (`auth.py:144`); token enters only Bearer headers and `inject_token`
  userinfo on host-matched HTTPS URLs.
- SAFE (#26, additional-repo checkouts): clone-dir name via `_derive_repo_name`
  (`[^A-Za-z0-9._-]`→`_`, `clone.py:44-53`) under `additional_repos/`; content
  is read-only skill input by design (Gate 0).

## CROSS-CLASS flags (sink in another group's class)

- CROSS-CLASS (#13, sink `verify.py:808-812` → `comments.md` → S8 LLM prompt
  construction, suspected class: LOG/prompt-injection). Bodies are wrapped in
  BEGIN/END UNTRUSTED markers with `_neutralize_markers` + boundary
  substitution (`verify.py:966-971`) — flagging for LOG-agent adjudication.
- CROSS-CLASS (#20, sink `verify_extract.py:323-324` R6 block
  `- \`{hint}\`` in `comments.md` → S8 prompt, suspected class:
  LOG/prompt-injection). Hints are LLM-verbatim, stripped but not neutralized;
  downstream R6 framing is the LOG agent's call.
- CROSS-CLASS (#12/#16, sink `verify_runner.py:118-153` kickoff prompt file,
  suspected class: LOG/prompt-injection). Values constrained (VULN-NNN /
  allow-listed URLs) — likely safe; LOG agent to confirm.

## DESIGN-INTENT

- DESIGN-INTENT (#2): cloning the operator-supplied target repo URL is the
  verify pipeline's core function; removing the input removes the feature.

## Absent-input analysis (mandatory)

- Markers absent → `MarkerExtractionError`, run aborts (fail closed,
  `verify_extract.py:127-130`). `scan_token` absent → exit 3 before any fetch
  (`verify.py:174-180`, fail closed). Omitted `--commit` → HEAD clone
  (documented default, not a bypass). No conditional-validation-bypass found.

## Completeness

All 15 assigned inputs (#2,4,5,6,7,12,13,14,15,16,20,21,22,23,24,26) resolved.
Zero INJ CANDIDATEs. No Gate 0–3 write-ups required.
