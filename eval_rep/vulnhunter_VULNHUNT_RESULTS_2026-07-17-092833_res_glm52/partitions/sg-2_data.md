# Partition SG-2 (agent verify) — Trace Agent Data

**Partition ID**: SG-2 (agent verify)
**Entry point**: `agent/__main__.py --mode=verify` (`_amain_verify`→`verify.run_verify`)
**Trust model (from Phase 1)**: App-layer auth = NONE, caller-identity binding = NONE,
per-resource authorization = NONE. Highest-reachability attacker = an unauthenticated
external party who can post issues/comments on a target GitHub repo (verify mode reads
their bodies/comments/edit-diffs), or who controls published reports. Operator CLI/env/config
is local-trust.
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`

## Assigned inputs (trace ALL)

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 2 | CLI positional (issue URLs) | `agent/__main__.py:110` (`targets`) | `issue_urls` | local |
| 3 | CLI flag (--config/--model/--clone-dir/--commit/--scan-id/...) | `agent/__main__.py:123,131,142,196` | flags | local |
| 4 | CLI flag `--repo-property NAME=VALUE` | `agent/__main__.py:363` | `repo_property` | local |
| 6 | env vars `VULNHUNT_*` + TOML | `agent/config.py:324,371` | tokens,model,paths,aliases | local |
| 7 | env `ANTHROPIC_API_KEY` | `agent/config.py:426` | `api_key` | local |
| 8 | broker token files `scan.json`/`reports.json` | `agent/token_client.py:97,106` | `token` | local (parent process) |
| 9 | GitHub issue body (REST) | `agent/_github_verify.py:259` | `issue.body` | external-issue |
| 10 | GitHub issue title/state/html_url | `agent/_github_verify.py:258,261` | `title`,`state`,`html_url` | external-issue |
| 11 | GitHub comments (paginated) | `agent/_github_verify.py:299` | `body` (per comment) | external-issue |
| 12 | GitHub issue events | `agent/_github_verify.py:360` | `event`,`actor`,`commit_id` | external-issue |
| 13 | GraphQL userContentEdits diff | `agent/_github_verify.py:505` | `diff` (body snapshots) | external-issue |
| 14 | issue-body markers (vulnfix-key/finding-id/results-dir) | `agent/verify_extract.py:117-145` | `results_dir`,`finding_id` | external-issue |
| 15 | developer comment `repo_hint` (via Haiku) | `agent/verify_refs.py:182` → `agent/verify.py:998` | `hint` | external-issue |
| 17 | GitHub custom-property values | `agent/repo_properties.py:182,219` | `RepoProperties.values` | external-issue |
| 19 | downloaded report dir name (`results_dir_name`) | `agent/verify_resolve.py:236` | `results_dir_name` | external-issue (marker) |

## File scope (app-specific; production only)

`agent/__main__.py`, `agent/verify.py`, `agent/_github_verify.py`, `agent/verify_extract.py`,
`agent/verify_resolve.py`, `agent/verify_refs.py`, `agent/verify_runner.py`,
`agent/verify_post.py`, `agent/_body_reconstruct.py`, `agent/clone.py`,
`agent/issues_remote_report.py`, `agent/_llm.py`. Plus shared infra modules below.

## Shared infrastructure nodes

config (`agent/config.py`), token_client (`agent/token_client.py`), auth (`agent/auth.py`),
build_settings (`agent/build_settings.py`), _url (`agent/_url.py`), _github (`agent/_github.py`),
_llm (`agent/_llm.py`), _stream_events (`agent/_stream_events.py`), _transient (`agent/_transient.py`).

## Relevant trust boundaries (Phase 1)

- GitHub REST/GraphQL → agent: `agent/_github_verify.py:240-585`; CWE-400 caps
  (`max_comment_pages`, `max_timeline_bytes`, `max_edit_diff_bytes`); response-code checks; `_coerce`.
- Issue body → machine markers: `agent/verify_extract.py:109-145` — regex-anchored markers;
  `results_dir` constrained to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_…` + `..`/`/`/`\` rejection
  (hardened baseline).
- Attacker comment → LLM: `agent/verify_extract.py:58-70,243-326`; `agent/verify_refs.py:132-139`;
  `agent/verify.py:921-971` — `BEGIN/END UNTRUSTED` markers; `_neutralize_markers`/
  `_neutralize_preflight_body` substitute boundary tokens in user content.
- repo_hint → clone URL: `agent/verify_resolve.py:63-100` — SSRF host allow-list
  (`allowed_hosts` set membership); no URL inference; alias-only fallback.
- additional-repo clone token: `agent/clone.py:80-126` + `agent/_url.py:80-126` — confused-deputy
  guard (host match + `_path_is_authorized` prefix match; empty prefix → no token).
- commit SHA → git argv: `agent/clone.py:205-208,250-276` — `_COMMIT_SHA_RE` + `_reject_option_like` + `--`.
- verify mode locked to read-only envelope (`verify_runner.py:75-82`, no Bash).
- token broker file → bearer: `agent/token_client.py:96-112` — request-boundary `BrokerTokenAuth`.
- TLS: `agent/auth.py:37-42` — `resolve_verify` returns `ssl_cert_path` or `True`, never `False`.

## Phase 1 candidate leads in this partition (verify or refute; do NOT inherit as findings)

- C-14 [external-issue→prompt-injection] `agent/issues_extract.py:200-206`,
  `verify_refs.py:132-139`, `verify_extract.py:243-326`: external text interpolated into LLM
  prompts. Confirm neutralization is exhaustive (all boundary tokens, preflight + skill-side)
  and no attacker text can terminate the untrusted region early.
- C-16 [external/MITM→CWE-345/287] `agent/__main__.py:583,602`
  (`_preflight_standalone_tokens` / `_is_pat_on_app_endpoint`): preflight accepts a token as
  valid on 200, 404, OR a 401/403 whose response **body contains the substring**
  `_PAT_ON_APP_ENDPOINT_MARKER`. No cryptographic verification. An intermediary shaping the
  403 body can make a token GitHub would reject pass preflight. Trace who can influence the
  path between the agent and `api.github.com`/`api_base(host)` (proxy config,
  `tls.ssl_cert_path`, `no_proxy`).
- C-18 [privilege] `agent/_llm.py:275`: `permission_mode="bypassPermissions"` on one-shot
  LLM call, scoped to empty-tool session (`tools=[]`, `allowed_tools=[]`, cwd=tempdir).
  Confirm enforced on every `_llm.call_json*` path, cannot be widened by config.
- C-17 [local→CWE-88] `agent/issues_remote_report.py:69,112-131,217-236`: `_run` git helper
  passes `authed_url` + `sparse_path` into git argv without `_reject_option_like` + `--`.
