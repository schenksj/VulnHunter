# SG-2 (verify flow) — Partition Data

Target repo: /Users/schenksj/tmp/x/vulnhunter (vulnhunter-agent package under `vulnhunter-agent/agent/`).
Entry point: `python -m agent --mode=verify <issue-urls...>`. Marker: PRODUCTION (currently
un-runnable due to D-0 — config.py SyntaxError; audit code as-written, not as-executed).
Read-only audit: do NOT modify target files or run exploit code.
Ignore: scan results dirs (`*_VULNHUNT_RESULTS_*`, `eval_rep/`), tests, docs, vendored code.

## Assigned Inputs

| # | Source | Location | Variable | Trust |
|---|---|---|---|---|
| 2 | CLI args (issue URLs) | agent/__main__.py:110,1135 | `args.targets` → `issue_urls` | operator |
| 3 | CLI arg | __main__.py:253-257 | `args.commit` (SHA regex-validated at clone.py:28,205) | operator |
| 6 | Config TOML file | agent/config.py:392-402 | `raw` | operator |
| 7 | Env vars `VULNHUNT_*` etc. | config.py:324,371,426 | env overrides | operator |
| 8 | GitHub issue bodies (markers `vulnfix-key`, results-dir name) | agent/verify_extract.py:88-144 | `results_dir`, markers | **attacker-data** |
| 9 | GitHub issue comments (cross-repo hints) | agent/verify_refs.py:109-161 → verify_resolve.py:63-100 | `repo_hint` strings | **attacker-data** |
| 11 | GitHub timeline events / edit diffs | agent/_github_verify.py:195-591 (bounded by config.py:264-270) | comment/event payloads | **attacker-data** |
| 13 | Downloaded published report content | agent/issues_remote_report.py:81-256 | `DownloadedReport.path` | attacker-data (via publish dest) |
| 16 | Broker token files `scan.json`/`reports.json` | agent/token_client.py:96-112 | `data["token"]` | privileged-local |
| 17 | OAuth token endpoint response | agent/auth.py:80-113 | `body["access_token"]` | operator-configured endpoint |

## File Scope

agent/verify.py, verify_refs.py, verify_resolve.py, verify_extract.py, verify_runner.py,
verify_post.py, _github_verify.py, clone.py, issues_remote_report.py

## Shared Infrastructure (catalog)

| Module | Role | Files |
|---|---|---|
| Config loader | env/TOML resolution | agent/config.py (**BROKEN — live SyntaxError at lines 775-783, defect D-0; entire agent package unimportable; every guard it defines is inactive**) |
| Auth/token providers | Anthropic + GitHub tokens | agent/auth.py, agent/token_client.py |
| URL/token helpers | inject/redact | agent/_url.py |
| GitHub API base + owner/repo parse | URL building | agent/_github.py, agent/_github_verify.py |
| LLM wrapper | call_json, cost, retries | agent/_llm.py |
| Audit emitter | JSONL audit/findings | agent/audit.py, agent/audit_extract.py |

## Threat Model

- No app-layer auth; attacker = author of a GitHub issue/comment/timeline event the operator
  verifies, or of content at a publish destination the agent downloads.
- Attacker controls: #8, #9, #11, #13 (content-side); #2,#3,#6,#7 only if operator-adjacent.
- Authenticity of GitHub content explicitly NOT bound (verify_resolve.py:218-232 — documented
  accepted risk; do not re-litigate unless a NEW capability beyond the documented one results).
- Trust boundaries: GitHub content → agent (results-dir regex + `_RESULTS_DIR_FORBIDDEN`
  tokens; repo-hint host allow-list; size caps config.py:264-270 — ALL config-defined,
  currently INACTIVE per D-0); attacker hint → `git clone` (clone.py: `--` separator,
  option-like rejection, SHA regex, token host+path scoping); agent → GitHub API
  (token_client.py host match + path-prefix); LLM ↔ attacker content (delimiters; JSON-schema
  coerce; regression tests verify_001-013).
- Gate 3 baseline: attacker can have content read by the verify pipeline. Nothing more.

## Phase 1 Priority Hints for This Partition

- #8: attacker-controlled `results_dir` → stage_report/copytree — CWE-22 re-check of
  `_RESULTS_DIR_FORBIDDEN` (bypasses: absolute paths, `..` variants, symlinks, case,
  trailing separators, URL-encoding); CWE-345 unauthenticated marker binding is documented
  accepted-risk — only report if a bypass yields MORE than the documented capability.
- #9: `repo_hint` → clone_additional_repo — SSRF allow-list bypass attempts (host parsing
  edge cases: userinfo `evil.com@allowed.com`, port, case, trailing dot, `git@` scp form,
  scheme confusion).
- Token redaction: `git` stderr on failure paths (clone.py:135, issues_remote_report.py:73-77).
- D-0: config.py SyntaxError disables size caps, allow-lists, and token path prefixes defined
  there — evaluate every config-defined guard as INACTIVE.
