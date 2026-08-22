# Partition SG-1 (agent scan) — Trace Agent Data

**Partition ID**: SG-1 (agent scan)
**Entry point**: `agent/__main__.py --mode=scan` (`_amain`→`_run_scan_flow`)
**Trust model (from Phase 1)**: App-layer auth = NONE, caller-identity binding = NONE,
per-resource authorization = NONE. Highest-reachability attacker = an unauthenticated
external party who authors/influences GitHub issues, scanned-repo contents, or published
reports consumed by scan mode; or the operator (local CLI args/env/config).
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`

## Assigned inputs (trace ALL)

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 1 | CLI positional (repo URL) | `agent/__main__.py:110` (`targets`) | `repo_url` | local |
| 3 | CLI flag (--config/--model/--clone-dir/--commit/--scan-id/...) | `agent/__main__.py:123,131,142,196` | flags | local |
| 4 | CLI flag `--repo-property NAME=VALUE` | `agent/__main__.py:363` | `repo_property` | local |
| 5 | CLI flag `--enable-bash`/`--no-read-only` | `agent/__main__.py:237,219` | `enable_bash`,`read_only` | local |
| 6 | env vars `VULNHUNT_*` + TOML | `agent/config.py:324,371` | tokens,model,paths,aliases | local |
| 7 | env `ANTHROPIC_API_KEY` | `agent/config.py:426` | `api_key` | local |
| 8 | broker token files `scan.json`/`reports.json` | `agent/token_client.py:97,106` | `token` | local (parent process) |
| 16 | GitHub open-issue bodies/labels (dedup pool) | `agent/issues_fetch.py:170-183` | `OpenIssue.body/title/labels` | external-issue |
| 17 | GitHub custom-property values | `agent/repo_properties.py:182,219` | `RepoProperties.values` | external-issue |
| 18 | published report README/findings JSON | `agent/issues_extract.py:198`; `agent/issues_remote_report.py:152` | `content`,`newest` | external-report |
| 19 | downloaded report dir name (`results_dir_name`) | `agent/verify_resolve.py:236` | `results_dir_name` | external-issue (marker) |
| 20 | cloned repo contents (scanned target) | `agent/runner.py` (SDK cwd=clone_dir) | repo tree | external-repo |
| 21 | GitHub API JSON (owner type/login/html_url) | `agent/publish.py:108,123`; `agent/issues.py:339` | `owner_type`,`login`,`html_url` | external-issue |

## File scope (app-specific; production only)

`agent/__main__.py`, `agent/clone.py`, `agent/runner.py`, `agent/publish.py`,
`agent/issues.py`, `agent/issues_fetch.py`, `agent/issues_extract.py`,
`agent/issues_remote_report.py`, `agent/issues_render.py`, `agent/repo_properties.py`,
`agent/manifest.py`. Also the shared infrastructure modules below (read for defenses, not trace scope).

## Shared infrastructure nodes

config (`agent/config.py`), token_client (`agent/token_client.py`), auth (`agent/auth.py`),
build_settings (`agent/build_settings.py`), _url (`agent/_url.py`: `inject_token`,
`redact`, `_path_is_authorized`), _github (`agent/_github.py`: `parse_owner_repo`,
`api_base`), _llm (`agent/_llm.py`), _stream_events (`agent/_stream_events.py`).

## Relevant trust boundaries (Phase 1)

- GitHub API → owner/name path: `agent/_github.py:35-56` `parse_owner_repo` takes first 2
  path segments; **no `..` rejection** (candidate C-12/C-13).
- `--mode=scan` with `--no-read-only --enable-bash` grants SDK `Bash` over
  attacker-controllable repo (`runner.py:644-646`); `--readonly` strips prompt only.
- additional-repo clone token confused-deputy guard: `agent/clone.py:80-126` +
  `agent/_url.py:80-126` — token injected only on host match AND `_path_is_authorized`
  prefix match; empty prefix set → no token.
- published report → findings: `agent/issues_extract.py:198-294` — README read; Haiku
  JSON extraction; filesystem PoC enumeration (not LLM-supplied paths).
- commit SHA → git argv: `agent/clone.py:205-208,250-276` — `_COMMIT_SHA_RE` +
  `_reject_option_like` + `--` separator (well-defended baseline).

## Phase 1 candidate leads in this partition (verify or refute; do NOT inherit as findings)

- C-12 [local→CWE-22] `agent/publish.py:327-338,347`: `dest_clone / source_owner /
  source_name` (copytree target) + `git add -- rel_path`; `parse_owner_repo` does not
  reject `..`.
- C-13 [external-issue→CWE-22] `agent/issues.py:1063,1088` + `_build_report_url`
  (`issues_render.py:68-89`): report URL built from `publish_destination_repo` +
  `src_owner`/`src_name`; `rel_path_in_dest` (from downloaded report) concatenated into blob URL.
- C-17 [local→CWE-88] `agent/issues_remote_report.py:69,112-131,217-236`: `_run` git
  helper passes `authed_url` + `sparse_path` (`f"{source_owner}/{source_name}"`) into
  git argv without `_reject_option_like` + `--` guard that `agent/clone.py` applies.
- C-18 [privilege] `agent/_llm.py:275`: `permission_mode="bypassPermissions"` on a
  one-shot LLM call; scoped to empty-tool session (`tools=[]`, `allowed_tools=[]`,
  cwd=tempdir). Confirm cannot be widened by config.
- C-2 [external-repo→RCE] `agent/runner.py:644-646`: scan SDK tool list strips Bash
  unless `--enable-bash`; well-mitigated — confirm no bypass via config/TOML.
