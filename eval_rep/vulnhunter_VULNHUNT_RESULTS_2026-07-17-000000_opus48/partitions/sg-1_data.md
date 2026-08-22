# SG-1 — scan/clone (App 1: vulnhunter-agent)

**Entry point:** `agent --mode=scan <repo-url>` (agent/__main__.py)
**Target codebase root:** `/Users/schenksj/tmp/x/vulnhunter`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 1 | CLI positional (repo URL) | agent/__main__.py:797 | `repo_url` | O |
| 3 | CLI flags (model, clone-dir, commit, repo-property, enable-bash, …) | agent/__main__.py:82-372 | `args.*` | O |
| 4 | Target repo clone (URL→dirname derivation) | agent/clone.py:44-81 | `repo_url`,`_derive_repo_name` | O url / A repo |
| 5 | Cloned repo README.md (→ Haiku extractor prompt) | agent/issues_extract.py:195-206 | `content` | A |
| 6 | Clone `poc/`+`exploit_tests/` filenames (VULN-id enum) | agent/issues_extract.py:134-146; audit_extract.py:38-57 | iterdir | A |
| 7 | `*_VULNHUNT_RESULTS_*` dir discovery in clone | agent/runner.py:228-244,411-431 | `_find_results_dir` | A |
| 8 | LLM-extracted Finding fields (title/cwe/location/root_cause/…) | agent/issues_extract.py:149-179 | `_coerce_finding` | A-der |
| 9 | Clone git metadata (`remote get-url`, branch, HEAD) | agent/runner.py:256-328 | `_git_context` | A (.git in clone) |
| 18 | GitHub repo custom properties → audit findings | agent/repo_properties.py:83-235 | `fetch_from_github` | S |
| 19 | Open issues for dedup (title/body/labels → dedup LLM) | agent/issues_fetch.py:55-183; issues_dedup.py:99-162 | `fetch_open_issues_with_label` | A |
| 20 | Config + env (`VULNHUNT_*`) | agent/config.py:392-872 | `load_config` | O |
| 21 | Broker token files `scan.json`/`reports.json` | agent/token_client.py:96-112 | `_read_token_field` | L |
| 22 | `--commit` SHA → fetch/checkout | agent/verify.py:132; clone.py:170-290 | `commit` | O (hex-validated) |

## App-Specific Files
agent/__main__.py, clone.py, runner.py, issues_extract.py, issues_fetch.py, issues_dedup.py, issues_render.py, issues.py, publish.py, audit_extract.py, repo_properties.py, manifest.py

## Shared Nodes Used
config, _url, _github, auth/token_client, _llm, audit

## Threat Model
No inbound network listener; CLI invoked by operator. Attacker controls target-repo
file contents/filenames/.git metadata (#4-9), and open GitHub issue threads (#19).
No app-layer auth; token-attach scoped by host+path in `_url.inject_token`
(agent/_url.py:80-126). Attacker baseline: can get their own repo cloned+scanned and
author a GitHub issue. Attacker does NOT control operator tokens, config allowlists.

## Priority Candidates for this SG
- Unsanitized machine-marker/agent fields in issue markdown (issues_render.py:154-160).
- config.py:775-783 possible syntax break in `token_path_prefixes` (would disable scoping).
