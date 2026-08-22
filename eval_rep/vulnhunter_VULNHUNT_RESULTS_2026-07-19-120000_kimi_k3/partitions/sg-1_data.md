# SG-1 (scan flow) — Partition Data

Target repo: /Users/schenksj/tmp/x/vulnhunter (vulnhunter-agent package under `vulnhunter-agent/agent/`).
Entry point: `python -m agent --mode=scan <repo-url>`. Marker: PRODUCTION.
Read-only audit: do NOT modify target files or run exploit code.
Ignore: scan results dirs (`*_VULNHUNT_RESULTS_*`, `eval_rep/`), tests, docs, vendored code.

## Assigned Inputs

| # | Source | Location | Variable | Trust |
|---|---|---|---|---|
| 1 | CLI arg (repo URL) | agent/__main__.py:110,797 | `args.targets[0]` → `repo_url` | operator |
| 4 | CLI arg | __main__.py:132,259 | `args.clone_dir` / `args.scratch_dir` | operator |
| 5 | CLI args (audit paths, app-id, actor, repo-property NAME=VALUE) | __main__.py:317-372,666-724 | `args.audit_*`, `args.app_id`, `args.repo_property` | operator |
| 6 | Config TOML file | agent/config.py:392-402 | `raw` (all sections incl. tokens, hosts, aliases) | operator |
| 7 | Env vars `VULNHUNT_*`, `ANTHROPIC_API_KEY`, `VULNHUNT_AGENT_CONFIG` | config.py:324,371,426 | env overrides | operator |
| 12 | Cloned target-repo content (all files) | agent/clone.py:118 → runner.py (scan prompt) | clone tree | **attacker-data** |
| 14 | GitHub custom repo properties | agent/repo_properties.py:137-144 | property values → findings JSON | attacker-data (repo admin) |
| 15 | GitHub API responses (labels, issues POST/PATCH) | agent/issues.py:220-423 | response bodies | GitHub-mediated |
| 16 | Broker token files `scan.json`/`reports.json` | agent/token_client.py:96-112 | `data["token"]` | privileged-local |
| 18 | Scan-report markdown (LLM extraction input) | agent/issues_extract.py | report text | attacker-data (derived from #12) |

## File Scope

agent/__main__.py, runner.py, publish.py, issues.py, issues_dedup.py, issues_extract.py,
issues_fetch.py, issues_remote_report.py, repo_properties.py, manifest.py, clone.py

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

- No app-layer auth on any entry point; "reach the entry point" = invoke CLI or author
  content in a scanned repo / GitHub issue the operator points the agent at.
- Attacker controls: #12, #14, #18 (content-side); #1,#4-#7 only if operator-or-adjacent.
- Attacker does NOT control: config TOML/env tokens, `github.host`, `repo_aliases`,
  `allowed_clone_hosts`, broker dir, destination repo URL.
- Trust boundaries: attacker repo → `git clone` subprocess (clone.py:118: `--` separator,
  option-like rejection, SHA regex, token host+path scoping); agent → GitHub API
  (token_client.py: host match + path-prefix before token attach); LLM ↔ attacker content
  (prompt delimiters, JSON-schema coerce; regression tests verify_001-013 exist);
  agent → filesystem (audit.py:329-341, manifest.py:104: 0o600/0o700 chmod, resolved paths).
- Gate 3 baseline: attacker can reach the CLI / have content read. Nothing more.

## Phase 1 Priority Hints for This Partition

- Token redaction completeness (_url.redact pattern list, CWE-532 residual noted in-code);
  token leak via `git` stderr on failure paths (clone.py:135, issues_remote_report.py:73-77).
- Attacker issue content (#10 is SG-1-adjacent via issues_fetch.py:170-183 → issues_dedup.py)
  → dedup LLM prompt (prompt-injection class; existing verify_009 regression — confirm coverage).
- Broker token file trust (#16, token_client.py) — local substitution (CWE-345).
- D-0 (config.py SyntaxError) disables every control this file loads — treat all
  config-defined guards (`allowed_clone_hosts`, `token_path_prefixes`, size caps) as INACTIVE
  when evaluating sinks.
