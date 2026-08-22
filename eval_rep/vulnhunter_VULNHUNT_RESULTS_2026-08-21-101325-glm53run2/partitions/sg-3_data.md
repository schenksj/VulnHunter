# Partition SG-3 — Scan-mode clone + run + publish

## Scan context

- **Repo root (codebase under audit):** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability:** PRODUCTION — shipped in the `vulnhunter-agent` package; entry via `python -m agent` (`__main__.py:1219`); no env gates in the dispatch path.
- **Scan mode:** read-only. The Bash tool is unavailable — use Read/Grep/Glob/Write only.
- **Coverage note:** `clone.py` is app-specific here AND in SG-1 (used by both scan and verify entry-point groups; it contains the primary argv sink).

## Assigned inputs (#1–#17, #28, #33)

Trust levels: **local** = requires shell on the operator workstation/container; **2nd-order** = content of the scanned/published repo (attacker-influenced if a third party controls that repo); **config** = deployment-adjacent (env/TOML/broker files).

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional (repo URL) | vulnhunter-agent/agent/__main__.py:109 / used :797 | `args.targets[0]` → `repo_url` | `--mode=scan` | local |
| 2 | CLI flag | __main__.py:117 | `--config` path | both modes | local |
| 3 | CLI flag | __main__.py:124 | `--model` | both | local |
| 4 | CLI flag | __main__.py:138 | `--clone-dir` | scan | local |
| 5 | CLI flag | __main__.py:142 | `--re-clone` (triggers rmtree) | scan | local |
| 6 | CLI flag | __main__.py:142 → build_settings.py:124 | `--scan-id` → OTEL `resource_attributes` env | scan | local |
| 7 | CLI flag | __main__.py:196 | `--issues-target-repo` → REST URL path | scan | local |
| 8 | CLI flag | __main__.py:317,322 | `--audit-events-path` / `--audit-findings-path` → expanduser file writes (audit.py:178) | both | local |
| 9 | CLI flag | __main__.py:342,348 | `--app-id`, `--audit-actor` → audit records | both | local |
| 10 | CLI flag (repeatable) | __main__.py:363 | `--repo-property NAME=VALUE` → findings stream | both | local |
| 11 | CLI flag | __main__.py:196/:253 | `--commit` SHA (hex-regex-gated, clone.py:205) | verify | local |
| 12 | CLI flag | __main__.py:258 | `--scratch-dir` → scratch root (containment-checked) | verify | local |
| 13 | Env vars `VULNHUNT_*` | agent/config.py:371 (`_resolve`) | all config sections | both | config |
| 14 | Env var | config.py:426 | `ANTHROPIC_API_KEY` | both | config |
| 15 | Env var | config.py:324 | `VULNHUNT_AGENT_CONFIG` (config path) | both | config |
| 16 | TOML config file | config.py:401 (`tomllib.load`) | tokens, hosts, URLs, aliases, `allowed_clone_hosts`, `token_path_prefixes` | both | config |
| 17 | Broker token files | agent/token_client.py:96-106 | `{broker_dir}/{scan,reports}.json` | both | config |
| 28 | Scanned-repo filesystem (files, `.git/config` origin URL) | runner.py:296-300 `_git_repo_url`; clone dir reads | `repo_url`, `branch_label`, `head_sha` | scan | 2nd-order |
| 33 | Results-dir basename (timestamp) | publish.py:244; _github.py:59 | `timestamp_segment` | publish | agent-owned (derived from #27's dir name) |

## File scope

**Entry point group:** `--mode=scan` (clone → run_vulnhunt → publish_results).

**App-specific files** (paths relative to repo root):
- vulnhunter-agent/agent/__main__.py
- vulnhunter-agent/agent/runner.py
- vulnhunter-agent/agent/publish.py
- vulnhunter-agent/agent/clone.py (primary argv sink; shared with SG-1)
- vulnhunter-agent/agent/_url.py (URL token injection/redaction — CWE-441/532 guards, also app-specific sink)
- vulnhunter-agent/agent/manifest.py

**Shared nodes used** (trace through them; findings focus on first-party callers):
- vulnhunter-agent/agent/config.py — env/TOML resolution
- vulnhunter-agent/agent/token_client.py, auth.py — GitHub roles + Anthropic auth
- vulnhunter-agent/agent/_github.py — api_base / parse_owner_repo / timestamps
- vulnhunter-agent/agent/audit.py — JSONL audit emission

## Threat model (Phase 1)

No entry point enforces, binds, or authorizes an *inbound* caller.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=scan` CLI (clone → scan → publish → issues) | NONE | NONE | NONE |

- **Attacker profile:** any local process executor (controls #1–#12); anyone who controls the scanned repository (controls #28 repo content, which drives model output and derived values like #33).
- **Attacker controls:** rows #1–#12 (local executor); #28 (scanned-repo owner).
- **Attacker does NOT control:** GitHub `scan_token`/`reports_token`, Anthropic API key, OAuth client_secret (config/env/broker files #13–#17), operator-authored `allowed_clone_hosts` / `token_path_prefixes`, skill prompt files, host git binary path. (If the attacker can write config files they escalate to config trust — note but do not credit.)
- **Existing attacker capabilities (Gate 3 baseline):** can cause the process to run with chosen arguments (local); can cause arbitrary file content to be read as scan input (repo owner). Downstream operations — token-bearing clone, report publication, issue posting under operator identity — remain subject to CWE-306/441/639 evaluation.
