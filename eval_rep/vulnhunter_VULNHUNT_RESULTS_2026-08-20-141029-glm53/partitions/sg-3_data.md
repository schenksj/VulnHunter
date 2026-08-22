# Partition SG-3 — issues + audit stage

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Path resolution: `agent/X.py` → `vulnhunter-agent/agent/X.py`.

## Partition Definition

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-3 issues+audit stage | #10-12,19,20,24,31-34,37 | EP-A (issues/audit) | agent/issues.py, issues_extract.py, issues_fetch.py, issues_dedup.py, issues_render.py, audit_extract.py, repo_properties.py | _github, config, token_client, _llm, auth |

Call-graph context (EP-A): `post_issues`→`fetch_open_issues_with_label`/`issues_dedup`/`issues_render`/`_ensure_label`; `extract_findings`; `build_finding_events`. Sinks reached: httpx GET/POST (issues/labels); LLM call for extraction; audit JSONL writes; POST of rendered issue bodies to the target repo.

## Assigned Inputs (from Phase 1 inventory)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 10 | CLI flag | agent/__main__.py:181/189 | `--issues/--no-issues` | scan | local |
| 11 | CLI flag | agent/__main__.py:196 | `--issues-target-repo` | scan | local |
| 12 | CLI flag | agent/__main__.py:202/211 | `--notify-clean-scan` | scan | local |
| 19 | CLI flags | agent/__main__.py:302-353 | `--audit/--no-audit`, `--audit-events-path`, `--audit-findings-path`, `--audit-stdout`, `--app-id`, `--audit-actor` | both | local |
| 20 | CLI flag (repeatable) | agent/__main__.py:363 | `--repo-property NAME=VALUE` | both | local |
| 24 | TOML config file | agent/config.py:412-530 | `raw` → AgentConfig | both | config |
| 31 | API response header | agent/_github_verify.py:311-329,384-395; issues_fetch.py:99 | `Link: rel="next"` pagination URLs | verify + issues dedup | remote-content |
| 32 | API response | agent/issues_fetch.py:100-117,170-183 | open-issue bodies/titles/labels (dedup pool) | issues stage | remote-content |
| 33 | API response | agent/repo_properties.py:143,213-219 | repo custom-properties values + `properties_url` | scan (audit on) | remote-content |
| 34 | API response | agent/__main__.py:577-606 | preflight response body/headers (PAT-vs-App classification) | scan | remote-content |
| 37 | results files | agent/issues_extract.py:273-285, issues_extract.py:151-177 | findings JSON (ids, titles, severity, paths, exploit text) | issues/audit | file (LLM+repo-derived) |

## File Scope

- vulnhunter-agent/agent/issues.py
- vulnhunter-agent/agent/issues_extract.py
- vulnhunter-agent/agent/issues_fetch.py
- vulnhunter-agent/agent/issues_dedup.py
- vulnhunter-agent/agent/issues_render.py
- vulnhunter-agent/agent/audit_extract.py
- vulnhunter-agent/agent/repo_properties.py

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| GitHub REST helpers | api_base / parse_owner_repo / timestamp | agent/_github.py |
| config resolution | TOML+env config loading | vulnhunter-agent/agent/config.py |
| token providers | Anthropic auth modes; GitHub role tokens | agent/auth.py, agent/token_client.py |
| SDK client wrapper | Claude session, stream events | agent/_llm.py, agent/_stream_events.py |
| audit stream | JSONL emission | agent/audit.py, agent/audit_extract.py |

## Threat Model

No network listeners; every entry point is local CLI invocation. For remote-content inputs the relevant boundary is "can supply content that the process fetches/acts on."

- **Attacker profile**: (a) local CLI user (full trust); (b) remote-content: anyone who can write issues/labels on the target repo (#31, #32), set repo custom properties (#33), or influence preflight responses (#34); (c) 2nd-order: scanned-repo authors influencing findings JSON (#37).
- **Attacker controls**: open-issue pool content (#32); pagination URLs in Link headers (#31); repo custom properties (#33); preflight response bodies (#34); findings JSON content (#37 — LLM output over scanned repo).
- **Attacker does NOT control**: GitHub scan/reports tokens, TLS trust roots, operator identity.
- **Existing capabilities (Gate 3 baseline)**: scan CLI files issues on the target repo with the reports identity; dedup pool reads open issues on that repo; audit events are written locally.
- Entity key note (Step 1c): `issues_dedup.py:40` `vulnfix-key` HTML-comment markers (anchored regex) are the entity key for issue dedup — collision resistance comes from SHA-256 key (`compute_vulnfix_key`).

## Trust Boundaries (relevant rows)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| Network egress (GitHub REST/GraphQL) | httpx call sites (issues_fetch.py, repo_properties.py, _github_verify.py) | remote server responses | TLS; response codes checked; **response bodies/headers flow into prompts and further URLs with no content validation** (#31-#34) |
| Results files → issue posting / audit | agent/issues_extract.py, audit_extract.py | LLM output over scanned repo (2nd-order attacker-influenced) | jsonschema validation (scan_manifest.schema.json); issue-body rendering via issues_render.py |
