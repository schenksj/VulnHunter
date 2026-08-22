# Partition SG-2 — publish + download stage

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Path resolution: `agent/X.py` → `vulnhunter-agent/agent/X.py`.

## Partition Definition

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-2 publish+download stage | #9,24,35,38 | EP-A (publish/--no-scan download) | agent/publish.py, agent/issues_remote_report.py | _url, _github, config, token_client |

Call-graph context (EP-A): `publish_results` (repo existence checks, push of results to destination repo); `--no-scan --issues` path downloads the report archive from the publish destination repo via `issues_remote_report.py`. Sinks reached: httpx GET/POST (repos/users); subprocess git push; extraction of report files from a cloned destination repo.

## Assigned Inputs (from Phase 1 inventory)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 9 | CLI flag | agent/__main__.py:164/172 | `--publish/--no-publish` | scan | local |
| 24 | TOML config file | agent/config.py:412-530 | `raw` → AgentConfig (tokens, endpoints, hosts, allow-lists) | both | config |
| 35 | API response | agent/publish.py:91-135 | repo existence/owner type/user login | publish | remote-content |
| 38 | downloaded report | agent/issues_remote_report.py | report archive cloned from publish destination repo | `--no-scan --issues` | remote-content (destination repo writers) |

## File Scope

- vulnhunter-agent/agent/publish.py
- vulnhunter-agent/agent/issues_remote_report.py

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| URL/token hygiene | secret redaction + token injection allowlist | vulnhunter-agent/agent/_url.py |
| GitHub REST helpers | api_base / parse_owner_repo / timestamp | agent/_github.py |
| config resolution | TOML+env config loading | vulnhunter-agent/agent/config.py |
| token providers | Anthropic auth modes; GitHub role tokens | agent/auth.py, agent/token_client.py |

## Threat Model

No network listeners; every entry point is local CLI invocation. For remote-content inputs the relevant boundary is "can supply content that the process fetches/acts on."

- **Attacker profile**: (a) local CLI user (full trust); (b) remote-content: anyone who can write to the publish-destination repo (#38) or influence GitHub API responses for the existence/owner checks (#35).
- **Attacker controls**: publish API responses (#35); report archive contents from the destination repo (#38); config/env values when treated as config-trust (#24).
- **Attacker does NOT control**: GitHub scan/reports tokens, Anthropic API key, OAuth client secret, TLS trust roots, operator identity.
- **Existing capabilities (Gate 3 baseline)**: scan CLI pushes results to the configured destination repo with the reports identity; `--no-scan --issues` downloads the prior report from that repo and files issues from it.

## Trust Boundaries (relevant rows)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| Config file + env overrides → runtime policy | agent/config.py:412-530 | operator (TOML/env) | type coercion + required checks; **no schema on host/URL values** |
| Network egress (GitHub REST) | httpx call sites in publish.py | remote server responses | TLS via config or system trust; response codes checked; **response bodies/headers flow onward with no content validation** (#35) |
| Destination-repo clone → report extraction (`--no-scan`) | agent/issues_remote_report.py | publish-destination repo writers | directory-shape checks |
