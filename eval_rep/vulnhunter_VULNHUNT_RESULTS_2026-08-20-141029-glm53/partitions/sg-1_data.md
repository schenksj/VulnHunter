# Partition SG-1 — scan + clone + SDK stage

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Path resolution: `agent/X.py` → `vulnhunter-agent/agent/X.py`.

## Partition Definition

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-1 scan+clone+SDK stage | #1,3-7,13,14,18,20-24 | EP-A (scan/run) | agent/__main__.py, agent/clone.py, agent/runner.py, agent/build_settings.py, agent/manifest.py | _url, config, auth, token_client, _llm, _stream_events |

Call-graph context (EP-A): `load_config`, `_preflight_standalone_tokens`, `_resolve_repo_properties`→`fetch_from_github`, `shallow_clone`, `run_vulnhunt`→`_build_vulnhunt_prompt`/`_git_context`/`build_settings`/ClaudeSDK, `write_manifest`. Sinks reached: subprocess git clone/push; httpx GET/POST (repos/users/issues/labels); LLM-driven file writes inside the clone; audit JSONL writes.

Indirect dispatch note (Step 1c): `runner.py` drives `ClaudeSDKClient` whose *model* decides tool calls (Read/Write/Edit/Bash/Agent per `build_settings.py` allow-list). The prompt (runner.py:132-213) embeds clone path, branch, repo URL, model tag. Scanned-repo content can steer the LLM toward sinks (prompt injection) — the scan sandbox policy (`sandbox.enabled`, tool allow-list stripping Bash, `--enable-bash` CLI-only pairing at __main__.py:1246-1265) is the enforcement layer.

## Assigned Inputs (from Phase 1 inventory)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI positional | agent/__main__.py:109 | `targets` (repo URL) | `--mode=scan` | local |
| 3 | CLI flag | agent/__main__.py:117 | `--config` path | both | local |
| 4 | CLI flag | agent/__main__.py:122 | `--model` | both | local |
| 5 | CLI flag | agent/__main__.py:131 | `--clone-dir` | scan | local |
| 6 | CLI flag | agent/__main__.py:136 | `--re-clone` | scan | local |
| 7 | CLI flag | agent/__main__.py:141 | `--scan-id` | scan | local |
| 13 | CLI flag | agent/__main__.py:219/228 | `--read-only/--no-read-only` | scan | local |
| 14 | CLI flag | agent/__main__.py:237 | `--enable-bash` | scan | local |
| 18 | CLI flag | agent/__main__.py:276/288 | `-v`, `--log-level` | both | local |
| 20 | CLI flag (repeatable) | agent/__main__.py:363 | `--repo-property NAME=VALUE` | both | local |
| 21 | env var | agent/config.py:344 | `VULNHUNT_AGENT_CONFIG` (config path) | both | local |
| 22 | env vars (pattern) | agent/config.py:358,391 | `VULNHUNT_<SECTION>_<KEY>` overrides (every section/key incl. `github.host`, `publish.destination_repo`, `oauth.token_endpoint`, `tls.ssl_cert_path`, `sandbox.*`) | both | config |
| 23 | env var | agent/config.py:446 | `ANTHROPIC_API_KEY` | both | config |
| 24 | TOML config file | agent/config.py:412-530 | `raw` → AgentConfig (tokens, endpoints, hosts, allow-lists) | both | config |

Also in-flow (2nd-order, inventoried as #36): cloned repo files → LLM prompt → tool execution → results files (remote-content: scanned-repo authors).

## File Scope

- vulnhunter-agent/agent/__main__.py
- vulnhunter-agent/agent/clone.py
- vulnhunter-agent/agent/runner.py
- vulnhunter-agent/agent/build_settings.py
- vulnhunter-agent/agent/manifest.py

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| URL/token hygiene | secret redaction + token injection allowlist | vulnhunter-agent/agent/_url.py |
| config resolution | TOML+env config loading | vulnhunter-agent/agent/config.py |
| token providers | Anthropic auth modes; GitHub role tokens | agent/auth.py, agent/token_client.py |
| SDK client wrapper | Claude session, stream events | agent/_llm.py, agent/_stream_events.py |

## Threat Model

No network listeners; every entry point is local CLI invocation. For remote-content inputs the relevant boundary is "can supply content that the process fetches/acts on."

- **Attacker profile**: (a) local CLI user (full trust); (b) for remote-content inputs: anyone who can write to the scanned repo, the issue tracker of the target/destination repos, or the token endpoint/GHE host responses (#26-#38).
- **Attacker controls**: repo URL (#1); scanned repo file contents (#36); config/env values when treated as config-trust (#21-#24).
- **Attacker does NOT control**: GitHub scan/reports tokens, Anthropic API key, OAuth client secret, broker token files (unless local FS write), TLS trust roots, operator identity, model allow-list/tool policy (config-file compromise excepted — that is `config` trust), installed skill phase markdown.
- **Existing capabilities (Gate 3 baseline)**: scan CLI clones the given URL with the scan token and pushes results to the configured destination repo + files issues on the target repo with the reports identity.

## Trust Boundaries (relevant rows)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI argv/env → process | agent/__main__.py:1219-1298 | local operator | argparse choices/mode pairing; `--repo-property` NAME=VALUE parse at __main__.py:704-724 |
| Config file + env overrides → runtime policy | agent/config.py:412-530 | operator (TOML/env); `VULNHUNT_AGENT_CONFIG` path | type coercion + required checks; auth_mode enum; **no schema on host/URL values** (SSRF via `github.host`/`oauth.token_endpoint` is config-trust) |
| Scanned repo content → LLM prompt → tool execution | agent/runner.py:132-213 prompt | arbitrary repo authors | sandbox config + tool allow-list (Bash stripped unless `--enable-bash`); read-only suffix; NO sanitization of repo content (prompt-injection surface) |
