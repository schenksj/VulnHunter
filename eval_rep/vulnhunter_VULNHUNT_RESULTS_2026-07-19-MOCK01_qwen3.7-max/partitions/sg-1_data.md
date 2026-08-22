# Partition SG-1: scan-mode agent

## Entry Point
`python -m agent --mode=scan`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 1 | CLI positional arg | vulnhunter-agent/agent/__main__.py:110 | `targets` (repo URL) | local/operator |
| 3 | CLI flag | vulnhunter-agent/agent/__main__.py:118-122 | `--config` | local/operator |
| 4 | CLI flag | vulnhunter-agent/agent/__main__.py:123-127 | `--model` | local/operator |
| 5 | CLI flag | vulnhunter-agent/agent/__main__.py:132-136 | `--clone-dir` | local/operator |
| 8 | CLI flag (repeatable) | vulnhunter-agent/agent/__main__.py:365-372 | `--repo-property NAME=VALUE` | local/operator |
| 9 | CLI flag | vulnhunter-agent/agent/__main__.py:196-200 | `--issues-target-repo` | local/operator |
| 10 | CLI flag | vulnhunter-agent/agent/__main__.py:182-195 | `--scan-id` | local/operator |
| 11 | Env var | vulnhunter-agent/agent/config.py:8-18 | `VULNHUNT_*` (all config values) | local/operator |
| 12 | Env var | vulnhunter-agent/agent/config.py:9 | `VULNHUNT_GITHUB_SCAN_TOKEN` | privileged |
| 13 | Env var | vulnhunter-agent/agent/config.py:10 | `VULNHUNT_GITHUB_REPORTS_TOKEN` | privileged |
| 14 | Env var | vulnhunter-agent/agent/config.py:14 | `VULNHUNT_GITHUB_BROKER_TOKEN_DIR` | privileged |
| 15 | Env var | vulnhunter-agent/agent/config.py:7 | `VULNHUNT_OAUTH_CLIENT_SECRET` | privileged |
| 16 | Env var | vulnhunter-agent/agent/config.py:15 | `VULNHUNT_TLS_SSL_CERT_PATH` | local/operator |
| 17 | Config file (TOML) | vulnhunter-agent/agent/config.py:18 | all `[sections]` | local/operator |
| 19 | Git repo URL (user-supplied) | vulnhunter-agent/agent/clone.py:56-57 | `repo_url` | local/operator |
| 26 | Cloned repo file contents | vulnhunter-agent/agent/runner.py:908-919 | entire repo tree | attacker-controlled (repo owner) |
| 27 | Cloned repo file paths | vulnhunter-agent/agent/runner.py:228-244 | directory entries | attacker-controlled (repo owner) |
| 28 | Scan results README.md | vulnhunter-agent/agent/issues_extract.py:72-80 | parsed markdown | attacker-influenced (scan output) |
| 29 | Published report dir contents | vulnhunter-agent/agent/issues_remote_report.py:* | downloaded files | attacker-influenced (published data) |
| 31 | Anthropic API key | vulnhunter-agent/agent/config.py:43 | `api_key` | privileged |
| 32 | OAuth token endpoint URL | vulnhunter-agent/agent/config.py:50 | `token_endpoint` | local/operator |
| 33 | Bedrock base URL | vulnhunter-agent/agent/config.py:44 | `bedrock_base_url` | local/operator |
| 34 | GitHub host | vulnhunter-agent/agent/config.py (github.host) | `host` | local/operator |
| 35 | Publish destination repo URL | vulnhunter-agent/agent/config.py (publish.destination_repo) | `destination_repo` | local/operator |

## App-Specific Files
- vulnhunter-agent/agent/__main__.py
- vulnhunter-agent/agent/clone.py
- vulnhunter-agent/agent/runner.py
- vulnhunter-agent/agent/publish.py
- vulnhunter-agent/agent/issues.py
- vulnhunter-agent/agent/issues_extract.py
- vulnhunter-agent/agent/issues_render.py
- vulnhunter-agent/agent/issues_fetch.py
- vulnhunter-agent/agent/issues_dedup.py
- vulnhunter-agent/agent/issues_remote_report.py
- vulnhunter-agent/agent/repo_properties.py
- vulnhunter-agent/agent/_llm.py

## Shared Infrastructure Used
- config loader: vulnhunter-agent/agent/config.py
- auth module: vulnhunter-agent/agent/auth.py
- token_client: vulnhunter-agent/agent/token_client.py
- _url helpers: vulnhunter-agent/agent/_url.py
- _github helpers: vulnhunter-agent/agent/_github.py
- audit writer: vulnhunter-agent/agent/audit.py, audit_extract.py
- _stream_events: vulnhunter-agent/agent/_stream_events.py
- build_settings: vulnhunter-agent/agent/build_settings.py

## Sinks
| # | Location | Sink Type | Expression |
|---|---|---|---|
| S1 | vulnhunter-agent/agent/clone.py:118 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "clone", ..., effective_url, str(target)]` |
| S2 | vulnhunter-agent/agent/clone.py:148 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "remote", "set-url", "origin", repo_url]` |
| S3 | vulnhunter-agent/agent/clone.py:224 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "rev-parse", "HEAD"]` |
| S6 | vulnhunter-agent/agent/__main__.py:412 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "rev-parse", "--short", "HEAD"]` |
| S7 | vulnhunter-agent/agent/runner.py:* | subprocess.run (Claude SDK) | scan subprocess via SDK |
| S8 | vulnhunter-agent/agent/publish.py:* | subprocess.run (no shell=True) | git clone/push operations |
| H1 | vulnhunter-agent/agent/__main__.py:576 | httpx.Client.get | `client.get(f"{api}/installation/repositories")` |
| H2 | vulnhunter-agent/agent/auth.py:83 | httpx.Client.post | `client.post(self._oauth.token_endpoint, ...)` |
| H3 | vulnhunter-agent/agent/publish.py:91 | httpx.Client.get | `client.get(f"{api}/repos/{owner}/{name}")` |
| H4 | vulnhunter-agent/agent/issues.py:* | httpx via BrokerTokenAuth | GitHub API calls |
| H6 | vulnhunter-agent/agent/issues_remote_report.py:* | httpx | report download |
| H7 | vulnhunter-agent/agent/repo_properties.py:* | httpx | GitHub custom properties fetch |
| F1 | vulnhunter-agent/agent/clone.py:81 | Path / mkdir | `base / _derive_repo_name(repo_url)` |
| F2 | vulnhunter-agent/agent/publish.py:* | shutil.copytree | results dir copy |
| T1 | vulnhunter-agent/agent/issues_render.py:* | Markdown template rendering | Finding → GitHub issue body |
| T3 | vulnhunter-agent/agent/audit.py:* | JSONL emission | audit event serialization |
| U1 | vulnhunter-agent/agent/_url.py:80-126 | URL token injection | `inject_token(repo_url, token, expected_host)` |
| U2 | vulnhunter-agent/agent/_github.py:24-32 | API base URL construction | `f"https://{host}/api/v3"` |
| U3 | vulnhunter-agent/agent/issues_render.py:68-80 | Report URL construction | blob URL from publish params |

## Threat Model
- **No app-layer auth enforcement.** Any party that can invoke the CLI locally has full access.
- **Attacker controls:** All CLI arguments, config file values, environment variables, cloned repo contents.
- **Attacker does NOT control:** GitHub tokens (operator-configured), Anthropic API keys/OAuth secrets (operator-configured).
- **Most dangerous data flow:** Cloned repository contents (#26) — repo owner controls what's published, flows through LLM scan, finding extraction, issue posting, audit serialization, and publication.

## Pre-Existing Defenses (do NOT re-report these)
- CWE-88: `_reject_option_like()` + `--` end-of-options separator + `_COMMIT_SHA_RE` hex validation in clone.py
- CWE-441: `_url.inject_token()` host + path prefix matching
- CWE-532: 4-pass `redact()` over audit/logs + `0o600`/`0o700` file perms
- CWE-79: HTML + markdown backslash escaping via `_sanitize_for_issue_body()` in issues_render.py
- CWE-1427: Nonce-delimited `<untrusted-data>` envelopes + `_neutralize_markers` in issues_dedup.py
- CWE-732: Audit files `0o600`, parent dir `0o700`
- All subprocess: List-form argv (no `shell=True`)

## Dynamic Dispatch Patterns
- `auth.make_token_manager()`: factory dispatches between ApiKeyTokenManager and OAuthTokenManager
- `token_client.get_github_token()`: dispatches between broker file reads and direct config reads
- `runner.run_vulnhunt()`: launches Claude SDK session with dynamic tool calls
- `_llm.call_json()` and `call_json_with_fallback()`: LLM calls with retry logic
- `issues.post_issues()`: sequential pipeline (extract → labels → fetch → dedup → render → post)

## Codebase root
`/Users/schenksj/tmp/x/hunting/vulnhunter`
