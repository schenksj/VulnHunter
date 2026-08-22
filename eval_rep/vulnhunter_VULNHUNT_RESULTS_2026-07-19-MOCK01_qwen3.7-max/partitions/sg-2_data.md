# Partition SG-2: verify-mode agent

## Entry Point
`python -m agent --mode=verify`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 2 | CLI positional arg | vulnhunter-agent/agent/__main__.py:110 | `targets` (issue URLs) | local/operator |
| 3 | CLI flag | vulnhunter-agent/agent/__main__.py:118-122 | `--config` | local/operator |
| 4 | CLI flag | vulnhunter-agent/agent/__main__.py:123-127 | `--model` | local/operator |
| 6 | CLI flag | vulnhunter-agent/agent/__main__.py:254-261 | `--commit` | local/operator |
| 7 | CLI flag | vulnhunter-agent/agent/__main__.py:262-267 | `--scratch-dir` | local/operator |
| 17 | Config file (TOML) | vulnhunter-agent/agent/config.py:18 | all `[sections]` | local/operator |
| 18 | Broker token file (JSON) | vulnhunter-agent/agent/token_client.py:58-64 | `token`, `expires_at`, `app_id` | internal (broker daemon) |
| 20 | Git repo URL (from issue body) | vulnhunter-agent/agent/verify_resolve.py:* | `repo_hint` | authenticated (GitHub API) |
| 21 | Commit SHA (CLI or issue) | vulnhunter-agent/agent/clone.py:170-172 | `commit` | local/operator |
| 22 | GitHub API response body | vulnhunter-agent/agent/issues_fetch.py:* | issue body, labels | authenticated (GitHub API) |
| 23 | GitHub issue body (verify) | vulnhunter-agent/agent/verify.py:9-10 | `FetchedIssue.body` | authenticated (GitHub API) |
| 24 | GitHub issue comments | vulnhunter-agent/agent/_github_verify.py:* | comment bodies | authenticated (GitHub API) |
| 25 | GitHub webhooks/edit history | vulnhunter-agent/agent/_body_reconstruct.py:* | `userContentEdits`, diffs | authenticated (GitHub GraphQL) |
| 48 | Repo hint URL (cross-repo) | vulnhunter-agent/agent/verify_resolve.py:resolve_repo_hint | `hint_url` | authenticated (from issue comments) |

## App-Specific Files
- vulnhunter-agent/agent/verify.py
- vulnhunter-agent/agent/verify_extract.py
- vulnhunter-agent/agent/verify_post.py
- vulnhunter-agent/agent/verify_refs.py
- vulnhunter-agent/agent/verify_resolve.py
- vulnhunter-agent/agent/verify_runner.py
- vulnhunter-agent/agent/_github_verify.py
- vulnhunter-agent/agent/_body_reconstruct.py
- vulnhunter-agent/agent/clone.py
- vulnhunter-agent/agent/_llm.py

## Shared Infrastructure Used
- config loader: vulnhunter-agent/agent/config.py
- auth module: vulnhunter-agent/agent/auth.py
- token_client: vulnhunter-agent/agent/token_client.py
- _url helpers: vulnhunter-agent/agent/_url.py
- _github helpers: vulnhunter-agent/agent/_github.py
- audit writer: vulnhunter-agent/agent/audit.py
- build_settings: vulnhunter-agent/agent/build_settings.py

## Sinks
| # | Location | Sink Type | Expression |
|---|---|---|---|
| S1 | vulnhunter-agent/agent/clone.py:118 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "clone", ..., effective_url, str(target)]` |
| S2 | vulnhunter-agent/agent/clone.py:148 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "remote", "set-url", "origin", repo_url]` |
| S3 | vulnhunter-agent/agent/clone.py:224 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "rev-parse", "HEAD"]` |
| S4 | vulnhunter-agent/agent/clone.py:250 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "fetch", ..., effective_url, commit]` |
| S5 | vulnhunter-agent/agent/clone.py:275 | subprocess.run (no shell=True) | `[_GIT_EXECUTABLE, "checkout", "--detach", commit]` |
| H5 | vulnhunter-agent/agent/_github_verify.py:* | httpx via BrokerTokenAuth | GitHub REST + GraphQL calls |
| H8 | vulnhunter-agent/agent/verify_resolve.py:* | httpx | cross-repo clone/report staging |
| F3 | vulnhunter-agent/agent/verify.py:* | Path operations | scratch dir, comments file |
| F4 | vulnhunter-agent/agent/verify_resolve.py:* | clone operations | additional repo cloning |
| T2 | vulnhunter-agent/agent/verify_extract.py:* | Markdown rendering | comments.md for verify skill |
| U1 | vulnhunter-agent/agent/_url.py:80-126 | URL token injection | `inject_token(repo_url, token, expected_host)` |

## Threat Model
- **No app-layer auth enforcement.** Any party that can invoke the CLI locally has full access.
- **Attacker controls:** CLI args, config, environment, and notably: GitHub issue bodies/comments (attacker-authored content posted on GitHub issues the agent is verifying).
- **Most dangerous data flow:** GitHub issue bodies & comments (#23-24) — attacker-authored content parsed, reconstructed, fed to LLM, and re-posted as agent-authored comments under the agent's identity.

## Pre-Existing Defenses (do NOT re-report these)
- CWE-88: `_reject_option_like()` + `--` end-of-options separator + `_COMMIT_SHA_RE` hex validation
- CWE-918: `allowed_clone_hosts` allowlist at `resolve_repo_hint()`
- CWE-441: `_url.inject_token()` host + path prefix matching
- CWE-22: `_RE_RESULTS_DIR` character class + forbidden tokens in verify_extract.py
- CWE-400: Pagination + cumulative body size caps in `_github_verify.py`
- CWE-532: 4-pass `redact()` over audit/logs + `0o600`/`0o700` file perms
- CWE-1427: Nonce-delimited `<untrusted-data>` envelopes + `_neutralize_markers` + `_neutralize_preflight_body` in verify_extract.py
- All subprocess: List-form argv (no `shell=True`)

## Dynamic Dispatch Patterns
- `verify.run_verify()`: orchestrates fetch → validate homogeneity → reconstruct bodies → extract markers → clone → verify session → post
- `token_client.get_github_token()`: dispatches between broker file reads and direct config reads
- `auth.make_token_manager()`: factory dispatches between ApiKeyTokenManager and OAuthTokenManager

## Codebase root
`/Users/schenksj/tmp/x/hunting/vulnhunter`
