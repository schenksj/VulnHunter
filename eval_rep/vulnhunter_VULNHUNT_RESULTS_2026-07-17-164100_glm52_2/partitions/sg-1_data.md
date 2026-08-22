# Partition SG-1 (scan) — Trace Agent Data

**Entry point**: `--mode=scan` (`python -m agent ... <repo>`) via `vulnhunter-agent/agent/__main__.py:82` `_build_parser`. PRODUCTION (no env gate).

**App-specific files (scope)**:
- `vulnhunter-agent/agent/clone.py` — git clone/fetch/checkout, `_derive_repo_name`, `_reject_option_like`
- `vulnhunter-agent/agent/runner.py` — `run_vulnhunt`, `_build_vulnhunt_prompt`, `_run_scan_session` (Claude SDK)
- `vulnhunter-agent/agent/publish.py` — `publish_results`, `ensure_destination_repo`, `_run` (git), httpx GitHub
- `vulnhunter-agent/agent/issues.py` — `_create_issue`, httpx issue posting
- `vulnhunter-agent/agent/_github.py` — `parse_owner_repo`, `api_base`, timestamp
- `vulnhunter-agent/agent/_github_verify.py` — GraphQL edits lookup
- `vulnhunter-agent/agent/verify_post.py` — verdict comment POST (shared with SG-2)
- `vulnhunter-agent/agent/_url.py` — `inject_token`, `_path_is_authorized` (host-match token scoping)
- `vulnhunter-agent/agent/auth.py`, `token_client.py` — token resolution
- `vulnhunter-agent/agent/config.py`, `build_settings.py` — config + SDK settings
- `vulnhunter-agent/agent/_llm.py` — one-shot LLM judge prompt

**Shared infrastructure nodes used**: `_url` (token injection/redaction CWE-441/532), `auth`/`token_client` (credential mgmt), `config` (TOML+env), `build_settings` (SDK settings JSON), `audit`/`_stream_events`/`audit_extract` (logging).

## Assigned inputs

| # | Source | Location | Variable | Entry | Trust |
|---|---|---|---|---|---|
| 1 | CLI positional | `__main__.py:109` | `args.targets[0]` (repo URL) | `--mode=scan` | local |
| 5 | CLI flag | `__main__.py:131` | `args.clone_dir` | scan | local |
| 6 | CLI flag | `__main__.py:136` | `args.re_clone` | scan | local |
| 8 | CLI flag | `__main__.py:197` | `args.issues_target_repo` | scan | local |
| 11 | CLI flag | `__main__.py:237` | `args.enable_bash` | scan | local |
| 12 | CLI flag | `__main__.py:219` | `args.read_only` (`--read-only`/`--no-read-only`) | scan | local |
| 19 | second-order: GitHub API JSON | `publish.py:91,102,108` | `owner_type`/repo existence | ensure_destination_repo | second-order |
| 23 | second-order: scanned repo file content | `runner.py:656` (prompt) | repo files | scan session | second-order |
| 25 | second-order: owner/name from URL | `_github.py:35` (`parse_owner_repo`) | `owner`,`name` | clone/publish/issues | second-order |

## Phase-1 sink hints (candidates to evaluate; verify in source)

- `subprocess.run([git,"clone",...,effective_url,...])` — `clone.py:118` — argv list, `--` separator, `_reject_option_like` guard at clone.py:109. CWE-88.
- `subprocess.run([git,"fetch",...,effective_url,commit])` — `clone.py:250` — `--` separator, commit hex-SHA validated :205.
- `subprocess.run([git,"checkout","--detach",commit])` — `clone.py:275`.
- `subprocess.run(cmd,...)` (git publish) — `publish.py:170,298`.
- `httpx.Client(...).get/post` `f"{api}/repos/{owner}/{name}"` — `publish.py:84,91,102,119,122,128,135`. SSRF candidate (owner/name from `parse_owner_repo(destination_repo)` = config, not attacker). Verify host scoping via `_url.inject_token:114`.
- `httpx` in `issues.py:241,255,267,268,335,381,423` — owner/name/number from repo/issue URL.
- `shutil.rmtree(target)` — `clone.py:88,126,133`; `target = base / _derive_repo_name(repo_url)` (sanitized regex :52). CWE-22.
- `shutil.rmtree/copytree` — `publish.py:341,343,391`; paths from config.
- Prompt-injection sink: `_build_vulnhunt_prompt(clone_dir,...)` → `ClaudeSDKClient(cwd=clone_dir)` — `runner.py:656,680-702`. clone_dir contains attacker repo content; model reads repo files; Bash stripped unless `--enable_bash` (`runner.py:644`).
- `_send_prompt` LLM judge — `_llm.py:270`.

## Threat model (from Phase 1 Step 2)

- App-layer auth / caller identity binding / per-resource authorization: all `NONE` for SG-1. Operator trusted by virtue of local execution; no per-repo ownership check; `targets` URL trusted.
- **Attacker profile**: any party that can supply the repo URL / repo list to the operator (or influence repo content if running unattended). Scanned repo content is attacker-controlled in every case.
- **Attacker controls**: repo URL (#1), repo file content (#23), GitHub API responses (#19,#25).
- **Attacker does NOT control**: agent's GitHub tokens (`_url.inject_token` only attaches to host-matched URLs, `_url.py:114`), `ANTHROPIC_API_KEY`, configured `destination_repo`, `--enable_bash` (CLI-only), tool allow-list (`runner.py:644` strips Bash unless `--enable-bash`).
- **Existing capabilities (Gate 3 baseline)**: can cause agent to clone arbitrary GitHub repo, read its content into LLM prompt, publish results / file issues to configured destination repo with agent's token.
- **Key defense to verify (NAV/confused-deputy)**: `_url.inject_token:116` host-match token scoping — token must NOT attach to URLs whose host differs from the parsed repo host.

## Phase-1 prioritzation note
SG-1 is well-defended for the git-clone path (`--` separator, hex-SHA, option-like reject). The highest-value SG-1 audits are: (a) `_url.inject_token` confused-deputy token scoping, (b) LLM prompt injection from repo content into the scan session, (c) `_derive_repo_name`/rmtree path handling.
