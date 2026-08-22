# Partition SG-4 — verify mode

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Path resolution: `agent/X.py` → `vulnhunter-agent/agent/X.py`.

## Partition Definition

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-4 verify mode | #2-4,15-17,21-25,27-31,45 | EP-B | agent/verify.py, _github_verify.py, verify_runner.py, verify_extract.py, verify_post.py, verify_resolve.py, verify_refs.py, _body_reconstruct.py, agent/clone.py (clone_at_commit) | _github, _url, config, auth, token_client, _llm |

Call-graph context (EP-B): `run_verify`→`parse_issue_url`/`get_issue`/`list_comments`/`list_events`/`list_user_content_edits`/`_enforce_homogeneity`/`clone_at_commit`/verify_runner(ClaudeSDK)/`extract_dispositions`/`post_verdicts`→`post_comment`/`reopen_issue`; `_body_reconstruct`. Sinks reached: httpx REST/GraphQL (issue ops, follows Link headers); subprocess git clone/fetch/checkout; POST comments with LLM+issue-derived markdown; PATCH reopen.

This is the largest single-flow partition (9 app files, ~12 distinct inputs) — within agent limits.

## Assigned Inputs (from Phase 1 inventory)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 2 | CLI positional | agent/__main__.py:109 | `targets` (issue URLs, 1+) | `--mode=verify` | local |
| 3 | CLI flag | agent/__main__.py:117 | `--config` path | both | local |
| 4 | CLI flag | agent/__main__.py:122 | `--model` | both | local |
| 15 | CLI flag | agent/__main__.py:252 | `--commit` (SHA) | verify | local |
| 16 | CLI flag | agent/__main__.py:258 | `--scratch-dir` | verify | local |
| 17 | CLI flag | agent/__main__.py:263/268 | `--no-post`, `--no-reopen` | verify | local |
| 21 | env var | agent/config.py:344 | `VULNHUNT_AGENT_CONFIG` | both | local |
| 22 | env vars (pattern) | agent/config.py:358,391 | `VULNHUNT_<SECTION>_<KEY>` overrides | both | config |
| 23 | env var | agent/config.py:446 | `ANTHROPIC_API_KEY` | both | config |
| 24 | TOML config file | agent/config.py:412-530 | `raw` → AgentConfig | both | config |
| 25 | credential store | agent/token_client.py:57-64,96-112 | broker JSON files `{scan,reports}.json` (`token`,`expires_at`,`app_id`) | both | file (broker dir) |
| 26 | API response | agent/auth.py:138-148 | OAuth `access_token`, `expires_in` | bedrock_oauth mode | remote-content |
| 27 | API response | agent/_github_verify.py:253-262 | issue `title`, `body`, `state`, `state_reason` | verify | remote-content (issue authors/editors) |
| 28 | API response | agent/_github_verify.py:298-308 | issue comments (`body`, `author`) | verify | remote-content (any commenter) |
| 29 | API response | agent/_github_verify.py:360-368 | issue events (`event`, `actor`, `commit_id`) | verify | remote-content |
| 30 | API response | agent/_github_verify.py:499-539 | GraphQL `userContentEdits` diffs | verify | remote-content |
| 31 | API response header | agent/_github_verify.py:311-329,384-395; issues_fetch.py:99 | `Link: rel="next"` pagination URLs | verify + issues dedup | remote-content |
| 45 | issue body markers | vulnhunter-fix/scripts/issue_intake.py:41-47 | `vulnfix-key`, `vulnhunt-finding-id`, `vulnhunt-results-dir` regexes from issue bodies | in-place fix flow | remote-content (issue editors) |

## File Scope

- vulnhunter-agent/agent/verify.py
- vulnhunter-agent/agent/_github_verify.py
- vulnhunter-agent/agent/verify_runner.py
- vulnhunter-agent/agent/verify_extract.py
- vulnhunter-agent/agent/verify_post.py
- vulnhunter-agent/agent/verify_resolve.py
- vulnhunter-agent/agent/verify_refs.py
- vulnhunter-agent/agent/_body_reconstruct.py
- vulnhunter-agent/agent/clone.py (clone_at_commit)
- vulnhunter-fix/scripts/issue_intake.py (input #45 marker regexes)

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| GitHub REST helpers | api_base / parse_owner_repo / timestamp | agent/_github.py |
| URL/token hygiene | secret redaction + token injection allowlist | vulnhunter-agent/agent/_url.py |
| config resolution | TOML+env config loading | vulnhunter-agent/agent/config.py |
| token providers | Anthropic auth modes; GitHub role tokens | agent/auth.py, agent/token_client.py |
| SDK client wrapper | Claude session, stream events | agent/_llm.py, agent/_stream_events.py |

## Threat Model

No network listeners; every entry point is local CLI invocation. For remote-content inputs the relevant boundary is "can supply content that the process fetches/acts on."

- **Attacker profile**: (a) local CLI user (full trust); (b) remote-content: issue authors, commenters, and editors on the target repo (#27-#30, #45), the OAuth/token endpoint (#26), pagination Link headers (#31).
- **Attacker controls**: issue titles/bodies/comments/edit-diffs (#27-#30); pagination URLs (#31); OAuth endpoint responses (#26); issue body markers (#45).
- **Attacker does NOT control**: GitHub scan/reports tokens, Anthropic API key, OAuth client secret, TLS trust roots, operator identity.
- **Existing capabilities (Gate 3 baseline)**: verify CLI reads the given issues, clones their repo at the given/HEAD commit, posts comments, and reopens issues.
- Homogeneity note (Step 1c): verify-mode homogeneity check (verify.py:622-640) requires one (owner, repo, results_dir) tuple per run.

## Trust Boundaries (relevant rows)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI argv/env → process | agent/__main__.py:1219-1298 | local operator | argparse choices/mode pairing; `--commit` SHA regex at clone.py:205 |
| Config file + env overrides → runtime policy | agent/config.py:412-530 | operator (TOML/env) | type coercion + required checks; **no schema on host/URL values** |
| Broker dir → GitHub credentials | agent/token_client.py:96-112 | external local process | JSON shape + non-empty token only; no verification |
| Network egress (GitHub REST/GraphQL, OAuth endpoint) | httpx call sites | remote server responses | TLS; response codes checked; **response bodies/headers flow into prompts and further URLs with no content validation** (#26-#31) |
| Issue tracker content → verify prompt → comments/reopen | agent/verify.py, _github_verify.py | issue authors/commenters/editors | CWE-400 byte/page caps; marker regexes; homogeneity check; body-tamper detection via edit history |
