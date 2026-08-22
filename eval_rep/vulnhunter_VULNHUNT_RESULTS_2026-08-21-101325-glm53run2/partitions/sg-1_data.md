# Partition SG-1 — Verify-mode remote intake

## Scan context

- **Repo root (codebase under audit):** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability:** PRODUCTION — shipped in the `vulnhunter-agent` package; entry via `python -m agent` (`__main__.py`); no env gates in the dispatch path.
- **Scan mode:** read-only. The Bash tool is unavailable — use Read/Grep/Glob/Write only.
- **Coverage note:** input #23 is also assigned to SG-2; aggregation dedups. `clone.py` is app-specific here AND in SG-3 (used by both entry-point groups).

## Assigned inputs (#18–#26)

Trust levels: **local** = requires shell on the operator workstation/container; **remote-unauth** = any GitHub principal who can author/edit/comment on the referenced issue (the code performs no authorship check); **2nd-order** = content of the scanned/published repo (attacker-influenced if a third party controls that repo); **config** = deployment-adjacent (env/TOML/broker files).

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 18 | CLI positionals (issue URLs) | __main__.py:109 → verify.py:166 → _github_verify.py:147 | `IssueRef(owner, repo, number)` | `--mode=verify` | local (selects remote content) |
| 19 | GitHub REST issue body (current) | _github_verify.py:240-262 | `FetchedIssue.body` | verify | remote-unauth |
| 20 | GitHub GraphQL edit diffs | _github_verify.py:439-540 | `UserContentEdit.diff` (byte-capped) | verify | remote-unauth |
| 21 | GitHub issue comments | _github_verify.py:268-330 | `IssueComment.body/author` | verify | remote-unauth |
| 22 | GitHub issue events | _github_verify.py:333-381 | `IssueEvent.*` | verify | remote-unauth |
| 23 | Issue-body markers | verify_extract.py:109-145 | `vulnfix_key`, `finding_id`, `results_dir` | verify | remote-unauth (regex-gated) |
| 24 | LLM extractor output (repo hints) | verify_refs.py:109-199 | `requested_sources[].repo_hint` | verify | derived from #21 |
| 25 | Resolved repo hint URL | verify_resolve.py:63-100 | `url` → git clone argv | verify | derived from #24 (host allow-list gate) |
| 26 | Published-report repo content | issues_remote_report.py:169-284 | `DownloadedReport.path` (README + poc/) | verify + `--no-scan --issues` | 2nd-order |

**Highest-value indirect dispatch (Step 1c):** `verify.py:974-1033 _process_clone_request` iterates an **LLM-produced list** (`requested_sources`) and dispatches each entry to `clone_additional_repo` — the dispatched target (and thus the git-clone argv and token-attachment decision) is chosen by model output derived from attacker comments.

## File scope

**Entry point group:** `--mode=verify` (fetch issues → extract markers → download published report → preflight clone).

**App-specific files** (paths relative to repo root):
- vulnhunter-agent/agent/verify.py
- vulnhunter-agent/agent/_github_verify.py
- vulnhunter-agent/agent/_body_reconstruct.py
- vulnhunter-agent/agent/verify_extract.py
- vulnhunter-agent/agent/verify_refs.py
- vulnhunter-agent/agent/verify_resolve.py
- vulnhunter-agent/agent/issues_remote_report.py
- vulnhunter-agent/agent/clone.py (primary argv sink; shared with SG-3)
- vulnhunter-agent/agent/_url.py (shared infra that is ALSO an app-specific sink: token injection/redaction)

**Shared nodes used** (trace through them; findings focus on first-party callers):
- vulnhunter-agent/agent/config.py — env/TOML resolution
- vulnhunter-agent/agent/token_client.py, auth.py — GitHub roles + Anthropic auth
- vulnhunter-agent/agent/_github.py — api_base / parse_owner_repo / timestamps
- vulnhunter-agent/agent/_llm.py — prompt/JSON calls, retries
- vulnhunter-agent/agent/audit.py — JSONL audit emission

## Threat model (Phase 1)

No entry point enforces, binds, or authorizes an *inbound* caller. For `--mode=verify`:

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=verify` CLI (fetch issues → stage → skill → post) | NONE | NONE | NONE |

- **Attacker profile:** inputs #19–#24 are authored by **any GitHub principal with comment/edit access to the referenced issues**. The audited code performs no authorship/identity verification on that content — the Bearer tokens authenticate the *agent to GitHub*, not GitHub users to the agent. Comments/docstrings asserting that wrapper-level restriction is someone else's responsibility are NOT credited as enforcement.
- **Attacker controls:** #18 (local executor); #19–#24 (any issue commenter/editor); #26 (anyone controlling the publish-destination repo).
- **Attacker does NOT control:** GitHub `scan_token`/`reports_token`, Anthropic API key, OAuth client_secret, operator-authored `verify.repo_aliases` / `allowed_clone_hosts` / `token_path_prefixes`, skill prompt files, host git binary path.
- **Existing attacker capabilities (Gate 3 baseline):** can cause arbitrary text to enter the verify-mode data pipeline. Every downstream operation (token-bearing clone, verdict-driven actions) remains subject to CWE-306/441/639 evaluation.
