# Partition SG-2 — Verify session + posting

## Scan context

- **Repo root (codebase under audit):** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability:** PRODUCTION — shipped in the `vulnhunter-agent` package; entry via `python -m agent` (`__main__.py`); no env gates in the dispatch path.
- **Scan mode:** read-only. The Bash tool is unavailable — use Read/Grep/Glob/Write only.
- **Coverage note:** input #23 is also assigned to SG-1 (its extraction happens there); here it feeds the session/posting path. Input #32 is also assigned to SG-4. Aggregation dedups.

## Assigned inputs (#31, #32, #23)

Trust levels: **local** = requires shell on the operator workstation/container; **remote-unauth** = any GitHub principal who can author/edit/comment on the referenced issue (no authorship check in code); **2nd-order** = content of the scanned/published repo (attacker-influenced if a third party controls that repo); **derived** = produced by an earlier stage from attacker-controlled input.

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 31 | SDK session stream (model output) | runner.py:1025-1192; verify_runner.py | assistant/tool/task messages | scan + verify sessions | 2nd-order (driven by repo content) |
| 32 | LLM JSON outputs | _llm.py:383-473 | findings / dedup decisions / dispositions | issues + verify | 2nd-order |
| 23 | Issue-body markers | verify_extract.py:109-145 | `vulnfix_key`, `finding_id`, `results_dir` | verify | remote-unauth (regex-gated) |

**Indirect dispatch (Step 1c):** `verify_runner.build_kickoff_prompt` (verify_runner.py:118+) renders `additional_repos` paths into the skill prompt — path list produced by the LLM-driven clone dispatch in SG-1's `verify.py:974-1033 _process_clone_request`.

## File scope

**Entry point group:** `--mode=verify` → `run_verify_session` → `post_dispositions`.

**App-specific files** (paths relative to repo root):
- vulnhunter-agent/agent/verify_runner.py
- vulnhunter-agent/agent/verify_post.py
- vulnhunter-agent/agent/build_settings.py
- vulnhunter-agent/agent/_stream_events.py

**Shared nodes used** (trace through them; findings focus on first-party callers):
- vulnhunter-agent/agent/config.py — env/TOML resolution
- vulnhunter-agent/agent/auth.py — Anthropic auth
- vulnhunter-agent/agent/_github_verify.py — issue fetch/reconstruction (see SG-1)
- vulnhunter-agent/agent/_llm.py — LLM JSON outputs (input #32 source)

## Threat model (Phase 1)

No entry point enforces, binds, or authorizes an *inbound* caller.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=verify` CLI (fetch issues → stage → skill → post) | NONE | NONE | NONE |

- **Attacker profile:** the session stream (#31) and LLM outputs (#32) are ultimately driven by scanned-repo content and issue comments authored by **any GitHub principal** with access to the referenced issues — no authorship verification is performed in-process. Markers (#23) come from issue bodies (remote-unauth).
- **Attacker controls:** #31, #32 (anyone who controls the scanned repo or can comment on the issue — content propagates through the model); #23 (any issue commenter/editor).
- **Attacker does NOT control:** GitHub `scan_token`/`reports_token`, Anthropic API key, OAuth client_secret, operator-authored config (`verify.repo_aliases` / `allowed_clone_hosts` / `token_path_prefixes`), skill prompt files.
- **Existing attacker capabilities (Gate 3 baseline):** can cause arbitrary text to enter the verify-mode data pipeline and influence model output. Downstream operations (posting dispositions to GitHub under the operator's token, writing files from session data) remain subject to CWE-306/441/639 evaluation.
