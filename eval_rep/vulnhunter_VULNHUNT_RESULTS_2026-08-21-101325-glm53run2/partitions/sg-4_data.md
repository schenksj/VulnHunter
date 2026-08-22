# Partition SG-4 — Issues posting stage

## Scan context

- **Repo root (codebase under audit):** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability:** PRODUCTION — shipped in the `vulnhunter-agent` package; entry via `python -m agent` (`__main__.py`); no env gates in the dispatch path.
- **Scan mode:** read-only. The Bash tool is unavailable — use Read/Grep/Glob/Write only.
- **Coverage note:** input #32 is also assigned to SG-2; aggregation dedups.

## Assigned inputs (#27, #29, #30, #32)

Trust levels: **remote-unauth** = any GitHub principal who can author/edit/comment on the referenced issue (no authorship check in code); **2nd-order** = content of the scanned/published repo (attacker-influenced if a third party controls that repo).

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 27 | Scanned-repo results README.md | issues_extract.py:195-206 | `content` → LLM prompt | scan / issues stage | 2nd-order |
| 29 | Open GitHub issues list (dedup pool) | issues_fetch.py:55-129 | `OpenIssue.body/title/labels` | issues stage | remote-unauth (target repo) |
| 30 | GitHub repo custom properties | repo_properties.py:83-192 | `RepoProperties.values` | both (audit on) | remote (target repo) |
| 32 | LLM JSON outputs | _llm.py:383-473 | findings / dedup decisions / dispositions | issues + verify | 2nd-order |

## File scope

**Entry point group:** `post_issues` (scan tail / `--no-scan --issues`).

**App-specific files** (paths relative to repo root):
- vulnhunter-agent/agent/issues.py
- vulnhunter-agent/agent/issues_extract.py
- vulnhunter-agent/agent/issues_fetch.py
- vulnhunter-agent/agent/issues_dedup.py
- vulnhunter-agent/agent/issues_render.py
- vulnhunter-agent/agent/repo_properties.py
- vulnhunter-agent/agent/templates/issue_body.md, clean_scan_body.md, clean_scan_comment.md (render templates — read as render inputs; the render/sanitizer code in issues_render.py is the audit focus)

**Shared nodes used** (trace through them; findings focus on first-party callers):
- vulnhunter-agent/agent/_llm.py — LLM prompt/JSON calls (input #32 source)
- vulnhunter-agent/agent/config.py — env/TOML resolution
- vulnhunter-agent/agent/token_client.py, auth.py — GitHub roles
- vulnhunter-agent/agent/_github.py — api_base / parse_owner_repo
- vulnhunter-agent/agent/audit.py — JSONL audit emission

## Threat model (Phase 1)

No entry point enforces, binds, or authorizes an *inbound* caller.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `--mode=scan` CLI (clone → scan → publish → issues) | NONE | NONE | NONE |

- **Attacker profile:** #29 is authored by anyone who can open/comment on issues in the target repo; #27/#32 are driven by scanned-repo content (whoever controls that repo); #30 by whoever can set repo custom properties.
- **Attacker controls:** #27, #32 (scanned-repo owner); #29 (any principal able to open issues on the target repo); #30 (target-repo property setters).
- **Attacker does NOT control:** GitHub `scan_token`/`reports_token`, Anthropic API key, operator-authored config, skill prompt files.
- **Existing attacker capabilities (Gate 3 baseline):** can cause arbitrary text to enter the issues-stage pipeline (open-issue bodies, repo properties, scan-report content). Downstream operations — rendering and posting issue bodies under the operator's token, dedup-suppression decisions, REST URL construction — remain subject to CWE-306/441/639 evaluation.
