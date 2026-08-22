# Partition SG-2 (verify) — Trace Agent Data

> Target codebase: `/Users/schenksj/tmp/x/vulnhunter`. First-party production Python under `vulnhunter-agent/` (import root `agent/`).
> Mode: READ-ONLY / static only — do not run code or exploit tests. Use Glob/Grep/Read.

## Partition
- **ID:** SG-2 (verify)
- **Entry point:** `python -m agent --mode=verify <issue-url>...` → `__main__.py` `_amain_verify`
- **Route mount:** `__main__.py:1296` → `asyncio.run(_amain_verify(args))`
- **Reachability:** PRODUCTION — no env gate.
- **Markers:** none (not SEQUENTIAL-FALLBACK).

## File scope (app-specific)
`verify.py`, `_github_verify.py`, `verify_extract.py`, `verify_refs.py`, `verify_resolve.py`, `verify_runner.py`, `verify_post.py`, `_body_reconstruct.py`, `clone.py`, `issues_remote_report.py`, `_llm.py`.

## Shared infrastructure nodes used
config loader (`agent/config.py`), URL helpers (`agent/_url.py`), GitHub shared helpers (`agent/_github.py`), auth/token client (`agent/auth.py`, `agent/token_client.py`), audit writer (`agent/audit.py`, `agent/audit_extract.py`), SDK settings builder (`agent/build_settings.py`).

## Threat model
**Highest-risk partition for attacker-controlled input.** Verify mode fetches GitHub issue bodies, comments, and edit history (#25-27) that are **fully attacker-controllable** — anyone who can comment on (or have an issue created against) a watched repo controls this data. Markers extracted from the issue body (#28-30) are attacker-sourced (some regex-constrained). Cross-repo references in comments (#31) drive **additional repo cloning** (`clone_additional_repo`) — an attacker can point the agent at an arbitrary repo. API responses (#32) are attacker-shapeable. Primary sinks: `_github_verify.py` REST/GraphQL (ref.owner/repo/number into URL path), `verify_resolve.py` `shutil.rmtree`/`copytree` with `results_dir_name` from issue-body marker (regex-constrained — verify CWE-22 guard completeness), `verify_post.py` POST of `original_body` (attacker-controllable reconstructed issue body, posted raw under agent identity) + reopen triggered by LLM verdict from attacker comments (CWE-290), `verify.py:647` `f"https://{host}/{owner}/{repo}.git"`, `_github_verify.py:311,329,384-395` pagination follows `Link: rel="next"` URL from response header (SSRF-adjacent — verify host re-validation). Trace each attacker input forward to every sink across files.

## Inputs (inventory #20-32)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 20 | CLI positional(s) | `__main__.py:1135` | `issue_urls` (`args.targets`) | verify flow | local |
| 21 | CLI `--commit` | `__main__.py:1136` | `commit` | target clone | local |
| 22 | CLI `--scratch-dir` | `__main__.py:1111` | `scratch_dir` | verify staging | local |
| 23 | CLI `--no-post`/`--no-reopen` | `__main__.py:1138-1139` | bools | verify post stage | local |
| 24 | Issue URL → IssueRef | `_github_verify.py:174` | `ref.owner/repo/number` | REST/GraphQL fetch | local (parsed from CLI) |
| 25 | **GitHub issue body** | `_github_verify.py:259` | `FetchedIssue.body` | marker extraction + comments.md | **attacker** |
| 26 | **GitHub issue comments** | `_github_verify.py:268` (`list_comments`) | `IssueComment.body` | comments.md → verify skill | **attacker** |
| 27 | **GitHub issue events / userContentEdits** | `_github_verify.py:334` (`list_events`) + GraphQL edits | `IssueEvent`/`UserContentEdit` | body reconstruction + tamper detection | **attacker** |
| 28 | Issue-body marker `vulnfix-key` | `verify_extract.py:117` | `vulnfix_key` (16 hex) | finding identity | attacker (from issue body) |
| 29 | Issue-body marker `vulnhunt-finding-id` | `verify_extract.py:118` | `finding_id` (VULN-NNN) | finding identity | attacker |
| 30 | Issue-body marker `vulnhunt-results-dir` | `verify_extract.py:119` | `results_dir` | named-report download (`verify_resolve.stage_report`) | attacker (regex-constrained; CWE-22 guarded — verify) |
| 31 | **Cross-repo references in comments** | `verify_refs.py` (LLM-extracted) | `repo_hint` strings | `resolve_repo_hint` → `clone_additional_repo` | **attacker** |
| 32 | GitHub verify API responses (issue/comment/event JSON) | `_github_verify.py:253,268,334` | parsed dicts | verify flow | external (attacker-shapeable) |

## Sinks of note in this partition (from recon pre-pass — verify, do not assume)
- `agent/_github_verify.py:246,285,348,460,554,578` REST/GraphQL — `ref` from CLI issue URL; host from issue URL.
- `agent/_github_verify.py:311,329,384-395` pagination follows `Link: rel="next"` URL from GitHub response — SSRF-adjacent (TLS mitigates; verify no host re-validation).
- `agent/verify.py:647` `f"https://{host}/{owner}/{repo}.git"` — host/owner/repo from issue URL.
- `agent/verify_resolve.py:249-252` `shutil.rmtree(target)` / `shutil.copytree(downloaded.path, destination_dir/results_dir_name)` — `results_dir_name` from issue-body marker (regex-constrained — verify CWE-22 guard).
- `agent/verify_post.py:150-157,168-170,192` POST verdict comment / POST archival comment (`_ARCHIVAL_HEADER + original_body`) / PATCH reopen — `original_body` attacker-controllable reconstructed issue body posted raw; reopen from LLM verdict on attacker comments (CWE-290).
- `agent/clone.py` (shared with SG-1) git subprocess — verify-mode clone of attacker-pointed repo (#31).
