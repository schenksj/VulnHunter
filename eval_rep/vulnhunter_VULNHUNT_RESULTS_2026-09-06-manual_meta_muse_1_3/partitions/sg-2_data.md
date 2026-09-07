# SG-2 partition data — verify pipeline

Audit target repo: `/Users/schenksj/tmp/x/vulnhunter` (read-only mode; write PoCs/tests but do NOT run them).
Branch: eval/model-bakeoff-reports [9234a8e]. Repo URL: https://github.com/capitalone/vulnhunter.

## Assigned inputs (trace ALL of these)

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 2 | CLI positional (issue URLs) | `vulnhunter-agent/agent/__main__.py:110` (`targets`) | `issue_urls` | operator-local |
| 4 | CLI flags (verify) | `vulnhunter-agent/agent/__main__.py:252-272` | `commit/scratch_dir/no_post/no_reopen` | operator-local |
| 5 | CLI flags (audit/repo-props) | `vulnhunter-agent/agent/__main__.py:296-373` | `audit_*/app_id/audit_actor/repo_property` | operator-local |
| 6 | Env var config overlay | `vulnhunter-agent/agent/config.py:358,376-409` | `VULNHUNT_<SECTION>_<KEY>`, `VULNHUNT_AGENT_CONFIG`, `ANTHROPIC_API_KEY` | operator-local |
| 7 | TOML config file | `vulnhunter-agent/agent/config.py:332-355,412-422` | `config.toml` all sections | operator-local |
| 12 | GitHub issue body (markers) | `vulnhunter-agent/agent/verify_extract.py:77-95`, `verify.py:9-14` | `vulnfix-key / vulnhunt-finding-id / vulnhunt-results-dir` | untrusted (issue author/editor) |
| 13 | GitHub issue comments | `vulnhunter-agent/agent/_github_verify.py:268-332`, `verify.py:9-14` | `comments[].body` → narrative/`comments.md` | untrusted (commenter) |
| 14 | GitHub userContentEdits diffs | `vulnhunter-agent/agent/_github_verify.py:403-478`, `verify.py:9-14` | `diff` → `reconstruct_original` | untrusted (editor) |
| 15 | GitHub issue events | `vulnhunter-agent/agent/_github_verify.py:333-383` | `event/commit_id/actor` → narrative | untrusted |
| 16 | Verify `repo_hint` strings | `vulnhunter-agent/agent/verify_refs.py:53` (LLM JSON), `verify_resolve.py:63-100` | `hint` → clone URL | untrusted (derived from #13-15 via LLM) |
| 20 | LLM JSON outputs | `vulnhunter-agent/agent/_llm.py:284-306,450`, `verify_refs.py:53` | `json.loads(block)`, cross-repo refs | untrusted (model output) |
| 21 | GitHub repo-properties values | `vulnhunter-agent/agent/repo_properties.py:1-25`, `__main__.py:727-752` | custom-property values → findings stream | internal (operator GitHub org config) |
| 22 | Git remote metadata | `vulnhunter-agent/agent/runner.py:256-300`, `clone.py` | `origin` URL, `HEAD` SHA, branch | internal (local git state) |
| 23 | Broker token files | `vulnhunter-agent/agent/token_client.py:55-64,96-100` | `{scan,reports}.json → token` | privileged (operator broker daemon) |
| 24 | OAuth token endpoint response | `vulnhunter-agent/agent/auth.py:115-148` | `access_token / expires_in` | internal (operator IdP) |
| 26 | Additional-repo checkouts | `vulnhunter-agent/agent/verify_resolve.py:125-159` | resolved hint checkouts | untrusted (hint-selected) |

## File scope (app-specific)

`vulnhunter-agent/agent/verify.py`, `_github_verify.py`, `_body_reconstruct.py`,
`verify_extract.py`, `verify_refs.py`, `verify_resolve.py`, `verify_runner.py`,
`verify_post.py`, `clone.py`, `issues_remote_report.py`.

App-specific sink note (NOT shared infra): `verify_resolve.resolve_repo_hint` +
`clone_additional_repo` (attacker-influenced clone-target selection) belong to this partition.

## Shared infrastructure catalog (may be traced through)

URL redact/inject (`agent/_url.py`); GitHub URL/endpoint helpers (`agent/_github.py`);
token client (`agent/token_client.py`, `agent/auth.py`); config loader (`agent/config.py`);
SDK settings builder (`agent/build_settings.py`); audit writer (`agent/audit.py`,
`agent/audit_extract.py`, `agent/manifest.py`, `agent/skill_version.py`).

## Threat model for this partition

Entry point: `--mode=verify` full pipeline (fetch→clone→preflight→skill→post), operator CLI invocation.
Attacker profile: (a) the local operator (inputs #2,4,5,6,7); (b) any party able to author/edit/comment
on in-scope GitHub issues or influence hint/LLM-derived fields (inputs #12-16, #20, #26).
No code verifies author/collaborator status; `verify_resolve.py:218-232` documents authorship
restriction as the wrapper's job. Markers in issue bodies are unauthenticated.
Sinks in scope: S1 (git spawn `clone.py`), S3 (subprocess/Popen), S4 (httpx), S6 (filesystem writes),
S7 (reads of untrusted JSON), S8 (LLM prompt construction).
Key notes: marker regexes + `..`/`/`/`\` rejection (`verify_extract.py:83-95`);
SSRF allow-list (`verify_resolve.py:89-99`); token path-prefix scoping (`_url.py:80-126`);
`_path_is_authorized` (:63-77) uses equality-or-`prefix + "/"` nesting.
