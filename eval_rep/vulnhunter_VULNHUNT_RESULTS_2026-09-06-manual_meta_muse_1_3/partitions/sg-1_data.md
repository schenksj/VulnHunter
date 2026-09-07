# SG-1 partition data — scan/publish/issues pipeline

Audit target repo: `/Users/schenksj/tmp/x/vulnhunter` (read-only mode; write PoCs/tests but do NOT run them).
Branch: eval/model-bakeoff-reports [9234a8e]. Repo URL: https://github.com/capitalone/vulnhunter.

## Assigned inputs (trace ALL of these)

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 1 | CLI positional (repo URL) | `vulnhunter-agent/agent/__main__.py:110` (`targets`) | `repo_url` | operator-local |
| 3 | CLI flags (scan toggles) | `vulnhunter-agent/agent/__main__.py:128-247` | `scan/publish/issues/read_only/enable_bash/…` | operator-local |
| 5 | CLI flags (audit/repo-props) | `vulnhunter-agent/agent/__main__.py:296-373` | `audit_*/app_id/audit_actor/repo_property` | operator-local |
| 6 | Env var config overlay | `vulnhunter-agent/agent/config.py:358,376-409` | `VULNHUNT_<SECTION>_<KEY>`, `VULNHUNT_AGENT_CONFIG`, `ANTHROPIC_API_KEY` | operator-local |
| 7 | TOML config file | `vulnhunter-agent/agent/config.py:332-355,412-422` | `config.toml` all sections | operator-local |
| 17 | Published report contents | `vulnhunter-agent/agent/issues_remote_report.py:81-283` (sparse checkout), `verify_resolve.py:201-255` | report README/poc/`exploit_tests/` | untrusted (report author) |
| 18 | Scan README findings text | `vulnhunter-agent/agent/issues_extract.py:1-9` (Haiku extraction) | `Finding.*` fields → issue title/body | untrusted (scan-model output) |
| 19 | Dedup-pool issue bodies | `vulnhunter-agent/agent/issues_fetch.py:55-66`, `issues_dedup.py:40,50-54` | `OpenIssue.body` (truncated 4k) → LLM dedup | untrusted |
| 20 | LLM JSON outputs | `vulnhunter-agent/agent/_llm.py:284-306,450`, `verify_refs.py:53` | `json.loads(block)`, cross-repo refs | untrusted (model output) |
| 21 | GitHub repo-properties values | `vulnhunter-agent/agent/repo_properties.py:1-25`, `__main__.py:727-752` | custom-property values → findings stream | internal (operator GitHub org config) |
| 22 | Git remote metadata | `vulnhunter-agent/agent/runner.py:256-300`, `clone.py` | `origin` URL, `HEAD` SHA, branch | internal (local git state) |
| 23 | Broker token files | `vulnhunter-agent/agent/token_client.py:55-64,96-100` | `{scan,reports}.json → token` | privileged (operator broker daemon) |
| 24 | OAuth token endpoint response | `vulnhunter-agent/agent/auth.py:115-148` | `access_token / expires_in` | internal (operator IdP) |
| 25 | Cloned target-repo tree | `vulnhunter-agent/agent/clone.py:56-167` | entire checkout → scan SDK `cwd` | untrusted (scanned repo may be third-party) |
| 27 | no-input endpoint: `/installation/repositories` preflight | `vulnhunter-agent/agent/__main__.py:523-590` | N/A (GET, no params) | N/A — auth smoke test only |

## File scope (app-specific)

`vulnhunter-agent/agent/__main__.py` (scan flow), `runner.py`, `clone.py`, `publish.py`,
`issues.py`, `issues_extract.py`, `issues_fetch.py`, `issues_dedup.py`, `issues_render.py`,
`issues_remote_report.py`, `repo_properties.py`, `_llm.py`.

## Shared infrastructure catalog (may be traced through)

URL redact/inject (`agent/_url.py`); GitHub URL/endpoint helpers (`agent/_github.py`);
token client (`agent/token_client.py`, `agent/auth.py`); config loader (`agent/config.py`,
`harness/local_harness/config.py`); SDK settings builder (`agent/build_settings.py`);
stream-event rendering (`agent/_stream_events.py`, `agent/_transient.py`); audit writer
(`agent/audit.py`, `agent/audit_extract.py`, `agent/manifest.py`, `agent/skill_version.py`).

## Threat model for this partition

Entry point: `--mode=scan` full pipeline (clone→scan→publish→issues), operator CLI invocation.
Attacker profile: (a) the local operator or anyone who can invoke the CLI (inputs #1,3,5,6,7);
(b) any party able to publish attacker-controlled report content, author in-scope GitHub issues,
or influence the scanned repo / model output (inputs #17,18,19,20,25).
Sinks in scope: S1 (git spawn `clone.py`), S2 (git spawn `publish.py`), S3 (subprocess/Popen SDK/CLI),
S4 (httpx GitHub/OAuth), S5 (URL interpolation), S6 (filesystem writes), S7 (reads of untrusted trees),
S8 (LLM prompt construction), S9 (markdown→issue rendering).
Key notes: `clone.py` scrubs token from `.git/config` (:145-164); `_preflight_standalone_tokens`
(`__main__.py:523-590`); `publish.py:327-338` builds `rel_path` from `parse_owner_repo(source_repo_url)`;
`issues_render.py:104-118` uses `html.escape` + md-escape; BEGIN/END UNTRUSTED + `_neutralize_markers`
around untrusted prompt content.
