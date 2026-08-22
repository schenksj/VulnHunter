# SG-1 — agent scan flow

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry point:** EP-1 — `vulnhunter-agent` `agent --mode=scan <repo-url>`

**Call graph:** `load_config` → `_apply_*_overrides` → `writer_from_config` → `_run_scan_flow` → `_preflight_standalone_tokens` → `_resolve_repo_properties` → `shallow_clone` → `run_vulnhunt` → `_short_sha` → `publish_results` → `extract_findings` → `build_finding_events` → `post_issues` (`issues_fetch` → `issues_dedup` → `issues_render` → `_create_issue`) → `write_manifest`

## File scope (all under `vulnhunter-agent/`)

`agent/__main__.py`, `agent/runner.py`, `agent/clone.py`, `agent/publish.py`, `agent/issues.py`, `agent/issues_extract.py`, `agent/issues_fetch.py`, `agent/issues_dedup.py`, `agent/issues_render.py`, `agent/issues_remote_report.py`, `agent/repo_properties.py`, `agent/skill_version.py`, `agent/_url.py`, `agent/_github.py`
Shared nodes reachable: `config.py`, `token_client.py`, `auth.py`, `audit.py`, `manifest.py`, `_llm.py`, `_stream_events.py`, `_transient.py`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 1 | CLI positional | `agent/__main__.py:797,862` | `repo_url = args.targets[0]` | P |
| 3 | CLI flag `--clone-dir` | `agent/__main__.py:901` | `clone_base` | P |
| 4 | CLI flag `--scan-id` | `agent/__main__.py:914` | `args.scan_id` → OTEL attrs | P |
| 5 | CLI flag `--enable-bash` | `agent/__main__.py:916` | `args.enable_bash` → SDK tool allow-list | P |
| 6 | CLI flag `--issues-target-repo` | `agent/__main__.py:1052` | `target_repo_url` | P |
| 9 | CLI flags `--audit-events-path`/`--audit-findings-path` | `agent/__main__.py:673-675` | `updates[...]` | P |
| 10 | CLI flag `--repo-property NAME=VALUE` (repeatable) | `agent/__main__.py:712-723` | `raw` → `values[name]` | P |
| 11 | Env var | `agent/config.py:344` | `VULNHUNT_AGENT_CONFIG` (config path) | E |
| 12 | Env var (generic override) | `agent/config.py:391` | `VULNHUNT_<SECTION>_<KEY>` — overrides **every** config key incl. hosts/tokens | E |
| 13 | Env var | `agent/config.py:446` | `ANTHROPIC_API_KEY` | E |
| 14 | Config file (TOML) | `agent/config.py:421` | `raw = tomllib.load(fh)` | P |
| 15 | Env inheritance into subprocess | `agent/clone.py:95`, `publish.py:259` | `os.environ.copy()` → git env (`GIT_*`, `GIT_SSH_COMMAND`, `http_proxy`) | E |
| 16 | File (token broker dir) | `agent/token_client.py:106` | `json.loads(path.read_text())["token"]` | P |
| 17 | File from cloned repo | `agent/issues_extract.py:198` | `content = readme.read_text()` (scan README) | **U** |
| 18 | Filesystem enumeration in clone | `agent/issues_extract.py:141-145` | `results_dir/poc/*`, `exploit_tests/*` filenames | **U** |
| 19 | LLM JSON | `agent/issues_extract.py:273-288` | `parsed["findings"][i]` → all 12 `Finding` fields | **M** |
| 21 | LLM JSON | `agent/issues_dedup.py:316` | `parsed["duplicates"]` | M |
| 22 | GitHub API response | `agent/repo_properties.py:182,213-219` | `entry["property_name"]`, `entry["value"]` | A |
| 23 | Remote git tree listing | `agent/issues_remote_report.py:140-152` | `owner_dir.rglob("*VULNHUNT_RESULTS*")` → `newest` | A |
| 35 | Filesystem enum in clone | `agent/runner.py:228-241,398-424` | `*_VULNHUNT_RESULTS_*` dir (model-chosen name) | **M** |
| 36 | git metadata of clone | `agent/runner.py:256-330` | `repo_url`, `branch_label` from `git remote get-url` / `rev-parse` | **U** |
| 37 | Template file | `agent/issues_render.py:127,226-227` | `templates/issue_body.md`, `clean_scan_*.md` | P |
| 39 | GitHub preflight response | `agent/__main__.py:583-606,631` | `resp.text`, `resp.headers` → error message | A |

## Recon leads for this partition (verify independently — do not assume)

- `issues_extract.py:200-206` builds an LLM prompt from the scanned repo's README with **no nonce envelope** (AP-A prompt injection → controls `M` rows #19/#21).
- `issues_render.py:155-160` — `_sanitize_for_issue_body` reportedly skips 5 of the 12 `Finding` fields before they are rendered into a GitHub issue body posted under the operator's identity.
- `runner.py:228-241,398-424` — model-chosen `*_VULNHUNT_RESULTS_*` directory name used for filesystem operations without path normalization.
- `_url.py:80-126` — token interpolated into a clone URL; allow-list uses **path-prefix** semantics; check host/scheme/userinfo bypasses.
- `_github.py:35 parse_owner_repo` — untrusted segments interpolated into both API paths and filesystem paths.
- `config.py:391` — `VULNHUNT_<SECTION>_<KEY>` overrides every config key including hosts and token endpoints.
