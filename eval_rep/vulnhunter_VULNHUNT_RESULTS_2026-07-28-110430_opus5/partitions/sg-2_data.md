# SG-2 — agent verify flow

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry point:** EP-2 — `vulnhunter-agent` `agent --mode=verify <issue-url>…`

**This partition carries the AP-B attack surface (any GitHub issue participant — the lowest-privilege remote attacker). Treat it as highest priority.**

**Call graph:** `load_config` → `_issue_url_to_repo_url` → `run_verify` → `_fetch_all_issues` (`get_issue` / `list_comments` / `list_events` / `list_user_content_edits` → `reconstruct_original` → `extract_markers`) → `_enforce_homogeneity` → `_contained_run_dir` → `clone_target_repo` → `stage_report` (`download_named_report`) → `_preflight_clone_requests` (`extract_cross_repo_references` → `resolve_repo_hint` → `_sanitize_clone_subdir` → `clone_additional_repo`) → `write_comments_file` → `_run_skill` → `classify_output` → `_post_dispositions` (`_render_verdict_comment` → `post_comment` → `reopen_issue`)

## File scope (all under `vulnhunter-agent/`)

`agent/verify.py`, `agent/verify_extract.py`, `agent/verify_refs.py`, `agent/verify_resolve.py`, `agent/verify_runner.py`, `agent/verify_post.py`, `agent/_github_verify.py`, `agent/_body_reconstruct.py`, `agent/clone.py`, `agent/issues_remote_report.py`, `agent/_url.py`, `agent/_github.py`
Shared nodes reachable: `config.py`, `token_client.py`, `auth.py`, `audit.py`, `_llm.py`, `_stream_events.py`, `_transient.py`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 2 | CLI positional | `agent/__main__.py:1135` | `issue_urls = args.targets` | P |
| 7 | CLI flag `--scratch-dir` | `agent/__main__.py:1111` | `scratch_dir` | P |
| 8 | CLI flag `--commit` (git ref) | `agent/__main__.py:1137` | `args.commit` | P |
| 9 | CLI flags `--audit-events-path`/`--audit-findings-path` | `agent/__main__.py:673-675` | `updates[...]` | P |
| 10 | CLI flag `--repo-property NAME=VALUE` | `agent/__main__.py:712-723` | `raw` → `values[name]` | P |
| 11 | Env var | `agent/config.py:344` | `VULNHUNT_AGENT_CONFIG` | E |
| 12 | Env var (generic override) | `agent/config.py:391` | `VULNHUNT_<SECTION>_<KEY>` — overrides every config key incl. hosts/tokens | E |
| 13 | Env var | `agent/config.py:446` | `ANTHROPIC_API_KEY` | E |
| 14 | Config file (TOML) | `agent/config.py:421` | `raw = tomllib.load(fh)` | P |
| 15 | Env inheritance into subprocess | `agent/clone.py:95`, `issues_remote_report.py:67` | `os.environ.copy()` → git env | E |
| 16 | File (token broker dir) | `agent/token_client.py:106` | `json.loads(...)["token"]` | P |
| 22 | GitHub API response | `agent/repo_properties.py:182,213-219` | `entry["property_name"]`, `entry["value"]` | A |
| 24 | Remote git tree listing | `agent/issues_remote_report.py:245-266` | `matches` for `results_dir_name` | A |
| 25 | GitHub API response | `agent/_github_verify.py:253-262` | `data["state"/"state_reason"/"title"/"body"/...]` → `FetchedIssue` | **U** |
| 26 | GitHub API response | `agent/_github_verify.py:298-305` | `item["body"]`, `item["user"]["login"]` → `IssueComment` | **U** |
| 27 | GitHub API response | `agent/_github_verify.py:360-366` | `item["event"/"actor"/"commit_id"]` → `IssueEvent` | U |
| 28 | GitHub GraphQL response | `agent/_github_verify.py:482-535` | `node["diff"]`, `node["editor"]["login"]` → `UserContentEdit` | **U** |
| 29 | HTTP response header | `agent/_github_verify.py:311,370` | `resp.headers["link"]` → `next_url` (**followed**) | A |
| 30 | Derived from #28 | `agent/_body_reconstruct.py:81` | `snapshot = oldest["diff"]` — becomes "original body" | **U** |
| 31 | Markers parsed from #25/#30 | `agent/verify_extract.py:117-145` | `vulnfix_key`, `finding_id`, `results_dir` | **U** |
| 32 | LLM JSON over #26 | `agent/verify_refs.py:109-148`, `verify.py:921-953` | `references[i]["repo_hint"]`, `["claim_excerpt"]` | **M over U** |
| 33 | LLM file output | `agent/verify_runner.py:165-171` | `out_dir/verify_disposition.json` (schema-validated) | M |
| 34 | Derived from #33 | `agent/verify.py:1107-1122` | `entry["finding_id"/"verdict"/"issue_comment"]` | M |
| 40 | Config aliases | `agent/verify_resolve.py:100` | `aliases[cleaned]` → clone URL | P |

## Recon leads for this partition (verify independently — do not assume)

- **Tier-1 lead:** `verify_post.py:55-80,168` + `verify.py:1122` — the LLM's `issue_comment` markdown is posted **verbatim** as a GitHub comment under the operator's identity; the model's input is attacker-authored issue comments (#26). U→M→GitHub content-injection chain.
- `verify_resolve.py:218-232` documents an **explicit non-binding** of caller identity; `verify_extract.py:117-145` → `verify_resolve.py:249-252` turns AP-B-controlled issue markers (`results_dir`) into a filesystem path. `_sanitize_clone_subdir` guards the sibling-clone path but reportedly not this one. Check for path traversal.
- `_body_reconstruct.py:81` treats the **oldest** `userContentEdit` diff as the authoritative "original body" — an attacker who can edit an issue controls what the tool believes was originally written.
- `_github_verify.py:311,370,384` — the `Link` pagination header URL is followed with **no host re-validation** (SSRF / credential leakage: does the auth header ride along?).
- `verify_refs.py:109-148` → `clone_additional_repo` — `repo_hint` is LLM output derived from attacker comments and selects a clone target.
- `_url.py:80-126` — token interpolated into clone URL; path-prefix allow-list semantics.
