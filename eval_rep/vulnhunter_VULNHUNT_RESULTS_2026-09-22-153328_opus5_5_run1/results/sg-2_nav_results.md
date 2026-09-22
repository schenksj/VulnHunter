# SG-2 NAV trace results — Publish & report download

Class group: NAV (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, signal spoofing, mass assignment, parameter pollution).
Mode: READ-ONLY. Files read: agent/publish.py, issues_remote_report.py, _github.py, manifest.py, __main__.py (856-1088, 1149-1166), runner.py (228-244, 398-431, 700-716), verify_resolve.py (195-260), verify.py (grep), clone.py (60-100).

Context: CLI/batch tool, no inbound listener. Threat-model rows all NONE for auth/identity/per-resource authz. CSRF not applicable (no HTTP server, no browser-session state). No authorization helpers exist to compare coverage against (post-trace helper audit: N/A — single CLI flow, no sibling handlers).

## Disposition table

| # | Input | Disposition | Detail |
|---|---|---|---|
| 1 | `repo_url` (scan CLI) | **CANDIDATE** | publish.py:327-343 + issues_remote_report.py:106-152 — report namespace keyed on `(owner, name)` only, host and case dropped → cross-source namespace collision/poisoning (CWE-639/CWE-706). See NAV-SG2-01 |
| 1 | `repo_url` → `..` owner/name segments | CROSS-CLASS | publish.py:331-343 (rmtree/copytree on `dest_clone/<owner>/<name>/...`; `parse_owner_repo` _github.py:50-56 keeps `..`), suspected class INJ (CWE-22 path traversal / arbitrary rmtree) |
| 1 | `repo_url` → publish/ensure_destination_repo | SAFE (NAV) | ensure_destination_repo uses `publish.destination_repo` (op-config), not #1; user-namespace creation fails closed on login mismatch (publish.py:122-127); token-host check fails closed (publish.py:199-211) |
| 1 | `repo_url` → `inject_token` for destination | SAFE (NAV) | token attached only to config-sourced destination URL (publish.py:253-257; issues_remote_report.py:108,211); #1 never selects credential target in this partition |
| 27 | results_dir contents (LLM-derived) → copytree → reports repo | CROSS-CLASS | publish.py:343 `shutil.copytree(results_dir, target)` (symlinks=False → dereferences), suspected class INJ (CWE-59 link following → host-file disclosure into reports repo) |
| 27 | results_dir → manifest (scan_manifest.json) | SAFE | manifest.py:79-105 — `posted/skipped/failed` come from PostSummary (agent-computed, not LLM); `findings` are extractor output validated by schema; `scan_id` = results_dir.name (agent-computed runner.py:398-408). No privileged field an LLM-authored file can set; no role/status mass-assignment path |
| 24 | results-dir selection (model-created `*_VULNHUNT_RESULTS_*` dirs, newest by mtime) | **CANDIDATE** | runner.py:228-244,714 + issues_remote_report.py:152 — attacker-steered agent can create a sibling results dir with an attacker-chosen name that is selected for publish and then pinned as "latest" forever by lexicographic max. See NAV-SG2-02 |
| 35 | downloaded latest report (`--no-scan --issues`) | **CANDIDATE** (via NAV-SG2-01/02) | issues_remote_report.py:140-163 — newest-by-basename across all `*VULNHUNT_RESULTS*` dirs under an owner/name bucket shared by any host / any scan that parses to the same owner/name; no binding to source host, commit, or publishing run. Report then drives issue filing on the victim repo (__main__.py:986-1068) |
| 35 | downloaded report symlinks (README.md → host path) | CROSS-CLASS | issues_remote_report.py:143 `(p/"README.md").is_file()` follows symlinks committed in reports repo; verify_resolve.py:255 copytree dereferences — suspected class INJ (CWE-59). (verify copytree is SG-4 scope) |
| 35 | `download_named_report` (verify) owner/name from issue URL | **CANDIDATE** | issues_remote_report.py:209-249 via verify.py:306,323 — report bucket selected by issue URL owner/name with no host binding and no binding to the issue's authenticity. See NAV-SG2-03 |

### Absent-input analysis
- `source_commit_hash` absent → `"unknown"` segment (publish.py:243); timestamp absent → `"unknown"` (_github.py:59-62). No security check gated on presence; only effect is overwrite-by-rmtree of a same-named prior "unknown" bucket (integrity, captured in NAV-SG2-01 collision).
- reports token absent → hard fail (publish.py:72-75, 207-211; issues_remote_report.py:100-104, 198-202). Fail-closed.
- `destination_repo` absent → hard fail (issues_remote_report.py:95-99, 191-195). Fail-closed.
- `results_dir_name` empty → hard fail (issues_remote_report.py:203-207). Fail-closed.
No CVB found.

---

## Candidates

#### [NAV-SG2-01] Report namespace ignores host → cross-source report poisoning of another repo's bucket
- **Input**: #1 `repo_url` (scan CLI positional, `targets[0]`); consumed again by #35
- **Class**: CWE-639 (authorization bypass through user-controlled key) / CWE-706 (incorrectly resolved name)
- **Severity**: High (default for cross-principal state change; Phase 2b may adjust)
- **Location**: vulnhunter-agent/agent/publish.py:242, 327-343; _github.py:35-56; issues_remote_report.py:106-107, 133-152
- **Gate 0 (intended behavior?)**: Namespacing under `<owner>/<repo>` is intended to keep sources separate (docstring publish.py:225-231). Dropping the host (and preserving case) means two distinct principals map to one bucket — unintended.
- **Gate 1 (reachable?)**: `publish_results` called at __main__.py:940 (scan + publish); `download_latest_report` at __main__.py:988 (`--no-scan --issues`). Both production.
- **Gate 2a (attacker-controlled?)**: #1 is op-cli, supplied by whoever feeds the scan queue (Phase 1 E1). Attacker supplies `https://attacker.example/victim-org/victim-repo` (any host; clone proceeds without token because inject_token host-mismatch, clone.py:99-104). Repo content (and thus README via the agent) is attacker-authored (E2).
- **Gate 2b (sanitization?)**: `parse_owner_repo` returns first two path segments only; host discarded (_github.py:43-56). `_validate_token_compatibility` checks only `destination_repo` host (publish.py:192-206), never source host. No check that source host == `config.github.host`. None.
- **Gate 3 (new capability?)**: Attacker (no write access to reports repo) gets their report committed under `victim-org/victim-repo/<ts>/<sha>/...` by the bot's reports token. A later `--no-scan --issues https://github.com/victim-org/victim-repo` run picks the newest-by-name dir in that bucket (issues_remote_report.py:152) — the attacker's — and files its findings as issues on the real victim repo with the scan token, with a report_url pointing to attacker content (__main__.py:996-1000, 1052-1068). Also `rmtree(target)` (publish.py:339-341) overwrites a victim report with same ts/sha/name. Prerequisite (submit a URL) does not already grant writes into another repo's report bucket.
- **Entry Point**: `python -m agent --mode=scan <url> --publish`; later `--no-scan --issues <victim-url>`
- **Data Flow**: __main__.py:862 `repo_url=args.targets[0]` → __main__.py:944 `source_repo_url=repo_url` → publish.py:242 `_parse_owner_repo` → _github.py:43-56 (host dropped) → publish.py:327-343 target path/copytree → git push publish.py:370-379 → [store: reports repo] → issues_remote_report.py:106-152 `download_latest_report(victim_url)` sparse `/{owner}/{name}/*`, `max(name)` → __main__.py:994 `results_dir=download.path` → issues_stage.post_issues on victim repo (__main__.py:1057).
- **Root Cause**: The storage key for per-repo reports omits the source host (and is case-sensitive while GitHub owner/repo are case-insensitive), so any URL whose first two path segments equal a victim's owner/repo writes into and is read back as that victim's report set.
- **Exploitability**: Single queued scan request with a crafted host; persists until a newer-sorting report appears. Also `Victim-Org/Victim-Repo` vs `victim-org/victim-repo` split buckets (stale report served).

#### [NAV-SG2-02] "Latest report" selection trusts attacker-choosable directory names (pinning / report spoofing)
- **Input**: #24 (model-created results dirs in clone) → published name → #35 selection
- **Class**: CWE-345 (insufficient verification of data authenticity) / security-signal spoofing of "which report is current"
- **Severity**: Medium
- **Location**: runner.py:228-244 (`_find_results_dir` newest by mtime, called runner.py:714 after session); publish.py:329,337 (name reused verbatim); issues_remote_report.py:140-152 (`max(candidates, key=p.name)`, rglob matches `*VULNHUNT_RESULTS*` at any depth)
- **Gate 0**: Selecting the agent-precomputed dir (runner.py:565) is intended; selecting a sibling the agent created is not. Lexicographic max over full basename compares `{clone}_VULNHUNT_RESULTS_{tag}_` before the timestamp, so ordering is not by time at all.
- **Gate 1**: runner.py:714 on every scan; issues_remote_report.py:152 on every `--no-scan --issues`.
- **Gate 2a**: Prompt injection in scanned repo (E2) steers the auto-approved Write tool to create e.g. `app_VULNHUNT_RESULTS_zzzz_2099-12-31-235959/README.md` last (newest mtime). Also any nested dir inside a results dir containing `VULNHUNT_RESULTS` + README.md is a download candidate (rglob, any depth).
- **Gate 2b**: `_check_no_prior_results` runs only before the session (runner.py:611); no post-session check that the discovered dir equals the precomputed `results_dir`; no timestamp parse in download selection.
- **Gate 3**: Beyond controlling one scan's README, attacker makes their report sort as "latest" for the repo permanently: after the injection is removed and clean scans are published, `--no-scan --issues` keeps serving the attacker-named report (tag `zzzz` / year 2099 beats every real run). Suppresses real findings / files fake ones against the victim repo.
- **Entry Point**: scan session → publish; later `--no-scan --issues`
- **Data Flow**: untrusted repo content → agent Write → clone_dir/<attacker-name>/ → runner.py:714 `_find_results_dir` → __main__.py:940 publish → publish.py:337 target name → reports repo → issues_remote_report.py:142-152 `max(name)` → issues stage.
- **Root Cause**: Results-dir identity and recency are derived from filesystem names/mtimes writable by the untrusted agent, not from the value the runner generated.
- **Exploitability**: Requires successful prompt injection (Write tool auto-approved per Phase 1 TB3); chain → one tier lower than a direct attack.

#### [NAV-SG2-03] Verify `download_named_report` selects report bucket from issue-URL owner/repo without host binding
- **Input**: #35 path via verify (`target_repo_url` from issue URL #10, `results_dir_name` marker from issue body)
- **Class**: CWE-639
- **Severity**: Medium (cross-principal read of report content into a verify run whose output is posted to the attacker-named issue host)
- **Location**: verify.py:306,323 → verify_resolve.py:236-255 → issues_remote_report.py:209-249
- **Gate 0**: verify_resolve.py:218-231 explicitly accepts marker spoofing *within* an issue's own repo (VULN-005/006 accepted risk). It does not address the owner/repo being taken from an issue on a different host: `https://attacker.example/victim-org/victim-repo/issues/1` maps to the victim's bucket.
- **Gate 1**: verify mode production path (verify.py:323).
- **Gate 2a**: Issue URL (#10) and marker text are attacker-authored (E4/E5); host unchecked vs config (Phase 1 G9).
- **Gate 2b**: `parse_owner_repo` drops host (_github.py:43-56); no check that the issue host equals `config.github.host` before reading the reports repo with the reports token.
- **Gate 3**: Attacker who controls an issue on any host names a victim's private report dir; the bot downloads it with the reports token, stages it for the verify agent, and posts the verdict/comment (derived from that report) to the attacker's issue host. Attacker has no read access to the private reports repo otherwise.
- **Note**: Overlaps Phase 1 G9 (token to issue host) which belongs to SG-4; this candidate is the reports-bucket IDOR component and is fixed independently (bind bucket to verified host).
- **Data Flow**: verify CLI issue URL → verify.py:643 `_target_repo_url(records, host)` → verify.py:323 `stage_report(target_repo_url, markers.results_dir, ...)` → issues_remote_report.py:209 `parse_owner_repo` → sparse `/{owner}/{name}/*` → rglob match → verify_resolve.py:255 copytree → verify agent → comment posted to issue host.

## Cross-class flags
- CROSS-CLASS (#1, publish.py:339-343, INJ — CWE-22: `..` owner/name segments escape `dest_clone`; `rmtree(target)` on path outside the temp clone)
- CROSS-CLASS (#27, publish.py:343, INJ — CWE-59: copytree dereferences symlinks in LLM-written results dir → host files pushed to reports repo)
- CROSS-CLASS (#35, issues_remote_report.py:143 / verify_resolve.py:255, INJ — CWE-59: symlinks committed in reports repo followed on read/copy)
- Note (out of scope, SG-1): clone.py:81 cache keyed by basename only — same identity-collision family as NAV-SG2-01.
