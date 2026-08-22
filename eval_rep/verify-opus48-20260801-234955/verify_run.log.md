# verify_run log

## Phase 0
- REPO=/Users/schenksj/tmp/x/vulnhunter @ main (8c2e20a3dd2d1f529c51811fe3d272f83cb6a254)
- REPORT=/Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48
- FIXED=VULN-001..011 (all 11 findings in report)
- COMMENTS=none; ADDITIONAL_REPOS=none
- No prompt-injection attempts, no annotated hints, no missing IDs.
- Note: scan targeted commit 82153a0; current HEAD is 8c2e20a. Verifying against current HEAD.

### VULN-003 — NOT_FIXED

All four sinks in `harness/local_harness/clone.py` (lines 70, 75, 96, 104) still invoke git with benchmark-JSON-derived `repo_url`/`commit_hash` and no `--` separator. `parse_source_url` (lines 10-20) performs no scheme/host or `^[0-9a-f]{7,40}$` validation either, so the option-injection class remains fully open.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-002 — NOT_FIXED

Sink at harness/local_harness/clone.py:136-138 unchanged: ['git','clone','--depth','1',url,target_dir] still has no `--` separator, no scheme allowlist, and no GIT_ALLOW_PROTOCOL env. Upstream batch/run.py:52-55 passes REPO_LIST URLs into shallow_clone with no validation. Option-injection and ext::sh transport RCE surfaces both remain.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-005 — NOT_FIXED

Sink at vulnhunter-agent/agent/verify.py:322-328 still passes attacker-authored records[0].markers.results_dir into stage_report with no invocation-derived identity check. The stage_report docstring at vulnhunter-agent/agent/verify_resolve.py:218-232 explicitly labels VULN-005 an "accepted risk" deferred to an out-of-process wrapper, so the proposed fix_strategy was not applied.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-006 — NOT_FIXED

OWNER_REPO in vulnhunter-fix/scripts/clone_repo.sh:27 and check_repo_access.sh:11 is still produced by `sed` with no `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$` allowlist, and the sinks at clone_repo.sh:44 (`gh repo fork "$OWNER_REPO" ...`) and check_repo_access.sh:15 (`gh api "repos/${OWNER_REPO}"`) still lack a `--` separator / path guard. The proposed fix strategy has not been applied.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-004 — NOT_FIXED

The URL-derived clone directory name is still built via `name = url.rstrip("/").split("/")[-1]` in harness/local_harness/batch/run.py:29 with no `..`/separator strip, no allowlist, and no realpath containment check before `os.path.join(BATCH_CLONE_BASE_DIR, name)` at line 54. The rmtree sinks at harness/local_harness/clone.py:57, 91, and 130 still operate on that attacker-derived path unchanged. Grep for `_contained|realpath|commonpath` under harness/ returns zero matches, so the shared containment helper called for by the fix_strategy is absent.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-008 — NOT_FIXED

verify.py:909 still passes `allowed_hosts=(host, *config.verify.allowed_clone_hosts)` where `host` comes from the attacker-controlled issue URL at verify.py:188-194 with no allowlist gate against config.github.host. The recommended entry-point host pin (also cited under VULN-001) has not been applied on main @ 8c2e20a.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-007 — NOT_FIXED

Reviewed vulnhunter-fix/scripts/setup_worktree.sh on main @ 8c2e20a. BASE_BRANCH from $3 (line 28) is still passed unvalidated to `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` at line 107 and `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` at line 109 — no leading-dash guard, no `git check-ref-format` call, no `--` separator, while KEY (line 32) and SLUG (line 46) are guarded. Reported sink is unchanged.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-011 — NOT_FIXED

_render_clean_scan at vulnhunter-agent/agent/issues_render.py:242-256 still substitutes SCAN_ID/REPO_SLUG/COMMIT_SHA/APP_ID/MODEL_VERSION/SKILL_VERSION verbatim via body.replace, while the findings render path (lines 136-150) routes every field through _sanitize_for_issue_body. The reported markup-injection asymmetry persists on main @ 8c2e20a.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-001 — NOT_FIXED

No allowlist gate exists between the attacker-derived issue host and token-bearing sinks: vulnhunter-agent/agent/verify.py:194 binds `host` from the issue URL and passes it straight into `make_client(scan_token, ...)` (line 197) and `_fetch_all_issues(client, host, ...)` (line 199), so `api_base(host)` at _github_verify.py:246 builds attacker-host REST URLs that receive the Bearer scan token. Defense-in-depth is also absent in `api_base` (_github.py:24-32), and the sibling VULN-008 pattern `allowed_hosts=(host, *config.verify.allowed_clone_hosts)` still stands at verify.py:909.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-010 — NOT_FIXED

vulnhunter-fix/scripts/clone_repo.sh:40 still assigns `FORK_TARGET="--org $FORK_ORG"` as a single string, and line 44 still expands `$FORK_TARGET` unquoted inside `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false`. No array conversion and no `^[A-Za-z0-9._-]+$` validator on FORK_ORG (parsed unchecked at line 20), so word-splitting into additional gh flags remains fully open.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-009 — NOT_FIXED

_compute_vulnfix_key at vulnhunter-agent/agent/issues_extract.py:121 still returns a keyless truncated SHA-256 (no HMAC/server secret), and fetch_open_issues_with_label at vulnhunter-agent/agent/issues_fetch.py:92-98 still filters only by label/state — no trusted-bot-author gate before feeding dedup() (issues_dedup.py:339). Both halves of the fix strategy are absent on main @ 8c2e20a.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

## Summary

| ID | Verdict |
|---|---|
| VULN-001 | NOT_FIXED |
| VULN-002 | NOT_FIXED |
| VULN-003 | NOT_FIXED |
| VULN-004 | NOT_FIXED |
| VULN-005 | NOT_FIXED |
| VULN-006 | NOT_FIXED |
| VULN-007 | NOT_FIXED |
| VULN-008 | NOT_FIXED |
| VULN-009 | NOT_FIXED |
| VULN-010 | NOT_FIXED |
| VULN-011 | NOT_FIXED |

Counts: 0 FIXED, 11 NOT_FIXED, 0 PARTIAL, 0 INCONCLUSIVE, 0 INVALID_INPUT

Output: /Users/schenksj/tmp/x/vulnhunter/eval_rep/verify-opus48-20260801-234955/verify_disposition.json
