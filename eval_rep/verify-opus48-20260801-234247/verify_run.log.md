# Verify run log — opus48 report

## Phase 0
- scan_id: vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48
- target_repo: /Users/schenksj/tmp/x/vulnhunter @ main [8c2e20a]
- FIXED (11): VULN-001..VULN-011
- comments_evaluation: not provided (0 claims)
- fixed_ids_missing: 0

## Phase 1
Extracted 11 findings into extracted_findings.md using the README fallback source (no scan_manifest.json in this report): VULN-001, VULN-002, VULN-003, VULN-004, VULN-005, VULN-006, VULN-007, VULN-008, VULN-009, VULN-010, VULN-011. Sweep root-cause / pattern fields sourced from the README's Sweep Verification table. PoC and exploit_test paths verified via directory listing. All "Accepted comments claims" sections are "(none)" since phase0_state.json has no claims.

### VULN-002 — NOT_FIXED

Sink at harness/local_harness/clone.py:136 is unchanged: subprocess.run(["git","clone","--depth","1",url,target_dir], ...) with no `--`, no scheme allowlist, and no GIT_ALLOW_PROTOCOL. Entry point at harness/local_harness/batch/run.py:52 still forwards raw REPO_LIST URLs to shallow_clone without validation, so both git option injection and transport-helper RCE remain reachable.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-003 — NOT_FIXED

All four reported sinks in harness/local_harness/clone.py remain unmodified: line 70 `git remote add origin <repo_url>`, line 75 `git fetch --depth=1 origin <commit_hash>`, line 96 `git clone <repo_url> <target_dir>`, and line 104 `git checkout <commit_hash>` still lack a `--` separator and consume repo_url/commit_hash without scheme-host or `^[0-9a-f]{7,40}$` validation. Entry point clone_at_commit is unchanged and still called from benchmark/run.py phase_clone, so leading-dash option injection from benchmark JSON remains exploitable.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-001 — NOT_FIXED

verify.py:194 still assigns the request host from the attacker-controlled issue URL with no allowlist against config.github.host; it flows to make_client (verify.py:197), api_base via _github.py:24-32, and clone_target_repo(..., github_host=host) (verify.py:312) invoking inject_token at clone.py:98. The prescribed host allowlist gate is absent.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-005 — NOT_FIXED

The sink at vulnhunter-agent/agent/verify.py:322-328 still passes `records[0].markers.results_dir` to `stage_report` without deriving or matching an expected scan identity from the invocation. `verify_resolve.stage_report` at verify_resolve.py:201-255 documents the CWE-345 exposure as 'accepted risk' (docstring lines 218-232) deferred to an orchestrator wrapper, but adds no in-process binding, HMAC, or signature check.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=fail, sweep_complete=skipped

### VULN-007 — NOT_FIXED

vulnhunter-fix/scripts/setup_worktree.sh still consumes BASE_BRANCH ($3) unvalidated: line 28 assigns it directly from the arg, and lines 107 (`git fetch origin "$BASE_BRANCH:$BASE_BRANCH"`) and 109 (`git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"`) pass it as positional argv with no leading-dash guard, no `git check-ref-format`, and no `--` separator. Only KEY (line 32) and SLUG (line 46) are guarded, matching the finding's original observation.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-004 — NOT_FIXED

The URL-derived clone dir name is still built by `url.rstrip('/').split('/')[-1]` at harness/local_harness/batch/run.py:29 with no `..`/separator strip, and every `shutil.rmtree` site (clone.py:57, 91, 130) still runs without a realpath-containment check. A repo-wide grep in harness/local_harness/ found no `_contained`/`realpath`/`commonpath` helper, confirming the fix was never landed.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-008 — NOT_FIXED

vulnhunter-agent/agent/verify.py:909 still constructs `allowed_hosts=(host, *config.verify.allowed_clone_hosts)`, where `host` originates from the attacker-derived issue URL via `ghv.issue_host` at verify.py:188-194 with no allowlist gate against `config.github.host`. _process_clone_request forwards that tuple to resolve_repo_hint (verify.py:1001), so the tokenless-SSRF path to attacker infrastructure remains reachable; neither the VULN-001 entry-point pin nor a local sink defense is present.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-006 — NOT_FIXED

OWNER_REPO is still derived by `sed` at vulnhunter-fix/scripts/clone_repo.sh:27 and check_repo_access.sh:11 with no `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$` allowlist. It flows unvalidated into `gh repo fork "$OWNER_REPO"` (clone_repo.sh:44) and `gh api "repos/${OWNER_REPO}"` (check_repo_access.sh:15) without a `--` end-of-options separator, so leading-dash option injection and `../..` API-path traversal remain reachable.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-010 — NOT_FIXED

Inspected vulnhunter-fix/scripts/clone_repo.sh:38-44. FORK_TARGET is still assembled as the single string `--org $FORK_ORG` at line 40 and expanded unquoted at line 44 (`gh repo fork ... $FORK_TARGET`), with no validation of FORK_ORG at the argv capture site (line 20). The array-quoted remediation from fix_strategy has not been applied.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-009 — NOT_FIXED

_compute_vulnfix_key at vulnhunter-agent/agent/issues_extract.py:121 is still a keyless truncated SHA-256 with no HMAC; grep for `hmac` in vulnhunter-agent/agent/ returns nothing. The dedup fetch (issues_fetch.py:92-98) still filters by label only, with no trusted-author gate, so the offline-forgeable pre-post suppression class remains.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-011 — NOT_FIXED

_render_clean_scan at vulnhunter-agent/agent/issues_render.py:242-256 still substitutes SCAN_ID/REPO_SLUG/COMMIT_SHA/APP_ID/timestamps/MODEL_VERSION/SKILL_VERSION verbatim via body.replace, without calling _sanitize_for_issue_body. The findings render path at lines 136-153 does sanitize each attacker field, so the exact asymmetry described in the finding remains in the code.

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

Output: /Users/schenksj/tmp/x/vulnhunter/eval_rep/verify-opus48-20260801-234247/verify_disposition.json
