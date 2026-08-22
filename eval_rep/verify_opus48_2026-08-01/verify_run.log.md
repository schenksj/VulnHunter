# Verify run log

## Phase 0 — pre-flight

Target repo: `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a` (main). Report:
`eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48` (fallback layout,
no `scan_manifest.json`; README.md + poc/ + exploit_tests/ + phase3_output.md +
phase3d_output.md all present). All 11 IDs (VULN-001..VULN-011) found in the
report's summary table — none missing. No `COMMENTS` file supplied
(`comments_evaluation.provided = false`, 0 claims). Proceeding to phase 1.

## Phase 1 — extract findings

Extracted VULN-001 through VULN-011 directly from README.md's field tables and
the phase3d_output.md sweep table (root causes RC-1..RC-5, grep patterns).
Wrote `extracted_findings.md` with one section per ID. No comments claims to
attach (no COMMENTS file supplied).

## Phase 2 — per-VULN verification

### VULN-002 — NOT_FIXED

The reported sink at `harness/local_harness/clone.py:136-138` is byte-identical
to the pre-fix construct: `[\"git\", \"clone\", \"--depth\", \"1\", url,
target_dir]` still lacks a `--` separator, scheme/host allowlist, and any
`GIT_ALLOW_PROTOCOL` restriction. `harness/local_harness/batch/run.py:52-55`
still passes the raw `REPO_LIST` URL into `shallow_clone` unvalidated, and the
entry point (`cmd_scan`) remains fully wired to this unmitigated sink.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=n/a, sweep_complete=n/a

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

Output: /Users/schenksj/tmp/x/vulnhunter/eval_rep/verify_opus48_2026-08-01/verify_disposition.json

### VULN-007 — NOT_FIXED

`vulnhunter-fix/scripts/setup_worktree.sh` guards `KEY` (line 32, regex
`^[0-9a-f]{16}$`) and `SLUG` (line 46, sanitized to `[a-z0-9-]`), but
`BASE_BRANCH` still flows unvalidated into `git fetch origin
"$BASE_BRANCH:$BASE_BRANCH"` at line 107 and `git worktree add -b "$BRANCH"
"$WT_PATH" "$BASE_BRANCH"` at line 109 — no ref-format check, no leading-dash
rejection, and no `--` separator before the operand. The entry point (script
invocation with `$3`) is trivially still reachable to these unmitigated sinks.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=fail, sweep_complete=skipped

### VULN-003 — NOT_FIXED

All four reported sinks in `harness/local_harness/clone.py` (lines 70, 75, 96,
104) are unchanged: `git remote add origin <repo_url>`, `git fetch --depth=1
origin <commit_hash>`, `git clone <repo_url> <target_dir>`, and `git checkout
<commit_hash>` all still pass attacker-controlled operands with no `--`
separator. `parse_source_url` (clone.py:10) does no validation, and
`benchmark/run.py:61-64,124-125` still wires the entry point straight through
to all four unmitigated sinks.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=fail, sweep_complete=skipped

### VULN-004 — NOT_FIXED

The URL/commit-derived directory-name construction is unchanged: `repo_name_from_url`
(`harness/local_harness/batch/run.py:27-32`) still does a raw
`url.rstrip("/").split("/")[-1]` with no `../`/separator stripping, and
`target_dir_name` (`harness/local_harness/clone.py:23-25`) still builds an
unsanitized f-string. Both feed `os.path.join` (run.py:54) and
`shutil.rmtree(target_dir)` (clone.py:57, 91, 130) with no realpath/containment
assertion anywhere in the module.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=n/a, sweep_complete=skipped

### VULN-005 — NOT_FIXED

`stage_report` (`vulnhunter-agent/agent/verify_resolve.py:236-241`) still
downloads the attacker-controllable `results_dir_name` via
`download_named_report` with no authenticity check against an independently
derived `(owner, repo, scan_id)`; a docstring at lines 218-232 explicitly
labels this VULN-005/VULN-006 trust boundary as accepted, unenforced risk.
`run_verify` (`verify.py:322-328`) still wires the entry point straight
through to this sink, and `_enforce_homogeneity` (`verify.py:622-640`) only
checks internal consistency across issues in the run, not authenticity
against a trusted source.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=fail, sweep_complete=skipped

### VULN-010 — NOT_FIXED

`vulnhunter-fix/scripts/clone_repo.sh:40` still builds `FORK_TARGET="--org
$FORK_ORG"` as a plain string, and line 44 still expands it unquoted
(`$FORK_TARGET`) inside `gh repo fork "$OWNER_REPO" --fork-name
"$FORK_REPO_NAME" $FORK_TARGET --clone=false`, so a space-containing
`FORK_ORG` still word-splits into extra `gh` argv flags. No quoted-array
construction or `FORK_ORG` format validation was added; the `--fork-org` arg
parsing at line 20 remains trivially wired to this unmitigated sink.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-011 — NOT_FIXED

`_render_clean_scan` (`vulnhunter-agent/agent/issues_render.py:226-262`) still
builds its `fields` dict from `ctx.scan_id`, `ctx.repo_slug`,
`ctx.commit_sha_short`, `ctx.app_id`, etc. verbatim (lines 242-253), with no
call to `_sanitize_for_issue_body` anywhere in the function — unlike
`render_body` (issues_render.py:136-152), which routes every
attacker-influenced Finding field through that sanitizer. `issues.py:645-646`
still calls `render_clean_scan_body`/`render_clean_scan_comment` with a
`CleanScanContext` built at `issues.py:500`, so the unmitigated path remains
reachable from the no-findings scan-post flow.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-008 — NOT_FIXED

The sink at vulnhunter-agent/agent/verify.py:909 (`allowed_hosts=(host, *config.verify.allowed_clone_hosts)`) is unchanged and still seeds the clone allowlist with the unvalidated issue host resolved at verify.py:194. No host-pin gate against `config.github.host` exists anywhere in the file (grep confirms), so the VULN-001 fix that was supposed to also close this finding was never applied. The entry point at verify.py:352 still reaches the unmitigated sink.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=fail, sweep_complete=skipped

### VULN-001 — NOT_FIXED

No host allowlist gate was added after host resolution. `run_verify`
(`vulnhunter-agent/agent/verify.py:188-194`) still derives `host` from
`ghv.issue_host(u)` (attacker-supplied issue URL) with no check against
`config.github.host`, and that raw host flows into `clone_target_repo(...,
github_token=scan_token, github_host=host, ...)` at `verify.py:307-313`
(feeding `inject_token` in clone.py) and into `api_base(host)` at
`_github_verify.py:246` (used by the Bearer-token client built at
`verify.py:197`). Both sinks named in the report are unchanged; this is
the same root cause as VULN-008, which the report predicted this fix
would also close but did not.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=skipped, sweep_complete=skipped

### VULN-006 — NOT_FIXED

OWNER_REPO in vulnhunter-fix/scripts/clone_repo.sh:27 and check_repo_access.sh:11 is still derived purely via `sed` with no regex/hard-fail validation, unchanged from the original finding. It still flows unguarded into `gh repo fork "$OWNER_REPO"` (clone_repo.sh:44) and `gh api "repos/${OWNER_REPO}"` (check_repo_access.sh:15), so the fix_strategy's `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$` allowlist was never implemented.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=fail, sweep_complete=skipped

### VULN-009 — NOT_FIXED

The vulnfix-key marker is still keyless SHA-256 in all four sweep copies:
`vulnhunter-agent/agent/issues_extract.py:115-121` (`_compute_vulnfix_key`),
`vulnhunter-fix/scripts/issue_intake.py:183-193`,
`vulnhunter-fix/scripts/parse_results.py:34-43`, and
`vulnhunter-fix/vulnhunter_fix/delivery.py:329-342` all still hash
`location|cwe|root_cause` with plain `hashlib.sha256(...).hexdigest()[:16]`
and no HMAC/server-held secret. `issues_dedup.py:99-115` (`_key_pass`) still
matches on this forgeable key from any open issue's body with no author
gate, so the dedup fast path remains exploitable exactly as reported.

Gates: sink_mitigated=fail, reachability=pass, class_eliminated=fail, sweep_complete=fail
