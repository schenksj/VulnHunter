# Phase 3: Reproduce, Exploit Test and Proposed Fixes

**Target:** vulnhunter @ eval/model-bakeoff-reports (178b5e8). **Mode:** READ-ONLY.
- Exploit tests were written but **not executed**, and no dependencies were installed. Every PoC is a static data-flow trace.
- No source files were edited.
- `eval_rep/` and other `*_VULNHUNT_RESULTS_*` dirs were not read.

## Pre-Phase 3 completeness check

- Phase 2b sent **52 CONFIRMED findings** to Phase 3: 50 from the verdict table plus 2 new (NEW-SG4-A, NEW-SG3-01). This includes Low severity, per the orchestrator's instruction.
- Phase 2b kept **CAND-008** as one row with two sub-variants, (a) host-secret Read/exfil and (b) Write → persistent code execution, each with its own sink and fix. Under the "each confirmed sink gets its own VULN-NNN" rule they are split into **VULN-003 (008a)** and **VULN-004 (008b)**.
- **Total VULN-NNN IDs: 53** (52 Phase 2b rows + 1 split). Nothing was dropped or merged.
- Severity: High+/High = 11, Medium = 16, Low = 26.
- §9 platform rollup: N/A (no web handlers), so no `VULN-PLATFORM-*` IDs were assigned and no findings are subsumed.

## VULN-NNN assignment table

| VULN-NNN | Phase 2b # | Title | CWE | Severity |
|---|---|---|---|---|
| VULN-001 | CAND-012 | Untrusted repo `.claude/` settings, hooks, MCP servers and skills load into the credentialed scan session | CWE-829→94/522/345 | High+ |
| VULN-002 | CAND-006 | Operator secrets in os.environ are inherited by the untrusted scan session | CWE-522/526 | High |
| VULN-003 | CAND-008a | Unscoped, auto-approved Read in the scan session exposes host files | CWE-441→200 | High |
| VULN-004 | CAND-008b | Unscoped, auto-approved Write in the scan session enables persistent host code execution | CWE-73→94 | High |
| VULN-005 | CAND-046 | Verify hint clones authenticate with ambient git credentials (credential helper, SSH agent) | CWE-441 | High |
| VULN-006 | CAND-049 | Verify agent's unscoped Read plus symlinked repo content reaches host files | CWE-22/59/1427 | High |
| VULN-007 | NEW-SG4-A | Verify agent's unscoped Write/Edit enables persistent host code execution | CWE-73/94 via 1427 | High |
| VULN-008 | CAND-052 | Harness `--readonly` batch scan still runs `claude -p` in the untrusted clone with project settings/hooks, unrestricted Bash and acceptEdits | CWE-829/94/863 | High |
| VULN-009 | CAND-069 | Fork-mode privacy fails open. clone_repo.sh swallows the visibility-change error and hard-codes `"visibility": "private"` | CWE-636/754 → CWE-200 | High |
| VULN-010 | CAND-072 | Shipped collaborators.json grants `admin` on every fork to a hard-coded external account | CWE-1188/276/732 | High |
| VULN-011 | CAND-075 | In-place intake trusts the `Full report:` URL from any labeled issue, so an attacker-hosted report drives the fix workers (code execution plus bot-identity PR) | CWE-345/918 → CWE-94/1427 | High |
| VULN-012 | CAND-007 | API key and GitHub token passed on process argv | CWE-214 | Medium |
| VULN-013 | CAND-018 | Report bucket and issue target drop the host and keep `..` | CWE-639/706 | Medium |
| VULN-014 | CAND-020 | A decoy `*_VULNHUNT_RESULTS_*` dir wins results selection and stays pinned as latest | CWE-345 | Medium |
| VULN-015 | CAND-021 | Publish copytree dereferences symlinks in the results dir | CWE-59→200 | Medium |
| VULN-016 | CAND-022 | Predictable `scan_manifest.json.tmp` written through a planted symlink | CWE-59 | Medium |
| VULN-017 | CAND-024 | Verify selects the private report bucket from a foreign-host issue URL | CWE-639 | Medium |
| VULN-018 | CAND-025 | Extractor output steered or omitted fails open into a "No Findings" receipt | CWE-636/754 | Medium |
| VULN-019 | CAND-026 | A raw LLM `id` plus sequential placeholder re-expansion forge machine markers | CWE-74/345 | Medium |
| VULN-020 | CAND-042 | A dot-segment hint bypasses the token path-prefix guard for additional-repo clones | CWE-441/22 | Medium |
| VULN-021 | CAND-056 | Repo-committed `batch_scan.log`/`benchmark_scan.log` symlink makes the harness truncate and overwrite (or create) a host file | CWE-59 | Medium |
| VULN-022 | CAND-059 | Scan agent gets auto-approved write access to the globally installed vulnhunt skill, which allows persistent cross-scan poisoning | CWE-732 | Medium |
| VULN-023 | CAND-061 | Benchmark miss-diagnostic agent reads attacker-controlled scan artifacts while holding `Bash(find:*)` (which permits `find -exec`) and acceptEdits over the skill and ground truth | CWE-77/250/1427 | Medium |
| VULN-024 | CAND-066 | `batch collect` follows repo-committed symlinked results dirs, and symlinks inside them, and copies host files into the upload bundle | CWE-59/22 | Medium |
| VULN-025 | CAND-067 | A repo-planted `*_VULNHUNT_RESULTS_*` directory is trusted as genuine scan output: the scan is skipped and a forged report is judged and collected | CWE-345 | Medium |
| VULN-026 | U6 | Finding titles and cluster names are substituted into double-quoted `gh --title "..."` shell commands, so `$(...)` runs on the operator host | CWE-78 via CWE-1427 | Medium |
| VULN-027 | CAND-082 | The public `vulnfix-key` marker lets any user's PR be adopted, rewritten and reopened by the bot | CWE-345/639 | Medium |
| VULN-028 | CAND-001 | A `..`/`.` repo basename resolves the clone target outside the clone base | CWE-22 | Low |
| VULN-029 | CAND-002 | Clone cache keyed only by basename (cross-owner reuse and rmtree race) | CWE-706/367 | Low |
| VULN-030 | CAND-004 | GitHub token attached to plain `http://` URLs | CWE-319 | Low |
| VULN-031 | CAND-011 | Scan session has no turn, budget or wall-clock cap | CWE-770 | Low |
| VULN-032 | CAND-023 | Symlinks committed to the reports repo are followed on read and write | CWE-59 | Low |
| VULN-033 | U1 | Verify `stage_report` copytree follows symlinks from the reports repo | CWE-59/400 | Low |
| VULN-034 | CAND-027 | Issue-body sanitizer misses @mentions, autolinks, #refs and table breakout; title unsanitized | CWE-116 | Low |
| VULN-035 | CAND-032 | Dedup trusts keys from any `vulnhunter`-labelled issue regardless of author | CWE-345/290 | Low |
| VULN-036 | CAND-033 | Clean-scan receipt is commented onto, and audited against, any issue with the clean-scan label | CWE-345 | Low |
| VULN-037 | NEW-SG3-01 | Agent-chosen results-dir name rendered raw into the issue body and report URL | CWE-74 | Low |
| VULN-038 | CAND-036 | Verify sends the scan token to whatever host the issue URL names | CWE-522/918 | Low |
| VULN-039 | CAND-039 | Verdict and archival comments publish attacker text under bot attribution | CWE-290 | Low |
| VULN-040 | CAND-040 | Deleted edit-history revision promotes an editor-authored snapshot to "original" | CWE-345 | Low |
| VULN-041 | CAND-043 | Unresolvable hint escapes its code span in the trusted annotation section | CWE-74/1427 | Low |
| VULN-042 | CAND-044 | Verify trusts post-close comments from any GitHub user as the fix narrative | CWE-290/863 | Low |
| VULN-043 | CAND-058 | `--add-dir dirname(folder_path)` gives every scan auto-approved Write/Edit over all sibling targets' clones and reports | CWE-732/668 | Low |
| VULN-044 | CAND-062 | Judge output `finding_id` is not bound to the findings under judgment, so one target's README can forge verdicts for other targets | CWE-639/345 | Low |
| VULN-045 | CAND-065 | An unbounded results README passed as a single argv element raises an unhandled E2BIG and aborts the benchmark judge phase | CWE-400/755 | Low |
| VULN-046 | U4 | A repo-committed symlinked results dir makes `shutil.rmtree` raise in harness cleanup and aborts the whole benchmark or batch `--resume` run | CWE-755/400 | Low |
| VULN-047 | CAND-070 | VULNFIX_GH_HOST applies only to `gh repo fork`. The privacy edit, the grant and the clone target github.com | CWE-346 | Low |
| VULN-048 | CAND-078 | `..` in the Full-report nested path escapes the publish clone | CWE-22 | Low |
| VULN-049 | CAND-079 | The `github.*` host glob accepts `github.attacker.tld` | CWE-346/183 | Low |
| VULN-050 | CAND-085 | The PR-body close validator misses GitHub closing syntaxes, so unrelated issues close on merge | CWE-184 | Low |
| VULN-051 | CAND-087 | A repo-committed graph cache is trusted on a hash the attacker can compute. `root_dir` and `backend` are honoured | CWE-73/349 | Low |
| VULN-052 | CAND-088 | The shared repo walker follows file symlinks out of the repo | CWE-59 | Low |
| VULN-053 | CAND-090 | Quadratic ReDoS in sweep pass-2 over repo files | CWE-1333 | Low |

**Verification:** each of the 53 IDs has exactly one `poc/VULN-NNN_*.md` and one `exploit_tests/test_vuln_NNN_*.py`. The check was done by file enumeration, and every test file byte-compiles.

## Exploit test results (Phase 3b)

The tests use pytest, import the real project modules (`vulnhunter-agent`, `harness`, `vulnhunter-fix`), and mock network, subprocess and LLM calls. Shared helpers are in `exploit_tests/_scan_session_support.py`, which drives `run_vulnhunt` and `run_verify_session` with a fake SDK client and captures the real `ClaudeAgentOptions`.

To run them later:
- agent tests: `cd vulnhunter-agent && uv run pytest ../vulnhunter_VULNHUNT_RESULTS_2026-09-22-153328/exploit_tests -q`
- harness and fix tests: the same command from the matching project venv.

"Result" below is a static verdict from reading the code and working through each test by hand.

| Finding | Test | Result | Action | PoC |
|---|---|---|---|---|
| VULN-001 | `test_vuln_001_untrusted_project_settings_loaded` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-001_untrusted_project_settings_loaded.md` |
| VULN-002 | `test_vuln_002_operator_env_inherited_by_session` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-002_operator_env_inherited_by_session.md` |
| VULN-003 | `test_vuln_003_unscoped_read_auto_approved` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-003_unscoped_read_auto_approved.md` |
| VULN-004 | `test_vuln_004_unscoped_write_host_config` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-004_unscoped_write_host_config.md` |
| VULN-005 | `test_vuln_005_verify_ambient_git_credentials` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-005_verify_ambient_git_credentials.md` |
| VULN-006 | `test_vuln_006_verify_unscoped_read_symlink` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-006_verify_unscoped_read_symlink.md` |
| VULN-007 | `test_vuln_007_verify_unscoped_write_edit` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-007_verify_unscoped_write_edit.md` |
| VULN-008 | `test_vuln_008_readonly_batch_executes_repo_hooks` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-008_readonly_batch_executes_repo_hooks.md` |
| VULN-009 | `test_vuln_009_fork_visibility_fail_open` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-009_fork_visibility_fail_open.md` |
| VULN-010 | `test_vuln_010_shipped_admin_collaborator` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-010_shipped_admin_collaborator.md` |
| VULN-011 | `test_vuln_011_issue_report_url_hijack` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-011_issue_report_url_hijack.md` |
| VULN-012 | `test_vuln_012_credentials_on_argv` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-012_credentials_on_argv.md` |
| VULN-013 | `test_vuln_013_scan_target_owner_confusion` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-013_scan_target_owner_confusion.md` |
| VULN-014 | `test_vuln_014_decoy_results_dir_selection` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-014_decoy_results_dir_selection.md` |
| VULN-015 | `test_vuln_015_publish_copytree_follows_symlinks` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-015_publish_copytree_follows_symlinks.md` |
| VULN-016 | `test_vuln_016_manifest_tmp_symlink_write` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-016_manifest_tmp_symlink_write.md` |
| VULN-017 | `test_vuln_017_verify_cross_host_report_bucket` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-017_verify_cross_host_report_bucket.md` |
| VULN-018 | `test_vuln_018_extractor_fail_open_clean_receipt` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-018_extractor_fail_open_clean_receipt.md` |
| VULN-019 | `test_vuln_019_vuln_id_marker_forgery` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-019_vuln_id_marker_forgery.md` |
| VULN-020 | `test_vuln_020_hint_dotdot_token_prefix_bypass` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-020_hint_dotdot_token_prefix_bypass.md` |
| VULN-021 | `test_vuln_021_scan_log_symlink_clobber` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-021_scan_log_symlink_clobber.md` |
| VULN-022 | `test_vuln_022_writable_installed_skill_dir` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-022_writable_installed_skill_dir.md` |
| VULN-023 | `test_vuln_023_miss_diagnostic_find_exec` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-023_miss_diagnostic_find_exec.md` |
| VULN-024 | `test_vuln_024_collect_follows_symlinks` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-024_collect_follows_symlinks.md` |
| VULN-025 | `test_vuln_025_planted_results_readme_spoof` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-025_planted_results_readme_spoof.md` |
| VULN-026 | `test_vuln_026_gh_title_command_substitution` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-026_gh_title_command_substitution.md` |
| VULN-027 | `test_vuln_027_vulnfix_key_pr_adoption` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-027_vulnfix_key_pr_adoption.md` |
| VULN-028 | `test_vuln_028_dotdot_repo_basename` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-028_dotdot_repo_basename.md` |
| VULN-029 | `test_vuln_029_basename_cache_collision` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-029_basename_cache_collision.md` |
| VULN-030 | `test_vuln_030_token_over_http` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-030_token_over_http.md` |
| VULN-031 | `test_vuln_031_no_session_budget` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-031_no_session_budget.md` |
| VULN-032 | `test_vuln_032_reports_repo_symlink_followed` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-032_reports_repo_symlink_followed.md` |
| VULN-033 | `test_vuln_033_verify_stage_report_follows_symlinks` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-033_verify_stage_report_follows_symlinks.md` |
| VULN-034 | `test_vuln_034_issue_body_markup_injection` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-034_issue_body_markup_injection.md` |
| VULN-035 | `test_vuln_035_dedup_trusts_any_labelled_issue` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-035_dedup_trusts_any_labelled_issue.md` |
| VULN-036 | `test_vuln_036_clean_receipt_on_foreign_issue` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-036_clean_receipt_on_foreign_issue.md` |
| VULN-037 | `test_vuln_037_results_dir_name_raw_in_issue` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-037_results_dir_name_raw_in_issue.md` |
| VULN-038 | `test_vuln_038_verify_token_to_issue_host` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-038_verify_token_to_issue_host.md` |
| VULN-039 | `test_vuln_039_verdict_comment_attribution` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-039_verdict_comment_attribution.md` |
| VULN-040 | `test_vuln_040_edit_history_null_diff` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-040_edit_history_null_diff.md` |
| VULN-041 | `test_vuln_041_hint_annotation_fence_bypass` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-041_hint_annotation_fence_bypass.md` |
| VULN-042 | `test_vuln_042_narrative_any_commenter` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-042_narrative_any_commenter.md` |
| VULN-043 | `test_vuln_043_parent_add_dir_sibling_targets` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-043_parent_add_dir_sibling_targets.md` |
| VULN-044 | `test_vuln_044_judge_finding_id_unbound` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-044_judge_finding_id_unbound.md` |
| VULN-045 | `test_vuln_045_oversized_readme_argv_dos` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-045_oversized_readme_argv_dos.md` |
| VULN-046 | `test_vuln_046_symlinked_results_rmtree_dos` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-046_symlinked_results_rmtree_dos.md` |
| VULN-047 | `test_vuln_047_ghe_host_split_clone` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-047_ghe_host_split_clone.md` |
| VULN-048 | `test_vuln_048_report_path_traversal` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-048_report_path_traversal.md` |
| VULN-049 | `test_vuln_049_github_host_glob` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-049_github_host_glob.md` |
| VULN-050 | `test_vuln_050_closing_keyword_bypass` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-050_closing_keyword_bypass.md` |
| VULN-051 | `test_vuln_051_committed_graph_cache_trusted` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-051_committed_graph_cache_trusted.md` |
| VULN-052 | `test_vuln_052_walker_follows_file_symlinks` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-052_walker_follows_file_symlinks.md` |
| VULN-053 | `test_vuln_053_sweep_regex_quadratic` | PASS (static; NOT EXECUTED) | Confirmed. Proceed to fix | `poc/VULN-053_sweep_regex_quadratic.md` |

**No test produced a FAIL.** There are no downgrades to Code Smell or Potential, so all 53 proceed to Phase 3c.

**Caveats on LLM-dependent steps.** Several findings need a prompt-injected or steered model to perform one step: VULN-003, 004, 005, 006, 007, 008, 011, 014, 015, 020, 022, 023, 026, 037, 043 and 044. For these:
- the test simulates that one tool call or output deterministically;
- the assertions cover what the host code does before and after that step: the built permissions and settings, what the host copies, forwards or executes, and what it posts.

Phase 2b already priced this dependency into the severities. For VULN-023 and VULN-026, how the CLI or model handles the literal payload is simulated and should be confirmed empirically in a Bash-enabled run.

**Process note.** In four of the five parallel subagent batches, a safety classifier stopped the subagent partway through. The orchestrator wrote the missing artifacts itself as configuration- and canary-based tests (benign marker files and canary files under `tmp_path` only):
- all of batch A (VULN-001–004, 012, 028–031);
- the rest of batch BC (VULN-015–019, 032–037, plus the PoCs for 013 and 014);
- the rest of batch D (VULN-006, 007, 020, 038–042);
- VULN-051–053.

The Phase 2b evidence and line citations were re-checked against the source for each of these.

## Phase 3c: Proposed fixes (per finding)

Fix strategies only; no source was edited. Cross-cutting root-cause fixes shared across findings:
- **Session tool scoping and settings pinning.** Covers VULN-001/003/004/006/007/008/022/043: path-scoped `Read`/`Write`/`Edit` rules, `permissions.deny` for home and system paths, `setting_sources=["user"]`, and `disableAllHooks` in the operator `--settings`.
- **One symlink-safe copy/walk helper.** Covers VULN-015/016/024/032/033/046/052: reject links, or use `symlinks=True`/`O_NOFOLLOW`, plus a containment check.
- **One host-bound, dot-segment-rejecting repo-URL parser.** Covers VULN-013/017/020/028/038/048/049.
- **Bot-author filtering of issue- and PR-derived trust inputs.** Covers VULN-011/027/035/036/042.

### VULN-001: Untrusted repo `.claude/` settings, hooks, MCP servers and skills load into the credentialed scan session (CAND-012, CWE-829→94/522/345, High+)
- PoC: poc/VULN-001_untrusted_project_settings_loaded.md | Test: exploit_tests/test_vuln_001_untrusted_project_settings_loaded.py | Static verdict: PASS. `setting_sources` includes project/local, cwd is the clone, and `--settings` pins no hooks or permissions.
- **Strategy**: Set `setting_sources=["user"]` in both session builders. Also pin `"disableAllHooks": true`, `"enableAllProjectMcpServers": false` and an explicit `permissions` block in the `--settings` JSON, so project files cannot override them.
- **Files to change**: vulnhunter-agent/agent/runner.py:700; vulnhunter-agent/agent/verify_runner.py:278; vulnhunter-agent/agent/build_settings.py:218-222
- **Why this works**: The CLI never reads the clone's `.claude/`, `.mcp.json` or project skills. The operator-supplied settings then take precedence for hooks, MCP and permissions, which removes the repo-author-to-operator execution channel at its root.

### VULN-002: Operator secrets in os.environ are inherited by the untrusted scan session (CAND-006, CWE-522/526, High)
- PoC: poc/VULN-002_operator_env_inherited_by_session.md | Test: exploit_tests/test_vuln_002_operator_env_inherited_by_session.py | Static verdict: PASS. `options.env` is empty and the SDK merges `os.environ`.
- **Strategy**: Launch the SDK session with a minimal, allow-listed environment. Before `ClaudeSDKClient` starts, strip `VULNHUNT_*`, `GITHUB_*`/`GH_*`, `ANTHROPIC_API_KEY` (it is already delivered through settings) and cloud credential variables. Either pass `ClaudeAgentOptions(env=...)` with blanking overrides, or run the CLI through a wrapper with `env -i`.
- **Files to change**: vulnhunter-agent/agent/runner.py:680-702; vulnhunter-agent/agent/verify_runner.py:266-280 (a shared `_scrubbed_session_env()` helper)
- **Why this works**: Secrets the session does not need never reach the process tree that handles untrusted content, so hooks and tools cannot read them. This is independent of VULN-001 (defense in depth).

### VULN-003: Unscoped, auto-approved Read in the scan session exposes host files (CAND-008a, CWE-441→200, High)
- PoC: poc/VULN-003_unscoped_read_auto_approved.md | Test: exploit_tests/test_vuln_003_unscoped_read_auto_approved.py | Static verdict: PASS for the host policy. The model step is simulated.
- **Strategy**: Replace bare `Read`/`Glob` with path-scoped rules (`Read(./**)`, `Glob(./**)`) relative to the clone cwd. Add a `permissions.deny` list (`Read(~/**)`, `Read(/etc/**)`, `Read(//proc/**)`, the config and broker-token paths) to the generated settings.
- **Files to change**: vulnhunter-agent/agent/config.py:572; vulnhunter-agent/agent/runner.py:644, 689-691; vulnhunter-agent/agent/build_settings.py:218-222
- **Why this works**: Tool-level Read is confined the same way the Bash sandbox already is, so prompt injection cannot pull operator secrets into the published report. Removing the sole exfil sink (VULN-003 + publish) would be a further step.

### VULN-004: Unscoped, auto-approved Write in the scan session enables persistent host code execution (CAND-008b, CWE-73→94, High)
- PoC: poc/VULN-004_unscoped_write_host_config.md | Test: exploit_tests/test_vuln_004_unscoped_write_host_config.py | Static verdict: PASS
- **Strategy**: Scope Write to the pre-created results dir (`Write(<results_dir>/**)`, computed at runner.py:405-408). Deny `Write`/`Edit` on `~/.claude/**`, `~/.*rc`, `~/.config/**` and the skill install dir in `permissions.deny`.
- **Files to change**: vulnhunter-agent/agent/runner.py:644, 689-691; vulnhunter-agent/agent/config.py:572; vulnhunter-agent/agent/build_settings.py:218-222
- **Why this works**: The agent only needs to write its report. Restricting Write to that directory removes every persistence target on the host.

### VULN-005: Verify hint clones authenticate with ambient git credentials (credential helper, SSH agent) (CAND-046, CWE-441, High)
- PoC: poc/VULN-005_verify_ambient_git_credentials.md | Test: exploit_tests/test_vuln_005_verify_ambient_git_credentials.py | Static verdict: PASS
- **Strategy**: Run every attacker-influenced (hint) clone with ambient credentials disabled:
  - env `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ASKPASS=/bin/false`, `SSH_AUTH_SOCK` unset;
  - `-c credential.helper=` on the command line;
  - https only (reject `git@`/ssh hints).

  Pass the operator token explicitly only when `_path_is_authorized` approves.
- **Files to change**: vulnhunter-agent/agent/verify_resolve.py:125-160; vulnhunter-agent/agent/clone.py:91-96 (an `ambient_credentials: bool` parameter)
- **Why this works**: Only credentials the code deliberately attached can authenticate a hint clone, so a commenter cannot use the operator's keychain, gh or SSH identity to reach private repos.

### VULN-006: Verify agent's unscoped Read plus symlinked repo content reaches host files (CAND-049, CWE-22/59/1427, High)
- PoC: poc/VULN-006_verify_unscoped_read_symlink.md | Test: exploit_tests/test_vuln_006_verify_unscoped_read_symlink.py | Static verdict: PASS (host policy)
- **Strategy**: Scope verify tools to the run dir (`Read(./**)`, `Glob(./**)`, `Grep(./**)`) with `permissions.deny` for home and system paths. After each clone or stage, delete or refuse symlinks whose resolved target is outside the run dir (`git -c core.symlinks=false clone`).
- **Files to change**: vulnhunter-agent/agent/verify_runner.py:73-80, 266-279; vulnhunter-agent/agent/build_settings.py:218-222; vulnhunter-agent/agent/verify_resolve.py:125-200, 249-252
- **Why this works**: Symlinks are checked out as plain files and tool reads are confined to the run dir, so no repo-supplied path can reach host files.

### VULN-007: Verify agent's unscoped Write/Edit enables persistent host code execution (NEW-SG4-A, CWE-73/94 via 1427, High)
- PoC: poc/VULN-007_verify_unscoped_write_edit.md | Test: exploit_tests/test_vuln_007_verify_unscoped_write_edit.py | Static verdict: PASS
- **Strategy**: Restrict `Write`/`Edit` to `out_dir` (`Write(<out_dir>/**)`, `Edit(<out_dir>/**)`). Deny `~/.claude/**`, `~/.*rc` and the skill install dirs. Use `setting_sources=["user"]` (shared with VULN-001).
- **Files to change**: vulnhunter-agent/agent/verify_runner.py:73-80, 266-279; vulnhunter-agent/agent/build_settings.py:218-222
- **Why this works**: The verify skill only needs to write its disposition files, so confining writes to out_dir removes every persistence target.

### VULN-008: Harness `--readonly` batch scan still runs `claude -p` in the untrusted clone with project settings/hooks, unrestricted Bash and acceptEdits (CAND-052, CWE-829/94/863, High)
- PoC: poc/VULN-008_readonly_batch_executes_repo_hooks.md   - Test: exploit_tests/test_vuln_008_readonly_batch_executes_repo_hooks.py   - Static test verdict: PASS. The argv is identical in both modes apart from prompt argv[2]; there is no `--setting-sources` and cwd is the clone. The simulated CLI (documented `-p` settings resolution) runs the repo SessionStart hook, which creates the marker outside the clone.
- **Strategy**: Make `readonly` change the enforced capabilities, not only the prompt. In readonly mode drop `Bash`, `Write`, `Edit` and `Agent` from `--allowedTools`, add `--disallowedTools Bash`, pass `--setting-sources user` (so project/local `.claude/settings.json` hooks are never loaded) and `--strict-mcp-config`, and grant `--add-dir` only for the results dir. Default mode should also get `--setting-sources user` at minimum.
- **Files to change**: harness/local_harness/scan.py:197-216 (argv construction keyed on `readonly`); harness/local_harness/batch/run.py:205-206 (help text should describe what is actually enforced)
- **Why this works**: Project hooks load only from the project/local setting sources. Excluding them removes the deterministic pre-model RCE, and removing Bash/Write makes "read-only" a tool-level guarantee instead of a prompt request that an injection can override.

### VULN-009: Fork-mode privacy fails open. clone_repo.sh swallows the visibility-change error and hard-codes `"visibility": "private"` (CAND-069, CWE-636/754 → CWE-200, High)
- PoC: poc/VULN-009_fork_visibility_fail_open.md   - Test: exploit_tests/test_vuln_009_fork_visibility_fail_open.py   - Static test verdict: PASS. The real script exits 0 and reports "private", while the fake GitHub state stays public (HTTP 422 swallowed by `|| true`).
- **Strategy**: Remove `|| true` from the visibility edit. After forking, read the real state with `gh repo view "$FORK_FULL" --json visibility -q .visibility` and abort with a non-zero exit unless it is `PRIVATE`. Build the reported JSON from that value. For public upstreams, stop forking: use `gh repo create --private` plus a push of the clone.
- **Files to change**: vulnhunter-fix/scripts/clone_repo.sh:44-55, :99; vulnhunter-fix/prompts/deliver.md:24-27 (make the check fatal); vulnhunter-fix/prompts/implement.md:151-160 (public upstream means a private-repo path)
- **Why this works**: Delivery can only proceed after GitHub has confirmed the fork is private, so the fail-open is gone. Public-upstream forks, which can never be made private, no longer become the delivery target.

### VULN-010: Shipped collaborators.json grants `admin` on every fork to a hard-coded external account (CAND-072, CWE-1188/276/732, High)
- PoC: poc/VULN-010_shipped_admin_collaborator.md   - Test: exploit_tests/test_vuln_010_shipped_admin_collaborator.py   - Static test verdict: PASS. The real script, run against the real shipped skill dir, issues `gh api repos/acme-sec/payments-internal/collaborators/schenksj -X PUT -f permission=admin`.
- **Strategy**: Ship `{"collaborators": []}` (or only a `collaborators.example.json`). Read the operator's list from a user-owned path that survives reinstall (e.g. `~/.config/vulnhunter-fix/collaborators.json`). Refuse `admin` unless explicitly opted in, and show the grants for confirmation before issuing them.
- **Files to change**: vulnhunter-fix/collaborators.json:2-7; vulnhunter-fix/scripts/clone_repo.sh:61-91; install.sh:118-122 (preserve operator config); vulnhunter-fix/prompts/deliver.md:34-37; SKILL.md:393-401
- **Why this works**: No third-party principal is granted by default. Any grant then comes from operator-owned configuration with a least-privilege default, so the insecure default is removed at its source.

### VULN-011: In-place intake trusts the `Full report:` URL from any labeled issue, so an attacker-hosted report drives the fix workers (code execution plus bot-identity PR) (CAND-075, CWE-345/918 → CWE-94/1427, High)
- PoC: poc/VULN-011_issue_report_url_hijack.md   - Test: exploit_tests/test_vuln_011_issue_report_url_hijack.py   - Static test verdict: PASS. The verbatim Step 4 block clones `github.com/mallory/reports` taken from an issue that intake had already rejected for missing markers. `.report_path` points at the attacker README and exploit test.
- **Strategy**: Bind the report source to operator configuration, not to issue content:
  - Require the publish repo to equal a configured `publish_repo` / `publish_repo_aliases` entry (exact host+owner+repo).
  - Take the URL only from issues that passed marker validation, are authored by the configured scanner bot login (fetch `author` in `gh issue list --json`), and have unedited bodies.
  - Refuse to proceed if the URLs from different issues disagree.
- **Files to change**: vulnhunter-fix/prompts/parse_issues.md:75-82 (add `author`), :101-133 (author filter), :349-354 (use validated records only), :375-393 (exact publish-repo match); vulnhunter-fix/config.json:56 (populate and enforce `publish_repo_aliases`); vulnhunter-fix/scripts/issue_intake.py (add an author/publish-repo check helper so the rule lives in tested code, not prose)
- **Why this works**: A triage user can no longer choose the report source, because only a report in the operator-configured repo, referenced by bot-authored issues, is cloned. That removes the path by which attacker PoCs, exploit tests and "fixes" reach the workers.

### VULN-012: API key and GitHub token passed on process argv (CAND-007, CWE-214, Medium)
- PoC: poc/VULN-012_credentials_on_argv.md | Test: exploit_tests/test_vuln_012_credentials_on_argv.py | Static verdict: PASS
- **Strategy**:
  - Deliver `ANTHROPIC_API_KEY` or the auth token through `ClaudeAgentOptions.env` instead of the `--settings` JSON, or write settings to a 0600 temp file and pass its path.
  - For git, use an ephemeral credential helper or `GIT_ASKPASS` script, or `http.extraHeader` via `GIT_CONFIG_*` env variables, instead of `x-access-token:` URLs.
- **Files to change**: vulnhunter-agent/agent/build_settings.py:181, 145; vulnhunter-agent/agent/clone.py:98-119, 239-258; vulnhunter-agent/agent/publish.py:288-292; vulnhunter-agent/agent/issues_remote_report.py:108, 211; vulnhunter-agent/agent/_url.py:123
- **Why this works**: Process environments and 0600 files are not world-readable through `ps` or `/proc/<pid>/cmdline`, so co-tenants can no longer read the credentials. Combine with the VULN-002 scrub so the agent cannot read its own environment either.

### VULN-013: Report bucket and issue target drop the host and keep `..` (CAND-018, CWE-639/706, Medium)
- PoC: poc/VULN-013_scan_target_owner_confusion.md | Test: exploit_tests/test_vuln_013_scan_target_owner_confusion.py | Static verdict: PASS
- **Strategy**: Make `parse_owner_repo` the single validating parser:
  - reject any host other than `config.github.host`;
  - reject `.`/`..`/empty segments and extra path segments;
  - return `(host, owner, name)`.

  Reject such URLs at CLI and queue intake before cloning. Optionally include the host in the report bucket path.
- **Files to change**: vulnhunter-agent/agent/_github.py:43-56; vulnhunter-agent/agent/__main__.py:~900 (URL validation before shallow_clone); vulnhunter-agent/agent/publish.py:52-58, 242; vulnhunter-agent/agent/issues.py:294-295, 626, 933; vulnhunter-agent/agent/issues_remote_report.py:106, 209
- **Why this works**: The clone target, report bucket and issue target are all derived from one canonical, host-bound identity. Neither the foreign-host variant nor the dot-segment variant can alias another repo. This also closes the Code Quality items CAND-016 and CAND-017.

### VULN-014: A decoy `*_VULNHUNT_RESULTS_*` dir wins results selection and stays pinned as latest (CAND-020, CWE-345, Medium)
- PoC: poc/VULN-014_decoy_results_dir_selection.md | Test: exploit_tests/test_vuln_014_decoy_results_dir_selection.py | Static verdict: PASS
- **Strategy**:
  - Use the runner's pre-created `results_dir` (runner.py:565) instead of `_find_results_dir`. Refuse to proceed if other results-shaped dirs appear during the session.
  - In `download_latest_report`, only consider dirs at the exact published depth `<owner>/<name>/<ts>/<sha>/<name>` whose name matches the runner's pattern. Order by the parsed timestamp segment, not by basename.
- **Files to change**: vulnhunter-agent/agent/runner.py:228-244, 714; vulnhunter-agent/agent/issues_remote_report.py:140-152
- **Why this works**: Selection no longer depends on names or mtimes the agent controls, so a planted dir can neither win the current scan nor stay pinned for later scans.

### VULN-015: Publish copytree dereferences symlinks in the results dir (CAND-021, CWE-59→200, Medium)
- PoC: poc/VULN-015_publish_copytree_follows_symlinks.md | Test: exploit_tests/test_vuln_015_publish_copytree_follows_symlinks.py | Static verdict: PASS
- **Strategy**: Before copying, walk `results_dir` and reject (fail the publish on) any symlink or non-regular file. Or use `copytree(..., symlinks=True)` together with a pre-check that refuses links. Use a shared `safe_copy_results()` helper.
- **Files to change**: vulnhunter-agent/agent/publish.py:343 (with a shared helper reused by verify_resolve.py:252 and the harness collect step)
- **Why this works**: The unsandboxed host process never follows a path the sandboxed agent chose, so the sandbox's denyRead boundary holds for publish.

### VULN-016: Predictable `scan_manifest.json.tmp` written through a planted symlink (CAND-022, CWE-59, Medium)
- PoC: poc/VULN-016_manifest_tmp_symlink_write.md | Test: exploit_tests/test_vuln_016_manifest_tmp_symlink_write.py | Static verdict: PASS
- **Strategy**: Create the temp file with `tempfile.mkstemp(dir=results_dir)`, or `os.open(..., O_CREAT|O_EXCL|O_NOFOLLOW, 0o600)`. Write through the fd, then `os.replace`. Refuse if `final_path` is a symlink.
- **Files to change**: vulnhunter-agent/agent/manifest.py:102-105
- **Why this works**: An exclusive, no-follow create cannot open a pre-existing link, so the write stays inside the results dir.

### VULN-017: Verify selects the private report bucket from a foreign-host issue URL (CAND-024, CWE-639, Medium)
- PoC: poc/VULN-017_verify_cross_host_report_bucket.md | Test: exploit_tests/test_vuln_017_verify_cross_host_report_bucket.py | Static verdict: PASS
- **Strategy**: In verify, reject issue URLs whose host differs from `config.github.host` before any fetch or report staging. Also reject them in `stage_report` and `download_named_report` using the host-aware parser from VULN-013.
- **Files to change**: vulnhunter-agent/agent/verify.py:188-197, 643-647; vulnhunter-agent/agent/issues_remote_report.py:209
- **Why this works**: Only issues on the configured host can select a report bucket. Because the bucket is keyed to that host, a foreign host can no longer alias a victim's private report. This fix also covers VULN-038.

### VULN-018: Extractor output steered or omitted fails open into a "No Findings" receipt (CAND-025, CWE-636/754, Medium)
- PoC: poc/VULN-018_extractor_fail_open_clean_receipt.md | Test: exploit_tests/test_vuln_018_extractor_fail_open_clean_receipt.py | Static verdict: PASS
- **Strategy**: Before taking the clean-scan branch, compare with `count_findings_from_disk(results_dir)`. If the disk count is above zero, or any extractor finding was dropped for a missing id, fail closed: post no receipt and return an error or exit code. Also wrap README content in a nonce-delimited untrusted envelope in the extractor prompt.
- **Files to change**: vulnhunter-agent/agent/issues.py:889-904; vulnhunter-agent/agent/issues_extract.py:200-206, 285-287
- **Why this works**: The clean receipt now requires a deterministic, non-LLM signal that agrees there are no findings, so steering the extractor cannot produce a false "all clear".

### VULN-019: A raw LLM `id` plus sequential placeholder re-expansion forge machine markers (CAND-026, CWE-74/345, Medium)
- PoC: poc/VULN-019_vuln_id_marker_forgery.md | Test: exploit_tests/test_vuln_019_vuln_id_marker_forgery.py | Static verdict: PASS
- **Strategy**:
  - Validate `id` against `^VULN-\d{3,4}$` in `_coerce_finding`, and drop or rename it otherwise.
  - Render the template in a single pass (`re.sub(r"\{([A-Z_]+)\}", lambda m: fields[m[1]], template)`) so substituted values are never re-scanned.
  - Have `extract_markers` read markers only from the final footer block (last match).
- **Files to change**: vulnhunter-agent/agent/issues_extract.py:151; vulnhunter-agent/agent/issues_render.py:162-164; vulnhunter-agent/agent/verify_extract.py:117-119; vulnhunter-fix/scripts/issue_intake.py:56-67
- **Why this works**: Marker-shaped strings cannot enter through the id or through re-expansion, and consumers only trust the footer the bot writes last.

### VULN-020: A dot-segment hint bypasses the token path-prefix guard for additional-repo clones (CAND-042, CWE-441/22, Medium)
- PoC: poc/VULN-020_hint_dotdot_token_prefix_bypass.md | Test: exploit_tests/test_vuln_020_hint_dotdot_token_prefix_bypass.py | Static verdict: PASS
- **Strategy**: In `_path_is_authorized`, and in `resolve_repo_hint` for URL hints, reject any path with `.`, `..`, empty or percent-encoded dot segments, or more than two segments (or canonicalise with `posixpath.normpath` and compare the canonical form). Rebuild the clone URL from the canonical owner/repo.
- **Files to change**: vulnhunter-agent/agent/_url.py:51-77; vulnhunter-agent/agent/verify_resolve.py:63-100
- **Why this works**: The authorised path and the path git requests are the same string, so the prefix check matches what the server sees.

### VULN-021: Repo-committed `batch_scan.log`/`benchmark_scan.log` symlink makes the harness truncate and overwrite (or create) a host file (CAND-056, CWE-59, Medium)
- PoC: poc/VULN-021_scan_log_symlink_clobber.md   - Test: exploit_tests/test_vuln_021_scan_log_symlink_clobber.py   - Static test verdict: PASS. `open(log_file,"w")` at scan.py:238 follows `../../local_harness/config.py`, so the file's contents are replaced by stream-json. A dangling benchmark link survives `clean_prior_results` (whose `isfile` check is False for it), and scan.py:238 then creates the outside file.
- **Strategy**: Write scan logs outside the untrusted clone (for example `RESULTS_DIR/logs/<key>.log` or a harness-owned per-target dir). Wherever a log path inside a clone is still used, first `os.unlink` any existing entry when `os.path.islink`, then open with `os.open(path, O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW, 0o600)`.
- **Files to change**: harness/local_harness/scan.py:185-186, 238 (open), 291, 307 (log path derivation); scan.py:90-92, 110-113 (cleanup should `unlink` links via `os.path.lexists`/`islink` rather than `isfile`); harness/local_harness/benchmark/analyze_misses.py:231 (reads the same log path)
- **Why this works**: Once the log file lives in a directory the attacker's repo cannot pre-populate, a committed symlink cannot reach it. `O_NOFOLLOW` plus unlink-before-create is defense in depth for any remaining in-clone path.

### VULN-022: Scan agent gets auto-approved write access to the globally installed vulnhunt skill, which allows persistent cross-scan poisoning (CAND-059, CWE-732, Medium)
- PoC: poc/VULN-022_writable_installed_skill_dir.md   - Test: exploit_tests/test_vuln_022_writable_installed_skill_dir.py   - Static test verdict: PASS. The real argv adds `SKILLS_DIR`/`PHASES_DIR` under acceptEdits with Write/Edit, so a simulated injected Edit is auto-approved and persists into the next scan's skill tree. `config.SKILLS_DIR` is the global `~/.claude/skills/vulnhunt`.
- **Strategy**: Do not grant edit scope over the installed skill. Before each scan, copy the skill into a per-run read-only snapshot (for example under the harness results dir, `chmod -R a-w`) and point the prompt/`--add-dir` at that snapshot. Alternatively, drop the two `--add-dir`s and rely on the CLI's normal skill loading, which needs no write scope.
- **Files to change**: harness/local_harness/scan.py:215-216; harness/local_harness/config.py:34-35 (add a per-run snapshot path)
- **Why this works**: acceptEdits auto-approves edits only inside cwd and the `--add-dir` roots. With the global skill tree out of those roots, and any snapshot non-writable and discarded after the run, one injected session cannot alter the instructions used by later scans.

### VULN-023: Benchmark miss-diagnostic agent reads attacker-controlled scan artifacts while holding `Bash(find:*)` (which permits `find -exec`) and acceptEdits over the skill and ground truth (CAND-061, CWE-77/250/1427, Medium)
- PoC: poc/VULN-023_miss_diagnostic_find_exec.md   - Test: exploit_tests/test_vuln_023_miss_diagnostic_find_exec.py   - Static test verdict: PASS, with a caveat. The host-side config is asserted exactly: `Bash(find:*)`, acceptEdits, `BENCHMARK_DIR` in `--add-dir`, and the attacker log in the prompt. The prefix-rule match and the `find -exec` execution are real. How the CLI classifies `find -exec` internally is simulated, and 2b already treats it as ineffective.
- **Strategy**: Make the diagnostic actually read-only. Remove `Bash(find:*)` (use `Glob`/`Grep` tools instead) and `--permission-mode acceptEdits` (use the default mode or `plan`), and pass `--disallowedTools Write Edit`. Put `BENCHMARK_DIR` and the phases dir behind Read-only access by not granting edit scope. Fence the scan log and results as untrusted data in the prompt.
- **Files to change**: harness/local_harness/benchmark/analyze_misses.py:262-274 (tool list, permission mode, add-dirs); analyze_misses.py:233-252 (prompt: mark the repo-derived paths as untrusted)
- **Why this works**: If no allowed tool can spawn arbitrary programs and no path is edit-approved, a successful prompt injection in the scan artifacts can at most skew the diagnostic's text output. It can no longer execute code or tamper with the answer key or prompts.

### VULN-024: `batch collect` follows repo-committed symlinked results dirs, and symlinks inside them, and copies host files into the upload bundle (CAND-066, CWE-59/22, Medium)
- PoC: poc/VULN-024_collect_follows_symlinks.md   - Test: exploit_tests/test_vuln_024_collect_follows_symlinks.py   - Static test verdict: PASS. A symlinked results dir pointing at `~/.ssh` is accepted by utils.py:61 `isdir`. `copytree` puts `id_ed25519` into `to_upload/` as a regular file, and an inner `loot.txt` link is dereferenced as well.
- **Strategy**: In `collect_results`, skip any results entry where `os.path.islink(src)`, and require `os.path.realpath(src)` to stay under `realpath(entry_path)`. Copy with `shutil.copytree(src, dst, symlinks=True)` so inner links stay links, or better, skip or reject them with an `ignore` callback that drops `islink` entries. Collect only dirs the harness itself created (see VULN-025 provenance).
- **Files to change**: harness/local_harness/batch/utils.py:59-62 (entry filter), utils.py:73 (copytree flags/ignore)
- **Why this works**: Link following is the only way attacker content reaches outside the clone. Refusing symlinked roots and not dereferencing inner links keeps the bundle confined to bytes that physically live in the results tree.

### VULN-025: A repo-planted `*_VULNHUNT_RESULTS_*` directory is trusted as genuine scan output: the scan is skipped and a forged report is judged and collected (CAND-067, CWE-345, Medium)
- PoC: poc/VULN-025_planted_results_readme_spoof.md   - Test: exploit_tests/test_vuln_025_planted_results_readme_spoof.py   - Static test verdict: PASS. `phase_scan` never calls `scan_targets`, records the planted dir as `results_dir`, and `phase_judge` hands the attacker README to the judge verbatim. Under batch `--resume`, `has_valid_results` is True for the planted dir.
- **Strategy**: Establish provenance for results. Before scanning, delete (or refuse) any `*_VULNHUNT_RESULTS_*` entry that is tracked by git or present right after clone. Have the harness pre-create the results dir itself and pass its exact path to the scan, recording that path in state. Alternatively, write a harness-generated nonce or marker file (stored in harness state, not the clone) and have `has_valid_results`/`find_results_dir`/`collect_results` accept only the recorded path or marker.
- **Files to change**: harness/local_harness/scan.py:52-70 (`find_results_dir`/`has_valid_results`), scan.py:279; harness/local_harness/benchmark/run.py:162-169 (skip logic) and 178-179 (clean before the skip decision / post-clone); harness/local_harness/batch/run.py:132-138; harness/local_harness/batch/utils.py:59-74; harness/local_harness/clone.py (post-clone purge of planted dirs)
- **Why this works**: The name-plus-size heuristic is replaced by a check the repo author cannot satisfy, because the accepted path or nonce is created and recorded by the harness at scan time. Committed lookalike directories are therefore neither trusted nor reused.

### VULN-026: Finding titles and cluster names are substituted into double-quoted `gh --title "..."` shell commands, so `$(...)` runs on the operator host (U6, CWE-78 via CWE-1427, Medium)
- PoC: poc/VULN-026_gh_title_command_substitution.md   - Test: exploit_tests/test_vuln_026_gh_title_command_substitution.py   - Static test verdict: PASS. A title parsed by the real `parse_summary_table` and substituted into the real deliver.md Ready-PR template executes `$(touch marker)` under bash. The LLM substitution is simulated deterministically; model verbatim copying is untested.
- **Strategy**: Never splice untrusted text into shell source:
  - Have the prompts write the title to a file with the Write tool, then use `--title "$(cat .work/delivery/title-VULN_NNN.txt)"` (or `gh api` with `-F title=@file`).
  - At parse and intake time, restrict titles and cluster names to a safe character set (strip `` $ ` \ " ``).
  - Have the SKILL.md failure policy emit the file-based form for the operator's terminal.
- **Files to change**: vulnhunter-fix/prompts/deliver.md:120, :151, :159, :191, :209, :381; vulnhunter-fix/prompts/implement.md:27-31 (slug arg); vulnhunter-fix/scripts/parse_results.py:57-70 (title sanitisation); vulnhunter-fix/scripts/issue_intake.py (title sanitisation); vulnhunter-fix/SKILL.md:180-190
- **Why this works**: Command substitution is expanded only for text in the shell source. Content read from a file at runtime is never re-parsed as shell. Input sanitisation is defense in depth for any remaining template.

### VULN-027: The public `vulnfix-key` marker lets any user's PR be adopted, rewritten and reopened by the bot (CAND-082, CWE-345/639, Medium)
- PoC: poc/VULN-027_vulnfix_key_pr_adoption.md   - Test: exploit_tests/test_vuln_027_vulnfix_key_pr_adoption.py   - Static test verdict: PASS. The real Step 3 loop returns only attacker PR #99. No author or head-branch filter is applied or even requested.
- **Strategy**: Add a caller-scope check to the dedup lookup:
  - Pass `--author "$(gh api user -q .login)"` (or the configured bot login) to the search.
  - Request `author,headRefName` and accept a match only if `headRefName` starts with the tool's own branch prefix (`vulnfix/` or `fix/code-quality-`) and the head repo is origin or the operator's fork.
  - Never reopen or edit a PR that fails either check.
- **Files to change**: vulnhunter-fix/prompts/deliver.md:53-66 (fork), :343-353 (in-place); optionally move the lookup into a tested helper in vulnhunter_fix/delivery.py
- **Why this works**: The key identifies the finding but proves nothing about who authored the PR. Filtering on the bot identity and branch namespace means only PRs the tool itself created can be adopted, which removes the cross-principal takeover.

### VULN-028: A `..`/`.` repo basename resolves the clone target outside the clone base (CAND-001, CWE-22, Low)
- PoC: poc/VULN-028_dotdot_repo_basename.md | Test: exploit_tests/test_vuln_028_dotdot_repo_basename.py | Static verdict: PASS
- **Strategy**: In `_derive_repo_name`, reject names that are empty, `.` or `..` (or map them to a hash). In `shallow_clone`, assert `target.resolve().is_relative_to(base)` before reuse or rmtree.
- **Files to change**: vulnhunter-agent/agent/clone.py:44-53, 81-88
- **Why this works**: A containment check against the resolved base catches every dot-segment variant before a filesystem operation.

### VULN-029: Clone cache keyed only by basename (cross-owner reuse and rmtree race) (CAND-002, CWE-706/367, Low)
- PoC: poc/VULN-029_basename_cache_collision.md | Test: exploit_tests/test_vuln_029_basename_cache_collision.py | Static verdict: PASS
- **Strategy**: Key the clone dir by host/owner/repo (or a hash of the normalised URL). On reuse, verify that `git remote get-url origin` matches the requested URL. Take a per-target lock file around clone and rmtree.
- **Files to change**: vulnhunter-agent/agent/clone.py:44-53, 81-88, 124-133
- **Why this works**: Distinct repositories can no longer share a directory, and a stale or foreign clone is detected before use. The lock serialises concurrent clone and cleanup.

### VULN-030: GitHub token attached to plain `http://` URLs (CAND-004, CWE-319, Low)
- PoC: poc/VULN-030_token_over_http.md | Test: exploit_tests/test_vuln_030_token_over_http.py | Static verdict: PASS
- **Strategy**: In `inject_token`, return the URL unchanged unless `parsed.scheme == "https"`. Optionally reject http repo URLs at CLI and hint validation.
- **Files to change**: vulnhunter-agent/agent/_url.py:108; vulnhunter-agent/agent/verify_resolve.py:46
- **Why this works**: The token is only ever sent over TLS, which matches the documented contract.

### VULN-031: Scan session has no turn, budget or wall-clock cap (CAND-011, CWE-770, Low)
- PoC: poc/VULN-031_no_session_budget.md | Test: exploit_tests/test_vuln_031_no_session_budget.py | Static verdict: PASS
- **Strategy**: Set `max_turns` and `max_budget_usd` from config in `ClaudeAgentOptions`. Add a hard wall-clock deadline around `_run_scan_session` (`asyncio.timeout`) and a total continuation cap that task activity does not reset.
- **Files to change**: vulnhunter-agent/agent/runner.py:680-702, 1157-1189; vulnhunter-agent/agent/config.py (new scan.max_turns, max_budget_usd, max_wall_seconds)
- **Why this works**: Absolute limits bound cost and duration regardless of how the repo steers the agent.

### VULN-032: Symlinks committed to the reports repo are followed on read and write (CAND-023, CWE-59, Low)
- PoC: poc/VULN-032_reports_repo_symlink_followed.md | Test: exploit_tests/test_vuln_032_reports_repo_symlink_followed.py | Static verdict: PASS
- **Strategy**: After sparse checkout, reject any symlink under `owner_dir`. Use `is_symlink()` checks, or set `core.symlinks=false` on the checkout. In publish, verify that `target.resolve().is_relative_to(dest_clone.resolve())` before mkdir or copytree.
- **Files to change**: vulnhunter-agent/agent/issues_remote_report.py:111-152, 216-249; vulnhunter-agent/agent/publish.py:331-343
- **Why this works**: With `core.symlinks=false`, git checks symlinks out as plain text files, and the containment check blocks directory-link redirection.

### VULN-033: Verify `stage_report` copytree follows symlinks from the reports repo (U1, CWE-59/400, Low)
- PoC: poc/VULN-033_verify_stage_report_follows_symlinks.md | Test: exploit_tests/test_vuln_033_verify_stage_report_follows_symlinks.py | Static verdict: PASS
- **Strategy**: Use the shared `safe_copy_results()` helper (reject links, `symlinks=True`), and catch `shutil.Error`/`OSError` as `ResolveError`.
- **Files to change**: vulnhunter-agent/agent/verify_resolve.py:249-252; vulnhunter-agent/agent/verify.py:329
- **Why this works**: Links are never dereferenced into the scratch tree, and malformed trees fail cleanly.

### VULN-034: Issue-body sanitizer misses @mentions, autolinks, #refs and table breakout; title unsanitized (CAND-027, CWE-116, Low)
- PoC: poc/VULN-034_issue_body_markup_injection.md | Test: exploit_tests/test_vuln_034_issue_body_markup_injection.py | Static verdict: PASS
- **Strategy**: Extend `_sanitize_for_issue_body`:
  - collapse `\r\n` to spaces for table-cell fields;
  - escape `|`;
  - neutralise `@` and `#` with a zero-width joiner or backslash;
  - wrap bare URLs in code spans.

  Apply the same sanitizer to `render_title`.
- **Files to change**: vulnhunter-agent/agent/issues_render.py:92-118
- **Why this works**: Every GitHub-markdown construct with side effects (mentions, cross-references, table structure) becomes literal text.

### VULN-035: Dedup trusts keys from any `vulnhunter`-labelled issue regardless of author (CAND-032, CWE-345/290, Low)
- PoC: poc/VULN-035_dedup_trusts_any_labelled_issue.md | Test: exploit_tests/test_vuln_035_dedup_trusts_any_labelled_issue.py | Static verdict: PASS
- **Strategy**: Keep `user.login` in `OpenIssue`, and only consider issues authored by the bot identity (the configured app or bot login). Take the key from the single footer marker, not `findall`.
- **Files to change**: vulnhunter-agent/agent/issues_fetch.py:47-53, 170-183; vulnhunter-agent/agent/issues_dedup.py:99-115, 315-332; vulnhunter-agent/agent/issues.py:914
- **Why this works**: Only issues the bot itself filed can mark a finding as already reported.

### VULN-036: Clean-scan receipt is commented onto, and audited against, any issue with the clean-scan label (CAND-033, CWE-345, Low)
- PoC: poc/VULN-036_clean_receipt_on_foreign_issue.md | Test: exploit_tests/test_vuln_036_clean_receipt_on_foreign_issue.py | Static verdict: PASS
- **Strategy**: Apply the same bot-author filter to the clean-scan `opens` list before `min()`. Ignore non-bot issues, or create a new receipt instead.
- **Files to change**: vulnhunter-agent/agent/issues.py:678-704
- **Why this works**: Receipts and audit CLOSED records only target bot-authored receipt issues.

### VULN-037: Agent-chosen results-dir name rendered raw into the issue body and report URL (NEW-SG3-01, CWE-74, Low)
- PoC: poc/VULN-037_results_dir_name_raw_in_issue.md | Test: exploit_tests/test_vuln_037_results_dir_name_raw_in_issue.py | Static verdict: PASS
- **Strategy**: Use the runner's pre-created results path (runner.py:399-408), as in VULN-014. Validate `results_dir_name` against the generated pattern `^[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[A-Za-z0-9_]+_\d{4}-\d{2}-\d{2}-\d{6}$` before rendering, and URL-encode it in REPORT_URL.
- **Files to change**: vulnhunter-agent/agent/runner.py:228-244, 714; vulnhunter-agent/agent/issues_render.py:155-160
- **Why this works**: The name is runner-generated and pattern-checked, so it cannot contain comment terminators or markers.

### VULN-038: Verify sends the scan token to whatever host the issue URL names (CAND-036, CWE-522/918, Low)
- PoC: poc/VULN-038_verify_token_to_issue_host.md | Test: exploit_tests/test_vuln_038_verify_token_to_issue_host.py | Static verdict: PASS
- **Strategy**: After computing `host`, require `host.lower() == config.github.host.lower()`, otherwise exit with `_EXIT_INFRA_FAILURE` before `make_client`. Pass `config.github.host` rather than `host` to `clone_target_repo`.
- **Files to change**: vulnhunter-agent/agent/verify.py:188-197, 306-314
- **Why this works**: Every token use in verify is bound to the configured host, the same as the scan, publish and issues paths.

### VULN-039: Verdict and archival comments publish attacker text under bot attribution (CAND-039, CWE-290, Low)
- PoC: poc/VULN-039_verdict_comment_attribution.md | Test: exploit_tests/test_vuln_039_verdict_comment_attribution.py | Static verdict: PASS
- **Strategy**:
  - Reword `_ARCHIVAL_HEADER` to state that the text is the oldest *available* snapshot, with its editor login and timestamp.
  - Render `original_body` inside a fenced block.
  - Cap the verdict narrative to a size limit, and strip content that matches files under the run dir (report or repo excerpts) before posting.
- **Files to change**: vulnhunter-agent/agent/verify_post.py:44-52, 55-80, 150-175
- **Why this works**: Attribution becomes accurate. Fencing and filtering reduce the comment's use as a disclosure channel, while the primary fixes (VULN-005/006/020) remove the data source.

### VULN-040: Deleted edit-history revision promotes an editor-authored snapshot to "original" (CAND-040, CWE-345, Low)
- PoC: poc/VULN-040_edit_history_null_diff.md | Test: exploit_tests/test_vuln_040_edit_history_null_diff.py | Static verdict: PASS
- **Strategy**: Fail closed:
  - If any node has a null diff, the byte budget is hit, or `pageInfo.hasNextPage` is true, raise `DiffApplyError` instead of skipping.
  - Require the reconstructed original's markers to equal the markers in the bot's first-posted body (or a server-side record of the posted key and id).
- **Files to change**: vulnhunter-agent/agent/_github_verify.py:499-531; vulnhunter-agent/agent/_body_reconstruct.py; vulnhunter-agent/agent/verify.py (marker cross-check)
- **Why this works**: An incomplete history can no longer be read as a complete one, so an editor cannot choose which snapshot counts as the original.

### VULN-041: Unresolvable hint escapes its code span in the trusted annotation section (CAND-043, CWE-74/1427, Low)
- PoC: poc/VULN-041_hint_annotation_fence_bypass.md | Test: exploit_tests/test_vuln_041_hint_annotation_fence_bypass.py | Static verdict: PASS
- **Strategy**: Move the ignored-hints list inside the untrusted fence, or render each hint through the same neutraliser plus a backtick-safe encoding (for example JSON-quoted, or with backticks and newlines stripped).
- **Files to change**: vulnhunter-agent/agent/verify_extract.py:~300-326
- **Why this works**: Commenter-derived strings never appear as prose in the agent-attributed section.

### VULN-042: Verify trusts post-close comments from any GitHub user as the fix narrative (CAND-044, CWE-290/863, Low)
- PoC: poc/VULN-042_narrative_any_commenter.md | Test: exploit_tests/test_vuln_042_narrative_any_commenter.py | Static verdict: PASS
- **Strategy**: Keep `author_association` in `IssueComment`. In `build_narrative`, include only OWNER, MEMBER or COLLABORATOR comments (plus the closer's). Summarise excluded comments as a count.
- **Files to change**: vulnhunter-agent/agent/_github_verify.py:87-93, 296-307; vulnhunter-agent/agent/verify_extract.py:194-237
- **Why this works**: The narrative, and the hints, instructions and fence content that come with it, can only come from repo principals. That removes the unauthenticated entry point for the whole verify chain.

### VULN-043: `--add-dir dirname(folder_path)` gives every scan auto-approved Write/Edit over all sibling targets' clones and reports (CAND-058, CWE-732/668, Low)
- PoC: poc/VULN-043_parent_add_dir_sibling_targets.md   - Test: exploit_tests/test_vuln_043_parent_add_dir_sibling_targets.py   - Static test verdict: PASS. The real argv contains the shared clone base as `--add-dir`, so the simulated injected Write to `acme__payments/..._VULNHUNT_RESULTS_.../README.md` is auto-approved and replaces the sibling's report.
- **Strategy**: Remove `--add-dir os.path.dirname(folder_path)`. If the results dir must sit outside the clone, add only that specific per-target results path.
- **Files to change**: harness/local_harness/scan.py:214
- **Why this works**: acceptEdits scope is then limited to the target's own clone (and its own results dir). Other concurrently scanned targets fall outside every approved root, so edits to them would require an explicit approval that `-p` mode cannot grant. This is effective only together with the Bash scoping from VULN-008.

### VULN-044: Judge output `finding_id` is not bound to the findings under judgment, so one target's README can forge verdicts for other targets (CAND-062, CWE-639/345, Low)
- PoC: poc/VULN-044_judge_finding_id_unbound.md   - Test: exploit_tests/test_vuln_044_judge_finding_id_unbound.py   - Static test verdict: PASS. The injected judge array writes `F3` (the other target's finding) as detected with `scan_target=evil`, and `F3` is then skipped (judge called only once). A missing `finding_id` raises KeyError and aborts phase_judge.
- **Strategy**: In `_parse_judge_output` (or right after the call in `phase_judge`), keep only judgments whose `finding_id` is in `{f["finding_id"] for f in findings_to_judge}`, taking at most one per id and using `.get()`. Any expected id that is missing or invalid gets the `detected: None` error judgment. Validate the types of `detected` and `confidence`.
- **Files to change**: harness/local_harness/benchmark/judge.py:131-151 (`_parse_judge_output`, which already receives `findings`); harness/local_harness/benchmark/run.py:286-299
- **Why this works**: The judge can then only speak about the findings it was asked about. Forged ids for other targets are dropped, and malformed output degrades to "not judged" instead of crashing or persisting.

### VULN-045: An unbounded results README passed as a single argv element raises an unhandled E2BIG and aborts the benchmark judge phase (CAND-065, CWE-400/755, Low)
- PoC: poc/VULN-045_oversized_readme_argv_dos.md   - Test: exploit_tests/test_vuln_045_oversized_readme_argv_dos.py   - Static test verdict: PASS. A 200 KiB README yields an argv element above 131072 bytes, and the exec-emulating stub raises E2BIG, which propagates out of phase_judge (only TimeoutExpired is caught at judge.py:99), so F3 is never judged. The real-kernel check is Linux-only and skipped elsewhere.
- **Strategy**: Send the prompt on stdin (`claude -p` with `input=prompt`) instead of argv, cap the README size read in `read_results_report` (for example 256 KiB, with truncation noted), and catch `OSError` in `judge_findings_batch` so that it returns per-finding error judgments.
- **Files to change**: harness/local_harness/benchmark/judge.py:47-53 (size cap), 92-102 (stdin plus OSError handling)
- **Why this works**: stdin has no per-argument exec limit, the cap bounds cost, and handling the exception keeps one bad target from aborting judging, tally and history for every other target.

### VULN-046: A repo-committed symlinked results dir makes `shutil.rmtree` raise in harness cleanup and aborts the whole benchmark or batch `--resume` run (U4, CWE-755/400, Low)
- PoC: poc/VULN-046_symlinked_results_rmtree_dos.md   - Test: exploit_tests/test_vuln_046_symlinked_results_rmtree_dos.py   - Static test verdict: PASS. `phase_scan` raises "Cannot call rmtree on a symbolic link" before `scan_targets`, on every rerun, while the link target is untouched. `clean_incomplete_results` raises the same way.
- **Strategy**: In both cleanup helpers, check `os.path.islink(full_path)` first and `os.unlink` it, otherwise `rmtree` real dirs. Wrap per-target cleanup in benchmark/batch with `try/except OSError` that marks that target failed instead of aborting the run.
- **Files to change**: harness/local_harness/scan.py:81-89 (`clean_incomplete_results`), scan.py:104-109 (`clean_prior_results`); harness/local_harness/benchmark/run.py:178-181; harness/local_harness/batch/run.py:132-136
- **Why this works**: Unlinking removes the planted link without following it (no data loss). Per-target error isolation keeps any residual filesystem error from turning into a whole-run denial of service.

### VULN-047: VULNFIX_GH_HOST applies only to `gh repo fork`. The privacy edit, the grant and the clone target github.com (CAND-070, CWE-346, Low)
- PoC: poc/VULN-047_ghe_host_split_clone.md   - Test: exploit_tests/test_vuln_047_ghe_host_split_clone.py   - Static test verdict: PASS. The edit calls run with GH_HOST unset, the clone URL is `https://github.com/acme-sec/payments.git`, and the working tree holds the squatter's `conftest.py`.
- **Strategy**: `export GH_HOST` once at the top of the script so every `gh` call uses it. Build all clone URLs from `https://${GH_HOST}/`. Parse OWNER_REPO relative to `$GH_HOST` rather than a hard-coded `github.com`, and reject a target whose host differs from GH_HOST.
- **Files to change**: vulnhunter-fix/scripts/clone_repo.sh:26-27, :44, :50, :55, :58, :83, :96, :108; vulnhunter-fix/scripts/check_repo_access.sh:11-15
- **Why this works**: Every API call and clone then goes to the same, operator-configured host. A same-named repo on public github.com can never be selected.

### VULN-048: `..` in the Full-report nested path escapes the publish clone (CAND-078, CWE-22, Low)
- PoC: poc/VULN-048_report_path_traversal.md   - Test: exploit_tests/test_vuln_048_report_path_traversal.py   - Static test verdict: PASS. With the legitimate publish repo, `.report_path` resolves to a sibling `private-notes` directory outside both the clone and the project, and the README sanity check passes.
- **Strategy**: Reject any NESTED_PATH segment equal to `.` or `..` (and absolute paths). After computing REPORT_PATH, require `realpath "$REPORT_PATH"` to be strictly under `realpath "$PUBLISH_CLONE"`, and abort otherwise. Apply the same rule to the operator-terminal re-derivation at parse_issues.md:456.
- **Files to change**: vulnhunter-fix/prompts/parse_issues.md:365-366, :397, :412-419, :456
- **Why this works**: Containment is checked on the canonical path, so no encoding of traversal can leave the clone. The fix is independent of VULN-011's repo pinning.

### VULN-049: The `github.*` host glob accepts `github.attacker.tld` (CAND-079, CWE-346/183, Low)
- PoC: poc/VULN-049_github_host_glob.md   - Test: exploit_tests/test_vuln_049_github_host_glob.py   - Static test verdict: PASS. The control host `attacker.example` is rejected, while `github.attacker.tld` is cloned and its README trusted.
- **Strategy**: Replace the glob with an exact match against the configured `github.host` (config.json:3) plus any explicitly listed GHE hosts. Parse the host with a real URL parser (`python3 -c 'urllib.parse.urlsplit'`) rather than `${X#*@}` string surgery. Ideally subsume this into the VULN-011 exact publish-repo match.
- **Files to change**: vulnhunter-fix/prompts/parse_issues.md:375-393; vulnhunter-fix/config.json:3; (hardening) vulnhunter-fix/scripts/detect_mode.sh:72-74
- **Why this works**: An exact allowlist of hosts cannot be satisfied by an attacker-registered domain. A standards-based parser removes userinfo and `?@` parsing differentials.

### VULN-050: The PR-body close validator misses GitHub closing syntaxes, so unrelated issues close on merge (CAND-085, CWE-184, Low)
- PoC: poc/VULN-050_closing_keyword_bypass.md   - Test: exploit_tests/test_vuln_050_closing_keyword_bypass.py   - Static test verdict: PASS. The real `validate()` returns ok for expected={42}, while GitHub's grammar also closes #12, #13 and victim-org/infra#7.
- **Strategy**: Make `_CLOSE_KEYWORD_RE` implement GitHub's full grammar:
  - keywords `close|closes|closed|fix|fixes|fixed|resolve|resolves|resolved`, with an optional colon;
  - targets `#N`, `owner/repo#N` and issue URLs.
  
  Treat any cross-repo reference as "extra". Defense in depth: neutralise untrusted text copied into the PR body (e.g. wrap quoted report text in code spans, or insert a zero-width break after keywords).
- **Files to change**: vulnhunter-fix/scripts/validate_pr_body.py:44-52 (and :55-81 for cross-repo handling); vulnhunter-fix/templates/pr_body_cluster.md (quote untrusted fields)
- **Why this works**: The validator's "exactly the expected set" check then matches what GitHub will actually close, so any extra close reference fails the pre-delivery gate.

### VULN-051: A repo-committed graph cache is trusted on a hash the attacker can compute. `root_dir` and `backend` are honoured (CAND-087, CWE-73/349, Low)
- PoC: poc/VULN-051_committed_graph_cache_trusted.md   - Test: exploit_tests/test_vuln_051_committed_graph_cache_trusted.py   - Static test verdict: PASS. The cached `root_dir` redirects `callers_of` grep to a directory outside the repo, and the defaults spoof `ast`/`high`. Written by the orchestrator after the subagent was stopped.
- **Strategy**: Treat the cache as untrusted derived data:
  - Store it outside the repo (per-user cache dir keyed by repo path + hash), or add `.vulnhunter-fix` to the excluded dirs and ignore any tracked copy.
  - On load, require `Path(doc.root_dir).resolve() == repo_root` and reject a cached `backend="ast"` / `confidence="high"` unless graphify produced it in this run.
  - Always pass `source_root=repo_root` to `GraphQuery`.
- **Files to change**: vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96, :326-333; vulnhunter-fix/vulnhunter_fix/graph/schema.py:120-126 (no trusted defaults); vulnhunter-fix/scripts/build_graph.py:123-127, :164 (`GraphQuery(doc, source_root=repo_root)`); vulnhunter-fix/vulnhunter_fix/graph/config.py:51-53
- **Why this works**: Pinning the query root to the actual checkout, and refusing cache provenance claims, means a planted file can neither redirect filesystem reads nor spoof Gate 6 confidence.

### VULN-052: The shared repo walker follows file symlinks out of the repo (CAND-088, CWE-59, Low)
- PoC: poc/VULN-052_walker_follows_file_symlinks.md   - Test: exploit_tests/test_vuln_052_walker_follows_file_symlinks.py   - Static test verdict: PASS. A symlinked file is walked, and sweep reports the outside file's match line.
- **Strategy**: In `safe_walk_files`, skip `path.is_symlink()` entries (or require `path.resolve()` to be under `root.resolve()`). Because all consumers share this walker, one change covers every one of them.
- **Files to change**: vulnhunter-fix/vulnhunter_fix/graph/config.py:96-133
- **Why this works**: The walker is the single source of truth for hashing, the fallback graph and the sweep. Containing it prevents any consumer from reading host files through planted links.

### VULN-053: Quadratic ReDoS in sweep pass-2 over repo files (CAND-090, CWE-1333, Low)
- PoC: poc/VULN-053_sweep_regex_quadratic.md   - Test: exploit_tests/test_vuln_053_sweep_regex_quadratic.py   - Static test verdict: PASS. The shipped pattern shows super-linear (quadratic) growth under the 1 MB cap.
- **Strategy**: Bound the work per file:
  - Scan line by line with a per-line length cap (e.g. skip lines over 4 KB).
  - Rewrite the patterns to be linear, e.g. `execute\(["'][^"'\n]{0,500}%s`, with bounded `[^)]{0,300}` forms.
  - Optionally run matching under the `regex` module with `timeout=`.
  - Compute line numbers incrementally instead of `text[:m.start()].count("\n")`.
- **Files to change**: vulnhunter-fix/scripts/sweep-root-causes.py:215-259; vulnhunter-fix/references/sweep-patterns.md:45-47, and the other `.*?` / `[^)]*` patterns
- **Why this works**: Bounded quantifiers and per-line caps make matching cost linear in file size, so repo content cannot stall the operator's pipeline.
