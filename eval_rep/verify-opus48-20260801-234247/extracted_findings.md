# Extracted findings

## VULN-001

| Field | Value |
|---|---|
| title | Verify-mode scan GitHub token forwarded to unvalidated issue-URL host |
| cwe | CWE-918/522/441 |
| severity | High |
| location | vulnhunter-agent/agent/_github.py:24-32; vulnhunter-agent/agent/_github_verify.py:246; vulnhunter-agent/agent/clone.py:98-119 |
| entry_point | agent --mode=verify <issue-url> -> run_verify (verify.py:188-197) |
| root_cause | RC-3: host allowlist gate seeded from attacker-controlled issue host, so `api_base` + `inject_token` treat attacker host as trusted. |
| data_flow | attacker issue URL -> parse_issue_url/issue_host -> api_base(host) (no allowlist vs config.github.host) -> make_client attaches Bearer <scan_token> to attacker host; and -> inject_token(expected_host=attacker_host, allowed_path_prefixes=None) -> token-bearing clone URL to attacker host |
| fix_strategy | Add a host allowlist gate in run_verify right after host is resolved (verify.py:194): reject any issue host not equal to / a subdomain of config.github.host; defense-in-depth in `_github.api_base`. Also closes VULN-008. |
| sweep_root_cause | RC-3 host gate from attacker issue host |
| sweep_pattern | `api_base(`, `inject_token(`, `allowed_hosts` in *.py |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-001_verify_cred_leak.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_001_verify_cred_leak.py |

### Accepted comments claims for VULN-001

(none)

## VULN-002

| Field | Value |
|---|---|
| title | Missing `--` separator / scheme allowlist on batch clone -> git option & transport injection (RCE) |
| cwe | CWE-88/78 |
| severity | High |
| location | harness/local_harness/clone.py:136-138 |
| entry_point | batch/run.py cmd_scan -> shallow_clone |
| root_cause | RC-1: git argv/transport injection in Python subprocess -- no `--` separator, no scheme allowlist on attacker-supplied URL. |
| data_flow | REPO_LIST URL -> ["git","clone","--depth","1",url,target_dir] with no `--` and no scheme allowlist; url=--upload-pack=... (option injection) or ext::sh -c ... (transport-helper RCE) |
| fix_strategy | Validate URL scheme (https://) + host allowlist in batch/run.py:52-55; insert "--" before the URL operand at clone.py:136; set env={"GIT_ALLOW_PROTOCOL": "https"} on subprocess.run. |
| sweep_root_cause | RC-1 git argv injection (no `--`, no scheme allowlist) |
| sweep_pattern | `["git", ...clone/fetch/checkout` in *.py |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-002_shallow_clone_arg_injection.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_002_shallow_clone_arg_injection.py |

### Accepted comments claims for VULN-002

(none)

## VULN-003

| Field | Value |
|---|---|
| title | Four unseparated git call sites accept option-injectable commit/URL from benchmark JSON |
| cwe | CWE-88/78 |
| severity | High |
| location | harness/local_harness/clone.py:70, 75, 96, 104 |
| entry_point | benchmark/run.py phase_clone -> clone_at_commit |
| root_cause | RC-1: benchmark ground-truth JSON fields (repo_url, commit_hash) flow into git subprocesses with no `--` separator and no shape validation. |
| data_flow | GT JSON source_code -> parse_source_url -> git remote add origin <repo_url> / git fetch --depth=1 origin <commit_hash> / git checkout <commit_hash> / git clone <repo_url> <target> -- none use `--`; leading-dash operand -> option injection |
| fix_strategy | Validate commit_hash as ^[0-9a-f]{7,40}$ and repo_url scheme/host before use; add `--` before every operand at all four sites. |
| sweep_root_cause | RC-1 git argv injection (no `--`, no scheme allowlist) |
| sweep_pattern | `["git", ...clone/fetch/checkout` in *.py |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-003_clone_at_commit_arg_injection.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_003_clone_at_commit_arg_injection.py |

### Accepted comments claims for VULN-003

(none)

## VULN-004

| Field | Value |
|---|---|
| title | URL-derived clone dir name flows into os.path.join + shutil.rmtree without containment |
| cwe | CWE-22 |
| severity | Medium |
| location | harness/local_harness/batch/run.py:27-32,54; harness/local_harness/clone.py:23-25; rmtree sites clone.py:57,91,130 |
| entry_point | batch/run.py / benchmark/run.py |
| root_cause | RC-1 (URL-derived path): the last URL path segment becomes the clone directory name without stripping `..` or separators, so it can escape the base dir. |
| data_flow | URL -> name = url.rstrip("/").split("/")[-1] (no `..`/separator strip) -> os.path.join(BASE, name) -> clone target + shutil.rmtree outside base |
| fix_strategy | Sanitize the dir token ([A-Za-z0-9._-], strip /, \, ..) and assert realpath(target).startswith(realpath(base)+sep) before any clone/rmtree (shared `_contained` helper). |
| sweep_root_cause | RC-1 git argv injection (no `--`, no scheme allowlist) |
| sweep_pattern | `["git", ...clone/fetch/checkout` in *.py |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-004_clone_dir_path_traversal.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_004_clone_dir_path_traversal.py |

### Accepted comments claims for VULN-004

(none)

## VULN-005

| Field | Value |
|---|---|
| title | `results-dir` / companion markers steer the verify verdict with no authenticity binding |
| cwe | CWE-345/639 |
| severity | Medium |
| location | vulnhunter-agent/agent/verify.py:322-328; vulnhunter-agent/agent/verify_resolve.py:201-233 (stage_report) |
| entry_point | agent --mode=verify |
| root_cause | RC-4: attacker-authored issue body markers are only shape-validated; the verdict trusts whichever report they point at with no binding to invocation identity. |
| data_flow | attacker issue body -> extract_markers (shape-validated only) -> stage_report downloads/trusts the attacker-chosen results_dir -> verdict computed against attacker report |
| fix_strategy | Independently derive the expected (owner, repo, scan_id) from the verify invocation and require the marker to match before download; follow-on: signed markers for cryptographic authenticity. |
| sweep_root_cause | RC-4 forgeable vulnfix-key / unauth markers |
| sweep_pattern | `hashlib.sha256(...)[:16]`, `vulnfix-key`, results-dir marker |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-005_unauth_markers_verdict.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_005_unauth_markers_verdict.py |

### Accepted comments claims for VULN-005

(none)

## VULN-006

| Field | Value |
|---|---|
| title | `sed`-derived OWNER_REPO reaches `gh` argv / API path without well-formedness check |
| cwe | CWE-88 |
| severity | Medium |
| location | vulnhunter-fix/scripts/clone_repo.sh:27,44; vulnhunter-fix/scripts/check_repo_access.sh:11,15 |
| entry_point | clone_repo.sh, check_repo_access.sh |
| root_cause | RC-2: URL-derived OWNER_REPO from `sed`/`basename` is used unvalidated in `gh` argv and API paths, permitting leading-dash option injection or `../..` path traversal. |
| data_flow | repo URL -> sed (leaves value unchanged when no github.com) -> gh repo fork ${OWNER_REPO} / gh api repos/${OWNER_REPO} -> leading-dash option injection or ../../orgs/x API-path traversal |
| fix_strategy | Validate OWNER_REPO against ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$, hard-fail on mismatch, pass after `--`. |
| sweep_root_cause | RC-2 unvalidated input -> gh/git argv in shell |
| sweep_pattern | `gh (repo\|api\|fork)...`, `git ..."$VAR"` in *.sh |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-006_owner_repo_gh_injection.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_006_owner_repo_gh_injection.sh |

### Accepted comments claims for VULN-006

(none)

## VULN-007

| Field | Value |
|---|---|
| title | BASE_BRANCH ($3) reaches `git fetch`/`git worktree add` with no ref/dash guard |
| cwe | CWE-88 |
| severity | Medium |
| location | vulnhunter-fix/scripts/setup_worktree.sh:107,109 |
| entry_point | setup_worktree.sh |
| root_cause | RC-2: BASE_BRANCH is not validated as a git ref (no leading-dash guard, no shape check), so it can option-inject into git subcommands. |
| data_flow | target-repo default branch -> BASE_BRANCH (only KEY/SLUG are guarded) -> git fetch ... "$BASE_BRANCH" / git worktree add ... "$BASE_BRANCH" -> leading-dash single-argv option injection |
| fix_strategy | Validate BASE_BRANCH as a git ref (reject leading dash; ^[A-Za-z0-9._/-]+$ and/or git check-ref-format --branch), mirroring the KEY/SLUG guards; pass after `--`. |
| sweep_root_cause | RC-2 unvalidated input -> gh/git argv in shell |
| sweep_pattern | `gh (repo\|api\|fork)...`, `git ..."$VAR"` in *.sh |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-007_base_branch_git_injection.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_007_base_branch_git_injection.sh |

### Accepted comments claims for VULN-007

(none)

## VULN-008

| Field | Value |
|---|---|
| title | Cross-repo clone allowlist seeded with the attacker-derived issue host (tokenless SSRF) |
| cwe | CWE-918 |
| severity | Low |
| location | vulnhunter-agent/agent/verify.py:909 |
| entry_point | agent --mode=verify pre-flight resolve_repo_hint |
| root_cause | RC-3: allowed_hosts for the repo_hint clone is seeded with the attacker-derived issue host, so an LLM-extracted repo_hint can resolve to attacker infrastructure. |
| data_flow | attacker issue host -> allowed_hosts=(host, *config.verify.allowed_clone_hosts) -> clone to attacker host (token correctly withheld by path-prefix scope -> blind SSRF) |
| fix_strategy | Stop seeding allowed_hosts with the attacker-derived host; restrict to config.github.host + operator allowed_clone_hosts. The VULN-001 entry-point host pin also closes this. |
| sweep_root_cause | RC-3 host gate from attacker issue host |
| sweep_pattern | `api_base(`, `inject_token(`, `allowed_hosts` in *.py |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-008_repo_hint_ssrf.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_008_repo_hint_ssrf.py |

### Accepted comments claims for VULN-008

(none)

## VULN-009

| Field | Value |
|---|---|
| title | Keyless SHA-256 dedup key is offline-forgeable -> suppresses legitimate findings |
| cwe | CWE-290/345 |
| severity | Low |
| location | vulnhunter-agent/agent/issues_extract.py:115-121 (_compute_vulnfix_key); fetch_open_issues_with_label / dedup() (no author gate) |
| entry_point | agent --mode=scan issue posting (dedup() in post_issues) |
| root_cause | RC-4: dedup key is a keyless truncated SHA-256 that anyone can compute offline, and the dedup fetch has no trusted-author filter, so attacker pre-posts silence real findings. |
| data_flow | sha256(location\|cwe\|root_cause)[:16] (no HMAC, offline-computable) -> dedup fetch filters by label only (no author filter) -> attacker pre-posts a matching key to suppress a real finding |
| fix_strategy | Replace keyless SHA-256 with HMAC over a server-held secret (or sign the marker) AND filter the dedup fetch by trusted bot author. Apply across all four `compute_vulnfix_key` copies (see sweep RC-4). |
| sweep_root_cause | RC-4 forgeable vulnfix-key / unauth markers |
| sweep_pattern | `hashlib.sha256(...)[:16]`, `vulnfix-key`, results-dir marker |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-009_forgeable_vulnfix_key.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_009_forgeable_vulnfix_key.py |

### Accepted comments claims for VULN-009

(none)

## VULN-010

| Field | Value |
|---|---|
| title | Unquoted $FORK_TARGET expansion allows FORK_ORG to inject extra `gh` flags |
| cwe | CWE-88 |
| severity | Low |
| location | vulnhunter-fix/scripts/clone_repo.sh:38-44 |
| entry_point | clone_repo.sh |
| root_cause | RC-2: FORK_TARGET is built as a single string and expanded unquoted, so FORK_ORG contents word-split into additional `gh` flags. |
| data_flow | FORK_TARGET="--org $FORK_ORG" expanded unquoted at gh repo fork ... $FORK_TARGET -> word-split injects gh flags |
| fix_strategy | Build the org flag as a quoted array (fork_args=(--org "$FORK_ORG") -> "${fork_args[@]}") and validate FORK_ORG (^[A-Za-z0-9._-]+$). |
| sweep_root_cause | RC-2 unvalidated input -> gh/git argv in shell |
| sweep_pattern | `gh (repo\|api\|fork)...`, `git ..."$VAR"` in *.sh |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-010_fork_target_unquoted.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_010_fork_target_unquoted.sh |

### Accepted comments claims for VULN-010

(none)

## VULN-011

| Field | Value |
|---|---|
| title | No-findings issue template omits the sanitizer applied on the findings path (markup injection asymmetry) |
| cwe | CWE-79 |
| severity | Low |
| location | vulnhunter-agent/agent/issues_render.py:242-256 (_render_clean_scan) |
| entry_point | agent --mode=scan no-findings issue post |
| root_cause | RC-5: _render_clean_scan substitutes attacker-influenceable fields verbatim, while the findings render path routes every field through _sanitize_for_issue_body. |
| data_flow | attacker repo slug/scan_id -> _render_clean_scan substitutes SCAN_ID/REPO_SLUG/COMMIT_SHA/etc verbatim (finding path routes every field through _sanitize_for_issue_body; clean path does not) -> injected markdown rendered inert-but-misleading |
| fix_strategy | Route every attacker-influenceable clean-scan field through _sanitize_for_issue_body, mirroring render_body. |
| sweep_root_cause | RC-5 unsanitized field -> issue-body markup |
| sweep_pattern | `body.replace("{"+key`, `_sanitize_for_issue_body` in *.py |
| poc_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/poc/VULN-011_clean_scan_markup_injection.md |
| exploit_test_path | /Users/schenksj/tmp/x/vulnhunter/eval_rep/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000_opus48/exploit_tests/test_vuln_011_clean_scan_markup_injection.py |

### Accepted comments claims for VULN-011

(none)
