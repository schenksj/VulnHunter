# Phase 3 — Reproduce, Exploit Test, Proposed Fixes

Target: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY, no Bash). All exploit tests
are **static artifacts — written but NOT executed**. Assertions are documented as
static traces; "EXPECTED RESULT: PASS" reflects the verified data-flow reasoning.

## VULN-NNN Assignment Table

Mandatory rows = High + Medium CONFIRMED findings from Phase 2b (7). Confirmed Low
findings are also assigned IDs (VULN-008..011) and given PoCs + tests for completeness.

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | #3/#4/#5/#6/#15 (VULN-VERIFY-CRED-LEAK) | Verify-mode scan token leaked to attacker-controlled issue host (httpx Bearer + git-clone sinks) | High |
| VULN-002 | sg-3 VULN-001 | git arg/transport injection in batch `shallow_clone` (no `--` guard / scheme allowlist) | High |
| VULN-003 | sg-3 VULN-002 | git arg injection in benchmark `clone_at_commit` (4 call sites, no `--` guard) | High |
| VULN-004 | sg-3 VULN-003 | Path traversal via URL-derived clone dir name → clone/`rmtree` outside base | Medium |
| VULN-005 | sg-2 VULN-102 | Unauthenticated issue markers select which report the verify verdict trusts | Medium |
| VULN-006 | sg-4 VULN-401 | URL-derived `OWNER_REPO` unvalidated into `gh` argv / API path | Medium |
| VULN-007 | sg-4 VULN-403 | Unguarded `BASE_BRANCH` git option injection in `setup_worktree.sh` | Medium |
| VULN-008 | sg-2 VULN-103 | `repo_hint` clone allowlist trusts attacker issue host (tokenless SSRF) | Low |
| VULN-009 | sg-1 VULN-001 | Forgeable offline `vulnfix-key` dedup marker suppresses findings | Low |
| VULN-010 | sg-4 VULN-402 | Unquoted `$FORK_TARGET` word-splits into `gh` flags (operator input) | Low |
| VULN-011 | sg-1 VULN-S1 | Clean-scan issue body renders `repo_slug`/`scan_id` unescaped (markup injection) | Low |

Row count check: 7 High+Medium (VULN-001..007) = total High+Medium CONFIRMED in Phase 2b. OK.

## Exploit Test Results

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | test_vuln_001_verify_cred_leak.py | PASS (static) — PAT reaches attacker host at both sinks | Confirmed High → fix |
| VULN-002 | test_vuln_002_shallow_clone_arg_injection.py | PASS (static) — payload reaches git unseparated | Confirmed High → fix |
| VULN-003 | test_vuln_003_clone_at_commit_arg_injection.py | PASS (static) — commit_hash option-injectable | Confirmed High → fix |
| VULN-004 | test_vuln_004_clone_dir_path_traversal.py | PASS (static) — dir resolves outside base | Confirmed Medium → fix |
| VULN-005 | test_vuln_005_unauth_markers_verdict.py | PASS (static) — attacker report accepted, no binding | Confirmed Medium → fix |
| VULN-006 | test_vuln_006_owner_repo_gh_injection.sh | PASS (static) — OWNER_REPO survives to gh sink | Confirmed Medium → fix |
| VULN-007 | test_vuln_007_base_branch_git_injection.sh | PASS (static) — BASE_BRANCH unvalidated to git | Confirmed Medium → fix |
| VULN-008 | test_vuln_008_repo_hint_ssrf.py | PASS (static) — attacker host resolves for clone | Confirmed Low → fix |
| VULN-009 | test_vuln_009_forgeable_vulnfix_key.py | PASS (static) — key keyless/forgeable | Confirmed Low → fix |
| VULN-010 | test_vuln_010_fork_target_unquoted.sh | PASS (static) — unquoted expansion word-splits | Confirmed Low → fix |
| VULN-011 | test_vuln_011_clean_scan_markup_injection.py | PASS (static) — markup rendered unescaped | Confirmed Low → fix |

All 11 findings retain their Phase 2b severity. No downgrades to Code Smell.

## Per-Finding Fix Strategies

### VULN-001 — Verify-mode credential leak (High, CWE-918/522/441)
**Strategy**: Add a host allowlist gate in `run_verify` immediately after `host` is
resolved; reject any issue host not equal to (or a subdomain of) `config.github.host`.
One gate protects both the httpx Bearer sink and the git-clone token sink.
**Files to change**: `vulnhunter-agent/agent/verify.py:194` (after `host = next(iter(hosts))`,
before `make_client`/`clone_target_repo` at :197/:307). Defense-in-depth: in
`_github.api_base` (`_github.py:24`) refuse non-allowlisted hosts.
**Why this works**: The token's host gate in `inject_token` (`_url.py:114`) and the
`api_base` URL both derive from the attacker-supplied host; pinning `host` to the
operator's configured GitHub host at the entry point removes the attacker's ability to
choose the destination, so the PAT can never be sent off-host. Fixes VULN-008 too.

### VULN-002 — batch `shallow_clone` git injection (High, CWE-88/78)
**Strategy**: Validate the URL scheme/host against an allowlist, insert a `--` separator
before the URL operand, and constrain git's transports.
**Files to change**: `harness/local_harness/clone.py:136-138` (add `"--"` before `url`);
`batch/run.py:52-55` (validate scheme `https://` + host before calling); set
`env={... "GIT_ALLOW_PROTOCOL": "https"}` on the `subprocess.run`.
**Why this works**: `--` stops git parsing later args as options (kills `--upload-pack=`),
the scheme/host allowlist rejects `ext::`/`file::`/`-`-prefixed operands, and
`GIT_ALLOW_PROTOCOL` disables transport helpers — eliminating both option- and
transport-injection RCE.

### VULN-003 — benchmark `clone_at_commit` git injection (High, CWE-88/78)
**Strategy**: Validate `commit_hash` as `^[0-9a-f]{7,40}$` and `repo_url`
scheme/host before use; add `--` before every operand at all four git call sites.
**Files to change**: `harness/local_harness/clone.py:70,75,96,104` (add `--`);
`clone.py:41` / `benchmark/run.py:124` (validate inputs from `parse_source_url`).
**Why this works**: A strict hex commit regex makes leading-dash / command payloads
impossible; `--` + scheme allowlist on `repo_url` blocks option and transport injection
across fetch/clone/checkout.

### VULN-004 — clone-dir path traversal (Medium, CWE-22)
**Strategy**: Derive the directory name from a sanitized token (allow `[A-Za-z0-9._-]`,
strip `/`,`\`,`..`) and assert the resolved path stays under the clone base before any
clone or `rmtree`.
**Files to change**: `harness/local_harness/batch/run.py:27-32,54`,
`harness/local_harness/clone.py:23-25` (`target_dir_name`), and the `shutil.rmtree`
sites (`clone.py:57,91,130`) — add a shared `_contained(base, target)` check.
**Why this works**: Containment assertion (`realpath(target).startswith(realpath(base)+sep)`)
guarantees writes/deletes cannot escape the base regardless of URL contents.

### VULN-005 — unauthenticated verify markers (Medium, CWE-345/639)
**Strategy**: Bind the `results_dir` (and companion markers) to the finding under
review; independently derive the expected scan context from the verify invocation and
reject issue-body values that don't match, rather than trusting the body verbatim.
**Files to change**: `vulnhunter-agent/agent/verify.py:322-328` and
`verify_resolve.py:201-233` (`stage_report`) — require the marker's `(owner, repo,
scan_id)` to equal the verify run's own target/scan before download.
**Why this works**: Removing the attacker's free choice of report directory means the
verdict is always computed against the report that actually produced the finding,
closing the verdict-corruption path. Follow-on: signed markers give cryptographic
authenticity (platform investment). CWE-639: this is the minimal caller-scope check
mirroring the downgrade rule.

### VULN-006 — `OWNER_REPO` gh injection (Medium, CWE-88)
**Strategy**: Validate `OWNER_REPO` against `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$` and
hard-fail on mismatch; pass it after `--`.
**Files to change**: `vulnhunter-fix/scripts/clone_repo.sh:27,44`,
`vulnhunter-fix/scripts/check_repo_access.sh:11,15`.
**Why this works**: The regex rejects leading-dash flags and `../` API-path traversal,
so the operator's `gh` credential can only ever act on a well-formed `owner/repo`.

### VULN-007 — `BASE_BRANCH` git option injection (Medium, CWE-88)
**Strategy**: Validate `BASE_BRANCH` as a git ref (reject leading dash;
`^[A-Za-z0-9._/-]+$` and/or `git check-ref-format --branch`); pass after `--`.
**Files to change**: `vulnhunter-fix/scripts/setup_worktree.sh:28` (add validation
mirroring the KEY/SLUG guards), `:107,109` (add `--`).
**Why this works**: A ref-shape gate that rejects leading dashes makes the fetch/worktree
operands non-option-injectable, matching the existing KEY/SLUG hardening.

### VULN-008 — `repo_hint` SSRF (Low, CWE-918)
**Strategy**: Stop seeding `allowed_hosts` with the attacker-derived issue host; restrict
to `config.github.host` + operator `allowed_clone_hosts`.
**Files to change**: `vulnhunter-agent/agent/verify.py:909`.
**Why this works**: Same root cause as VULN-001 — the VULN-001 entry-point host pin
removes the attacker host from the clone allowlist, blocking the SSRF. Token is already
correctly withheld by the path-prefix gate.

### VULN-009 — forgeable `vulnfix-key` (Low, CWE-290/345)
**Strategy**: Replace the keyless SHA-256 with an HMAC over a server-held secret (or sign
the marker), AND filter the dedup fetch by trusted bot author.
**Files to change**: `vulnhunter-agent/agent/issues_extract.py:115-121`
(`_compute_vulnfix_key`), `issues.py fetch_open_issues_with_label` / `dedup()` author gate.
**Why this works**: HMAC makes the key non-reproducible offline; the author filter ensures
only bot-posted dedup records suppress findings — either alone raises the bar, both
together close forgery-based suppression.

### VULN-010 — unquoted `$FORK_TARGET` (Low, CWE-88)
**Strategy**: Build the org flag as a quoted array element and validate `FORK_ORG`
(`^[A-Za-z0-9._-]+$`).
**Files to change**: `vulnhunter-fix/scripts/clone_repo.sh:38-44` (use
`fork_args=(--org "$FORK_ORG")` and `"${fork_args[@]}"`).
**Why this works**: Quoted array expansion prevents word-splitting, so `FORK_ORG` can
never inject extra `gh` flags; the regex rejects flag-like values at the boundary.

### VULN-011 — clean-scan markup injection (Low, CWE-79)
**Strategy**: Route every attacker-influenceable clean-scan field through
`_sanitize_for_issue_body`, mirroring `render_body`.
**Files to change**: `vulnhunter-agent/agent/issues_render.py:242-256`
(`_render_clean_scan` — wrap `SCAN_ID`, `REPO_SLUG`, `COMMIT_SHA`, `APP_ID`,
`MODEL_VERSION`, `SKILL_VERSION`).
**Why this works**: The existing sanitizer HTML-escapes tags and backslash-escapes
markdown metacharacters; applying it symmetrically on the clean-scan path removes the
finding-vs-clean asymmetry so injected markup renders inert.

## Dropped in Phase 2b (not carried into Phase 3)
- sink CANDIDATE 2 (CWE-532 redact gap) — no confirmed live data flow → Code Quality.
- sink CANDIDATE 3 (fork collaborator `write` default) — operator config, Gate 2a fail.
- CF-1 (`config.py:783` SyntaxError) — availability/build bug, no attacker input → fix as
  Code Quality (module currently won't import).
