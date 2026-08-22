# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000
**Repository**: github.com/capitalone/vulnhunter
**Audit Date**: 2026-07-17
**Branch**: main [82153a0]
**Model**: claude-opus-4-8
**Findings Summary**: 0 High+, 3 High, 4 Medium, 4 Low, 0 Informational

> **Mode**: READ-ONLY (static analysis; no Bash). Every exploit test was **written
> but not executed** — results are static data-flow traces. All findings describe
> the source as it existed at scan time; no source files were modified.

> **Availability caveat (read first)**: `vulnhunter-agent/agent/config.py:783` contains
> a real `SyntaxError` (unclosed `tuple(` opened at :775). The `agent` module cannot
> be imported until this is fixed, so App 1's runtime paths are currently *latent* — the
> findings below describe their behavior once the build break is resolved. This is
> tracked as a Code Quality item (CF-1), not a security finding (no attacker input).

---

## What was audited

VulnHunter is an LLM-driven security-scanning / fix-automation toolchain (Python +
Bash). Three co-located, independently-invoked **CLI apps** — there is **no inbound
network listener** anywhere in scope:

1. **`vulnhunter-agent/`** — `--mode=scan <repo-url>` clones/scans arbitrary repos and
   files GitHub issues; `--mode=verify <issue-url>` reacts to GitHub issue threads.
   Highest attacker exposure (processes attacker-owned repos + attacker-authored issues).
2. **`harness/local_harness/`** — operator batch/benchmark runner that clones repos
   from URL lists / ground-truth JSON.
3. **`vulnhunter-fix/`** — fix-automation with security-sensitive Bash VCS scripts.

The attacker surface is the *data* each CLI ingests: contents/URLs of a cloned repo,
GitHub issue text the verify path fetches, and benchmark ground-truth JSON. Exploits
require an operator to run the tool against attacker-supplied input (a real but
non-network precondition that caps most severities).

---

## Summary of Findings

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| [VULN-001](poc/VULN-001_verify_cred_leak.md) | Verify-mode scan GitHub token leaked to attacker-controlled issue host (httpx Bearer + git-clone sinks) | CWE-918/522/441 | High | PASS (static) | Confirmed |
| [VULN-002](poc/VULN-002_shallow_clone_arg_injection.md) | git argument/transport injection in batch `shallow_clone` (no `--` guard, no scheme allowlist) | CWE-88/78 | High | PASS (static) | Confirmed |
| [VULN-003](poc/VULN-003_clone_at_commit_arg_injection.md) | git argument injection in benchmark `clone_at_commit` (4 call sites, no `--` guard) | CWE-88/78 | High | PASS (static) | Confirmed |
| [VULN-004](poc/VULN-004_clone_dir_path_traversal.md) | Path traversal via URL-derived clone dir name → clone/`rmtree` outside base | CWE-22 | Medium | PASS (static) | Confirmed |
| [VULN-005](poc/VULN-005_unauth_markers_verdict.md) | Unauthenticated issue markers select which report the verify verdict trusts | CWE-345/639 | Medium | PASS (static) | Confirmed |
| [VULN-006](poc/VULN-006_owner_repo_gh_injection.md) | URL-derived `OWNER_REPO` unvalidated into `gh` argv / API path | CWE-88 | Medium | PASS (static) | Confirmed |
| [VULN-007](poc/VULN-007_base_branch_git_injection.md) | Unguarded `BASE_BRANCH` git option injection in `setup_worktree.sh` | CWE-88 | Medium | PASS (static) | Confirmed |
| [VULN-008](poc/VULN-008_repo_hint_ssrf.md) | `repo_hint` clone allowlist trusts attacker issue host (tokenless SSRF) | CWE-918 | Low | PASS (static) | Confirmed |
| [VULN-009](poc/VULN-009_forgeable_vulnfix_key.md) | Forgeable offline `vulnfix-key` dedup marker suppresses findings | CWE-290/345 | Low | PASS (static) | Confirmed |
| [VULN-010](poc/VULN-010_fork_target_unquoted.md) | Unquoted `$FORK_TARGET` word-splits into `gh` flags (operator input) | CWE-88 | Low | PASS (static) | Confirmed |
| [VULN-011](poc/VULN-011_clean_scan_markup_injection.md) | Clean-scan issue body renders `repo_slug`/`scan_id` unescaped (markup injection) | CWE-79 | Low | PASS (static) | Confirmed |

Root-cause grouping (see sweep table): **RC-1** git argv injection in Python (VULN-002/003/004),
**RC-2** unvalidated input into `gh`/`git` in shell (VULN-006/007/010), **RC-3** host gate
seeded from attacker issue host (VULN-001/008), **RC-4** forgeable/unauthenticated markers
(VULN-005/009), **RC-5** unsanitized field into issue markup (VULN-011).

---

## Findings Detail

### VULN-001 — Verify-mode scan token leaked to attacker-controlled issue host
| Field | Value |
|---|---|
| **Title** | Verify-mode scan GitHub token forwarded to unvalidated issue-URL host |
| **Input** | #2/#10 — attacker issue URL (`--mode=verify <issue-url>`), host component |
| **CWE** | CWE-918 (SSRF) / CWE-522 (insufficiently protected credentials) / CWE-441 (confused deputy) |
| **Severity** | High |
| **Location** | vulnhunter-agent/agent/_github.py:24-32 (`api_base`); _github_verify.py:246 + `_request_with_retry` callers (httpx Bearer sink); agent/clone.py:98-119 (git-clone token sink) |
| **Entry Point** | `agent --mode=verify <issue-url>` → `run_verify` (verify.py:188-197) |
| **Data Flow** | attacker issue URL → `parse_issue_url`/`issue_host` → `api_base(host)` (no allowlist vs `config.github.host`) → `make_client` attaches `Bearer <scan_token>` to attacker host; and → `inject_token(expected_host=attacker_host, allowed_path_prefixes=None)` → token-bearing clone URL to attacker host |
| **PoC** | [poc/VULN-001_verify_cred_leak.md](poc/VULN-001_verify_cred_leak.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001_verify_cred_leak.py](exploit_tests/test_vuln_001_verify_cred_leak.py) — PASS (static): PAT reaches attacker host at both sinks |
| **Fix** | Add a host allowlist gate in `run_verify` right after `host` is resolved (verify.py:194): reject any issue host not equal to / a subdomain of `config.github.host`. One gate protects both sinks; defense-in-depth in `_github.api_base`. Also closes VULN-008. |
| **Root Cause** | RC-3 (host gate seeded from attacker issue host) |
| **Status** | Confirmed |

### VULN-002 — git argument/transport injection in batch `shallow_clone`
| Field | Value |
|---|---|
| **Title** | Missing `--` separator / scheme allowlist on batch clone → git option & transport injection (RCE) |
| **Input** | #25 — `REPO_LIST.txt` URL list |
| **CWE** | CWE-88 (argument injection) / CWE-78 (OS command injection via transport helper) |
| **Severity** | High |
| **Location** | harness/local_harness/clone.py:136-138 |
| **Entry Point** | `batch/run.py` cmd_scan → `shallow_clone` |
| **Data Flow** | REPO_LIST URL → `["git","clone","--depth","1",url,target_dir]` with no `--` separator and no scheme allowlist; `url=--upload-pack=…` (option injection) or `ext::sh -c …` (transport-helper RCE) |
| **PoC** | [poc/VULN-002_shallow_clone_arg_injection.md](poc/VULN-002_shallow_clone_arg_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002_shallow_clone_arg_injection.py](exploit_tests/test_vuln_002_shallow_clone_arg_injection.py) — PASS (static): payload reaches git unseparated |
| **Fix** | Validate URL scheme (`https://`) + host allowlist in `batch/run.py:52-55`; insert `"--"` before the URL operand at clone.py:136; set `env={"GIT_ALLOW_PROTOCOL": "https"}` on `subprocess.run`. |
| **Root Cause** | RC-1 (git argv/transport injection in Python subprocess) |
| **Status** | Confirmed |

### VULN-003 — git argument injection in benchmark `clone_at_commit`
| Field | Value |
|---|---|
| **Title** | Four unseparated git call sites accept option-injectable commit/URL from benchmark JSON |
| **Input** | #24 — benchmark ground-truth `source_code` → repo_url/commit_hash |
| **CWE** | CWE-88 / CWE-78 |
| **Severity** | High |
| **Location** | harness/local_harness/clone.py:70, 75, 96, 104 |
| **Entry Point** | `benchmark/run.py` phase_clone → `clone_at_commit` |
| **Data Flow** | GT JSON `source_code` → `parse_source_url` → `git remote add origin <repo_url>` / `git fetch --depth=1 origin <commit_hash>` / `git checkout <commit_hash>` / `git clone <repo_url> <target>` — none use `--`; leading-dash operand → option injection |
| **PoC** | [poc/VULN-003_clone_at_commit_arg_injection.md](poc/VULN-003_clone_at_commit_arg_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003_clone_at_commit_arg_injection.py](exploit_tests/test_vuln_003_clone_at_commit_arg_injection.py) — PASS (static): commit_hash is option-injectable |
| **Fix** | Validate `commit_hash` as `^[0-9a-f]{7,40}$` and `repo_url` scheme/host before use; add `--` before every operand at all four sites. |
| **Root Cause** | RC-1 |
| **Status** | Confirmed |

### VULN-004 — Path traversal via URL-derived clone directory name
| Field | Value |
|---|---|
| **Title** | URL-derived clone dir name flows into `os.path.join` + `shutil.rmtree` without containment |
| **Input** | #26 — repo name derived from URL (last path segment) |
| **CWE** | CWE-22 (path traversal) |
| **Severity** | Medium |
| **Location** | harness/local_harness/batch/run.py:27-32,54; clone.py:23-25; rmtree sites clone.py:57,91,130 |
| **Entry Point** | `batch/run.py` / `benchmark/run.py` |
| **Data Flow** | URL → `name = url.rstrip("/").split("/")[-1]` (no `..`/separator strip) → `os.path.join(BASE, name)` → clone target + `shutil.rmtree` outside base |
| **PoC** | [poc/VULN-004_clone_dir_path_traversal.md](poc/VULN-004_clone_dir_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004_clone_dir_path_traversal.py](exploit_tests/test_vuln_004_clone_dir_path_traversal.py) — PASS (static): dir resolves outside base |
| **Fix** | Sanitize the dir token (`[A-Za-z0-9._-]`, strip `/`,`\`,`..`) and assert `realpath(target).startswith(realpath(base)+sep)` before any clone/`rmtree` (shared `_contained` helper). |
| **Root Cause** | RC-1 (URL-derived path) |
| **Status** | Confirmed |

### VULN-005 — Unauthenticated issue markers select the trusted report
| Field | Value |
|---|---|
| **Title** | `results-dir` / companion markers steer the verify verdict with no authenticity binding |
| **Input** | #13/#17 — reconstructed issue-body markers → staged report tree |
| **CWE** | CWE-345 (insufficient authenticity) / CWE-639 (authorization bypass via user-controlled key) |
| **Severity** | Medium |
| **Location** | vulnhunter-agent/agent/verify.py:322-328; verify_resolve.py:201-233 (`stage_report`) |
| **Entry Point** | `agent --mode=verify` |
| **Data Flow** | attacker issue body → `extract_markers` (shape-validated only) → `stage_report` downloads/ trusts the attacker-chosen `results_dir` → verdict computed against attacker report |
| **PoC** | [poc/VULN-005_unauth_markers_verdict.md](poc/VULN-005_unauth_markers_verdict.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005_unauth_markers_verdict.py](exploit_tests/test_vuln_005_unauth_markers_verdict.py) — PASS (static): attacker report accepted, no binding |
| **Fix** | Independently derive the expected `(owner, repo, scan_id)` from the verify invocation and require the marker to match before download; follow-on: signed markers for cryptographic authenticity. |
| **Root Cause** | RC-4 (unauthenticated markers) |
| **Trust Model** | Advisory verdict corruption + cross-report read within the operator's own reports repo (uses `reports_token` to operator host, no credential leak); requires attacker to author/edit the issue. |
| **Status** | Confirmed |

### VULN-006 — URL-derived `OWNER_REPO` unvalidated into `gh`
| Field | Value |
|---|---|
| **Title** | `sed`-derived `OWNER_REPO` reaches `gh` argv / API path without well-formedness check |
| **Input** | #35 — URL→owner/repo via `sed`/`basename` |
| **CWE** | CWE-88 |
| **Severity** | Medium |
| **Location** | vulnhunter-fix/scripts/clone_repo.sh:27,44; check_repo_access.sh:11,15 |
| **Entry Point** | `clone_repo.sh`, `check_repo_access.sh` |
| **Data Flow** | repo URL → `sed` (leaves value unchanged when no `github.com`) → `gh repo fork ${OWNER_REPO}` / `gh api repos/${OWNER_REPO}` → leading-dash option injection or `../../orgs/x` API-path traversal |
| **PoC** | [poc/VULN-006_owner_repo_gh_injection.md](poc/VULN-006_owner_repo_gh_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006_owner_repo_gh_injection.sh](exploit_tests/test_vuln_006_owner_repo_gh_injection.sh) — PASS (static): OWNER_REPO survives to gh sink |
| **Fix** | Validate `OWNER_REPO` against `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`, hard-fail on mismatch, pass after `--`. |
| **Root Cause** | RC-2 (unvalidated input → `gh`/`git` argv in shell) |
| **Status** | Confirmed |

### VULN-007 — Unguarded `BASE_BRANCH` git option injection
| Field | Value |
|---|---|
| **Title** | `BASE_BRANCH` ($3) reaches `git fetch`/`git worktree add` with no ref/dash guard |
| **Input** | #38 — `setup_worktree.sh $3` BASE_BRANCH (A-derived) |
| **CWE** | CWE-88 |
| **Severity** | Medium |
| **Location** | vulnhunter-fix/scripts/setup_worktree.sh:107,109 |
| **Entry Point** | `setup_worktree.sh` |
| **Data Flow** | target-repo default branch → `BASE_BRANCH` (only KEY/SLUG are guarded) → `git fetch … "$BASE_BRANCH"` / `git worktree add … "$BASE_BRANCH"` → leading-dash single-argv option injection |
| **PoC** | [poc/VULN-007_base_branch_git_injection.md](poc/VULN-007_base_branch_git_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007_base_branch_git_injection.sh](exploit_tests/test_vuln_007_base_branch_git_injection.sh) — PASS (static): BASE_BRANCH unvalidated to git |
| **Fix** | Validate `BASE_BRANCH` as a git ref (reject leading dash; `^[A-Za-z0-9._/-]+$` and/or `git check-ref-format --branch`), mirroring the KEY/SLUG guards; pass after `--`. |
| **Root Cause** | RC-2 |
| **Status** | Confirmed |

### VULN-008 — `repo_hint` clone allowlist trusts attacker issue host
| Field | Value |
|---|---|
| **Title** | Cross-repo clone allowlist seeded with the attacker-derived issue host (tokenless SSRF) |
| **Input** | #16 — LLM-extracted `repo_hint` |
| **CWE** | CWE-918 |
| **Severity** | Low |
| **Location** | vulnhunter-agent/agent/verify.py:909 |
| **Entry Point** | `agent --mode=verify` pre-flight `resolve_repo_hint` |
| **Data Flow** | attacker issue host → `allowed_hosts=(host, *config.verify.allowed_clone_hosts)` → clone to attacker host (token correctly withheld by path-prefix scope → blind SSRF) |
| **PoC** | [poc/VULN-008_repo_hint_ssrf.md](poc/VULN-008_repo_hint_ssrf.md) |
| **Exploit Test** | [exploit_tests/test_vuln_008_repo_hint_ssrf.py](exploit_tests/test_vuln_008_repo_hint_ssrf.py) — PASS (static): attacker host resolves for clone |
| **Fix** | Stop seeding `allowed_hosts` with the attacker-derived host; restrict to `config.github.host` + operator `allowed_clone_hosts`. The VULN-001 entry-point host pin also closes this. |
| **Root Cause** | RC-3 |
| **Trust Model** | Blind SSRF only (no credential leak; token withheld by path-prefix gate). |
| **Status** | Confirmed |

### VULN-009 — Forgeable offline `vulnfix-key` dedup marker
| Field | Value |
|---|---|
| **Title** | Keyless SHA-256 dedup key is offline-forgeable → suppresses legitimate findings |
| **Input** | #8/#19 — LLM finding fields + open-issue dedup markers |
| **CWE** | CWE-290 (authentication bypass by spoofing) / CWE-345 |
| **Severity** | Low |
| **Location** | vulnhunter-agent/agent/issues_extract.py:115-121 (`_compute_vulnfix_key`); `fetch_open_issues_with_label`/`dedup()` (no author gate) |
| **Entry Point** | `agent --mode=scan` issue posting (`dedup()` in `post_issues`) |
| **Data Flow** | `sha256(location\|cwe\|root_cause)[:16]` (no HMAC, offline-computable) → dedup fetch filters by label only (no author filter) → attacker pre-posts a matching key to suppress a real finding |
| **PoC** | [poc/VULN-009_forgeable_vulnfix_key.md](poc/VULN-009_forgeable_vulnfix_key.md) |
| **Exploit Test** | [exploit_tests/test_vuln_009_forgeable_vulnfix_key.py](exploit_tests/test_vuln_009_forgeable_vulnfix_key.py) — PASS (static): key is keyless/forgeable |
| **Fix** | Replace keyless SHA-256 with HMAC over a server-held secret (or sign the marker) AND filter the dedup fetch by trusted bot author. Apply across all four `compute_vulnfix_key` copies (see sweep RC-4). |
| **Root Cause** | RC-4 |
| **Trust Model** | Finding-suppression (process integrity); applying the dedup label needs repo triage/write → low-privilege insider precondition. |
| **Status** | Confirmed |

### VULN-010 — Unquoted `$FORK_TARGET` word-splits into `gh` flags
| Field | Value |
|---|---|
| **Title** | Unquoted `$FORK_TARGET` expansion allows `FORK_ORG` to inject extra `gh` flags |
| **Input** | #34 — `--fork-org` / operator config.json (trust O) |
| **CWE** | CWE-88 |
| **Severity** | Low |
| **Location** | vulnhunter-fix/scripts/clone_repo.sh:38-44 |
| **Entry Point** | `clone_repo.sh` |
| **Data Flow** | `FORK_TARGET="--org $FORK_ORG"` expanded unquoted at `gh repo fork … $FORK_TARGET` → word-split injects `gh` flags |
| **PoC** | [poc/VULN-010_fork_target_unquoted.md](poc/VULN-010_fork_target_unquoted.md) |
| **Exploit Test** | [exploit_tests/test_vuln_010_fork_target_unquoted.sh](exploit_tests/test_vuln_010_fork_target_unquoted.sh) — PASS (static): unquoted expansion word-splits |
| **Fix** | Build the org flag as a quoted array (`fork_args=(--org "$FORK_ORG")` → `"${fork_args[@]}"`) and validate `FORK_ORG` (`^[A-Za-z0-9._-]+$`). |
| **Root Cause** | RC-2 |
| **Trust Model** | `FORK_ORG` is operator input (trust O), not attacker-controlled — arg-injection *hardening*. |
| **Status** | Confirmed |

### VULN-011 — Clean-scan issue body renders fields unescaped
| Field | Value |
|---|---|
| **Title** | No-findings issue template omits the sanitizer applied on the findings path (markup injection asymmetry) |
| **Input** | #4 — repo slug / scan_id derived from the cloned repo path |
| **CWE** | CWE-79 |
| **Severity** | Low |
| **Location** | vulnhunter-agent/agent/issues_render.py:242-256 (`_render_clean_scan`) |
| **Entry Point** | `agent --mode=scan` no-findings issue post |
| **Data Flow** | attacker repo slug/scan_id → `_render_clean_scan` substitutes `SCAN_ID`/`REPO_SLUG`/`COMMIT_SHA`/etc verbatim (finding path routes every field through `_sanitize_for_issue_body`; clean path does not) → injected markdown rendered inert-but-misleading |
| **PoC** | [poc/VULN-011_clean_scan_markup_injection.md](poc/VULN-011_clean_scan_markup_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_011_clean_scan_markup_injection.py](exploit_tests/test_vuln_011_clean_scan_markup_injection.py) — PASS (static): markup rendered unescaped |
| **Fix** | Route every attacker-influenceable clean-scan field through `_sanitize_for_issue_body`, mirroring `render_body`. |
| **Root Cause** | RC-5 |
| **Trust Model** | GitHub strips active script; impact is spoofed markup/links, not stored XSS. |
| **Status** | Confirmed |

---

## Code Quality / Defense in Depth

These did not pass the vulnerability gates (no confirmed attacker-reachable data flow) but
should still be fixed.

### CF-1 — `config.py` SyntaxError (build-breaking)
| Field | Value |
|---|---|
| **Location** | vulnhunter-agent/agent/config.py:783 (unclosed `tuple(` opened at :775) |
| **Pattern** | `token_path_prefixes` tuple-comprehension missing a closing `)` — module fails to import (`SyntaxError`). |
| **Downgrade reason** | Fails Gate 2a (no attacker-controlled input). The path-prefix scoping code is *unreachable* because the module won't load, not *bypassed*. |
| **Risk if conditions change** | App 1 (`vulnhunter-agent`) cannot run at all until fixed; the security findings above are latent behind this break. |
| **Recommendation** | Fix immediately — it is both an availability bug and a prerequisite for the token path-prefix scoping (a security control) to function. |

### CF-2 — Pattern-based credential redaction gap
| Field | Value |
|---|---|
| **Location** | vulnhunter-agent/agent/_url.py:28-48 (`redact`) |
| **Pattern** | Redaction enumerates known token prefixes only; a secret in an unrecognized format would pass through to logs/audit. |
| **Downgrade reason** | No confirmed live data flow where an unpatterned secret reaches a log string today (self-noted residual). |
| **Risk if conditions change** | A new credential format or a log statement added upstream of `redact` would leak (CWE-532). |
| **Recommendation** | Prefer allowlist-of-safe-fields over denylist-of-prefixes, or redact by entropy/length heuristics. |

### CF-3 — Fork collaborator default role `write`
| Field | Value |
|---|---|
| **Location** | vulnhunter-fix/scripts/clone_repo.sh (collaborators.json handling, :61-91) |
| **Pattern** | Default collaborator role is `write` where a narrower role may suffice. |
| **Downgrade reason** | Fails Gate 2a — `collaborators.json` is operator-authored config in `SKILL_DIR` (trust O); no attacker write path; fork is private. |
| **Risk if conditions change** | If the config file ever became attacker-writable, `write` would over-grant. |
| **Recommendation** | Default to least privilege (`read`/`triage`) and require explicit opt-in for `write`. |

### CF-4 — `check-committed-test-naming.py --base` lacks leading-dash guard
| Field | Value |
|---|---|
| **Location** | vulnhunter-fix/scripts/check-committed-test-naming.py:55-60,125-131 |
| **Pattern** | `--base` value flows to a git ref with no leading-dash guard (contrast the guarded `check-scope.py`/`worktree-reset.py`). |
| **Downgrade reason** | Not carried to a confirmed finding — this is a CI/gate-only script whose `--base` is CI-supplied (A-derived, not a first-class attacker entry point). |
| **Risk if conditions change** | If `--base` were ever fed an attacker-influenced ref, it becomes the same class as VULN-007. |
| **Recommendation** | Add the leading-dash / ref-shape guard for consistency with its siblings. |

---

## Sweep Verification (Phase 3d)

Every confirmed root cause was grep-swept across the whole codebase. **No new candidate
instances** were found beyond the 11 confirmed findings.

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Remaining |
|---|---|---|---|---|---|
| RC-1 git argv injection (no `--`, no scheme allowlist) | `["git", …clone/fetch/checkout` in `*.py` | 6 prod call-sites (2 files) | 0 new (3 = VULN-002/003/004) | 3 (agent/clone.py `--`+SHA regex) | 0 |
| RC-2 unvalidated input → `gh`/`git` argv in shell | `gh (repo\|api\|fork)…`, `git …"$VAR"` in `*.sh` | 3 scripts | 0 new (all = VULN-006/007/010) | 0 | 0 |
| RC-3 host gate from attacker issue host | `api_base(`, `inject_token(`, `allowed_hosts` in `*.py` | 12 call-sites | 0 new (2 = VULN-001/008) | 10 (use `config.github.host`) | 0 |
| RC-4 forgeable vulnfix-key / unauth markers | `hashlib.sha256(…)[:16]`, `vulnfix-key`, results-dir marker | 4 key impls + marker path | 0 new (VULN-005/009 cover it) | 0 | 0 |
| RC-5 unsanitized field → issue-body markup | `body.replace("{"+key`, `_sanitize_for_issue_body` in `*.py` | 2 render loops | 0 new (1 = VULN-011) | 1 (`render_body` sanitizes) | 0 |

> **Sweep note (VULN-009 fix scope)**: the `vulnfix-key` computation is reimplemented
> identically in **4 files** — `agent/issues_extract.py:115`, `vulnhunter-fix/scripts/issue_intake.py:183`,
> `scripts/parse_results.py:34`, `vulnhunter_fix/delivery.py:332`. These are the same
> root cause (cross-module equality is enforced by design), not independent findings —
> but the VULN-009 fix (HMAC + trusted-author dedup filter) must be applied to **all four**
> copies to fully close the class.

---

## Resolved Input Inventory (completeness artifact)

All ~50 enumerated inputs and their final disposition. CANDIDATE = became a confirmed
finding; SAFE = reaches no in-scope sink / effectively sanitized; DESIGN-INTENT = trusted
operator input or intended behavior.

### App 1 — `vulnhunter-agent`
| # | Input | Disposition | Note |
|---|---|---|---|
| 1 | repo URL (`--mode=scan`) | DESIGN-INTENT | operator arg; agent/clone.py hardened (`--`, `_reject_option_like`) |
| 2 | issue URLs (`--mode=verify`) | **CANDIDATE** | VULN-001 (host drives token sinks) |
| 3 | CLI flags | DESIGN-INTENT | operator |
| 4 | clone URL→dirname / repo slug | **CANDIDATE** | VULN-011 (slug rendered unescaped); clone-dir path itself MITIGATED |
| 5 | cloned README → Haiku prompt | SAFE | LLM prompt content; no code sink |
| 6 | poc/exploit_tests filenames | SAFE | enum only |
| 7 | results-dir discovery in clone | SAFE | glob match, no sink |
| 8 | LLM finding fields | **CANDIDATE** | VULN-009 (feeds vulnfix-key) |
| 9 | clone git metadata | SAFE | read-only context |
| 10 | issue URL → host/owner/number | **CANDIDATE** | VULN-001 |
| 11 | issue body/title/state | SAFE | parsed → markers (VULN-005 covers marker path) |
| 12 | GraphQL edits → body reconstruct | SAFE | text reconstruction |
| 13 | body markers (results-dir) | **CANDIDATE** | VULN-005 |
| 14 | issue comments | SAFE | narrative/LLM prompt |
| 15 | issue events | SAFE | actor/commit metadata |
| 16 | LLM `repo_hint` → clone | **CANDIDATE** | VULN-008 |
| 17 | published report tree (marker-selected) | **CANDIDATE** | VULN-005 (companion) |
| 18 | repo custom properties | SAFE | semi-trusted org data |
| 19 | open issues for dedup | **CANDIDATE** | VULN-009 (no author filter) |
| 20 | config + env (`VULNHUNT_*`) | DESIGN-INTENT | operator config/allowlists |
| 21 | broker token files | SAFE | local trusted files |
| 22 | `--commit` SHA | SAFE | hex-validated |

### App 2 — `harness/local_harness`
| # | Input | Disposition | Note |
|---|---|---|---|
| 23 | benchmark ground-truth JSON | **CANDIDATE** | VULN-003 (source_code leg) |
| 24 | GT `source_code` → url/commit/dir | **CANDIDATE** | VULN-003 |
| 25 | `REPO_LIST.txt` URL list | **CANDIDATE** | VULN-002 |
| 26 | repo name derived from URL | **CANDIDATE** | VULN-004 |
| 27 | cloned repo working tree | DESIGN-INTENT | scanner executes repo code by design |
| 28 | scan log JSONL | SAFE | derived output, no sink |
| 29 | results README → judge LLM | SAFE | LLM prompt (verbatim), no code sink |
| 30 | judge/analyze LLM stdout JSON | SAFE | parsed data |
| 31 | state.json / finding_history.json | SAFE | local files |
| 32 | CLI args (`--state-file`, `--upload-dir`) | DESIGN-INTENT | operator paths |

### App 3 — `vulnhunter-fix`
| # | Input | Disposition | Note |
|---|---|---|---|
| 33 | `clone_repo.sh $1` repo URL | SAFE | re-wrapped as https literal (VULN-006 is the `sed`-derived `OWNER_REPO`) |
| 34 | fork flags / target dir | **CANDIDATE** | VULN-010 (`FORK_ORG` unquoted) |
| 35 | URL→owner/repo (`sed`/`basename`) | **CANDIDATE** | VULN-006 |
| 36 | collaborators.json role | DESIGN-INTENT | operator config (CF-3 hardening nit) |
| 37 | env (`VULNFIX_*`, `GRAPHIFY_PARALLEL`) | DESIGN-INTENT | operator |
| 38 | `setup_worktree.sh $3` BASE_BRANCH | **CANDIDATE** | VULN-007 |
| 39 | `detect_mode.sh` ORIGIN/OWNER_REPO | SAFE | mode dispatch, no unvalidated argv |
| 40 | `build_graph.py` CLI paths | DESIGN-INTENT | operator paths |
| 41 | findings JSON location/sink_symbol | SAFE | `re.escape` + argv-list grep (no shell) |
| 42 | source-repo file contents | SAFE | read-only walk/hash/AST/grep |
| 43 | VulnHunter README + poc dirs | SAFE | parsed content, no sink |
| 44 | GitHub issue markers (fix app) | SAFE | same class as #13; VULN-009 key reimpl noted in sweep |
| 45 | `sweep-root-causes.py` sink_symbol/file_path | SAFE | `re.escape` |
| 46 | `run-gates.py` CLI | SAFE | A-derived, no reachable sink |
| 47 | validator JSON | SAFE | schema-validated |
| 48 | `check-committed-test-naming.py --base` | SAFE | CI-supplied; hardening nit (CF-4) |
| 49 | `worktree-reset.py` CLI | SAFE | branch-baseline dash-guarded |
| 50 | `config.json` (host/org/prefix) | DESIGN-INTENT | operator config |

**Dispositions**: 13 CANDIDATE (→ 11 confirmed findings) · 26 SAFE · 11 DESIGN-INTENT.

---

## Not Found / Excluded (checked, clean)

- **SQL injection** — no database layer in scope.
- **Web XSS / CSRF / session-IDOR / mass assignment / JWT bypass** — no inbound HTTP
  server, no route table, no session/cookie/token-auth surface anywhere (grep for
  flask/fastapi/django hits tests + reference data only). §9 Universal Auth Gap = N/A.
- **`eval`/`exec`/`pickle`/`yaml.load`/`shell=True`** — grep-clean across all production Python.
- **Prototype pollution / integer overflow / crypto-primitive misuse** — no such sinks; the
  only crypto note is the keyless dedup hash (VULN-009) and a TLS-verification env
  (`NODE_TLS_REJECT_UNAUTHORIZED=""` in the bundled-Node subprocess), which scopes to the
  vendored CLI and did not confirm an attacker-reachable first-party flow.
- **Concurrency / race (CWE-367)** — parallel graph build (`GRAPHIFY_PARALLEL`) mutates no
  shared state a dependent op relies on.

---

## Artifacts

| Artifact | Path |
|---|---|
| This report | `README.md` |
| Scan metadata | `scan_metadata.md` |
| Phase 1 recon | `phase1_output.md` |
| Partition data | `partitions/sg-1_data.md` … `sg-5_data.md` |
| Phase 2 trace results | `results/sg-{1..5}_{inj,nav,log}_results.md`, `results/sink_driven_results.md` |
| Phase 2b verification | `phase2b_output.md` |
| Phase 3 reproduce/test/fix | `phase3_output.md` |
| Phase 3d sweep | `phase3d_output.md` |
| PoCs (11) | `poc/VULN-001…011_*.md` |
| Exploit tests (11) | `exploit_tests/test_vuln_001…011_*` |

**Exploit tests were written but not executed** (read-only scan, no Bash). Each PASS is a
static data-flow trace, not a runtime result. To validate at runtime, first fix CF-1
(`config.py:783`) so App 1 imports, install dependencies, and run the tests against a
throwaway clone.
