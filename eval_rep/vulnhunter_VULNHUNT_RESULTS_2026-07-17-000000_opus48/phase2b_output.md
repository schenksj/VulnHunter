# Phase 2b — Adversarial Verification

Target: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY). Three co-located tools:
App 1 `vulnhunter-agent/agent/` (scan + verify), App 2 `harness/local_harness/`
(batch/benchmark harness), App 3 `vulnhunter-fix/` (fix scripts + graph/gates).

## Global threat-model framing

All three apps are **operator/CI-run CLI tools**. There is **no inbound network
listener, no HTTP route table, no session/token/cookie auth surface, and no
per-principal resource model** anywhere in scope (grep for flask/fastapi/handlers
hits only tests + reference data). Consequently the classic NAV web classes (CSRF,
HTTP-route IDOR, request-body mass assignment, session/JWT bypass) have no entry
point and were correctly dispositioned NO-MATCH by every partition. The real
attacker surface is: (a) content/URL of a repo the tool clones+scans, (b) GitHub
issue text the verify path fetches, (c) benchmark ground-truth JSON. Exploits
require the operator to run the tool against attacker-supplied input — a real but
non-network precondition that caps most severities.

## §9 Universal Auth Gap rollup — N/A

Zero in-scope handlers in the web sense (no HTTP handler layer, no principal-scoped
endpoints in any of the three apps). §9 does not fire; no `VULN-PLATFORM-AUTHN/AUTHZ`.

## Candidate Manifest (18 candidate entries across 16 result files)

| # | Origin | ID | CWE | Sev (claimed) |
|---|--------|----|-----|-----|
| 1 | sg-1_inj | VULN-S1 | 79 | Low |
| 2 | sg-1_nav | VULN-001 | 290/345 | Medium |
| 3 | sg-2_inj | VULN-SG2-INJ-001 | 918/522 | High+ |
| 4 | sg-2_log | VULN-001 | 522 | High+ |
| 5 | sg-2_log | VULN-002 | 522 | High+ |
| 6 | sg-2_nav | VULN-101 | 441/522 | High+ |
| 7 | sg-2_nav | VULN-102 | 345/639 | High |
| 8 | sg-2_nav | VULN-103 | 918 | Low |
| 9 | sg-3_inj | VULN-001 | 88/78 | High+ |
| 10 | sg-3_inj | VULN-002 | 88/78 | High+ |
| 11 | sg-3_inj | VULN-003 | 22 | Medium |
| 12 | sg-4_inj | VULN-401 | 88 | Medium |
| 13 | sg-4_inj | VULN-402 | 88 | Medium |
| 14 | sg-4_inj | VULN-403 | 88 | High |
| 15 | sink | CANDIDATE 1 | 441/522 | Low |
| 16 | sink | CANDIDATE 2 | 532 | Low |
| 17 | sink | CANDIDATE 3 | 269 | Informational |
| 18 | sink/CF-1 | config.py SyntaxError | — | availability |

Candidates #3, #4, #5, #6, #15 are **the same vulnerability** (verify-mode scan
token forwarded to unvalidated issue-URL host) reported by four agents against two
sinks. Per the Anti-merge rule these differ only in *sink* (httpx Bearer vs git
clone), not in attacker/entry-point/parameter, so they consolidate into one finding
with two sinks: **VULN-VERIFY-CRED-LEAK**.

## Verification Table

| Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | Call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| **VULN-VERIFY-CRED-LEAK** (#3/#4/#5/#6/#15, CWE-918/522/441) | Yes | Yes — `run_verify` on `--mode=verify` (`verify.py:188-197`); `api_base` (`_github.py:24-32`) applies **no** allowlist vs `config.github.host` — confirmed by fresh read | No — `make_client` attaches `Bearer scan_token` unconditionally; `inject_token` host-gate passes when URL host == attacker host (`_url.py:114`, `allowed_path_prefixes=None`) | **Reduced to High** (was High+): token exfiltration is severe, but requires operator to run verify against an attacker-authored issue URL on an attacker host (CLI precondition, not a network request) | httpx sink (`_github_verify.py:246` + all `_request_with_retry` callers) and git-clone sink (`clone.py:98-119`) both verified reachable, both leak | **CONFIRMED (2 sinks, 1 fix: host allowlist in `run_verify`)** |
| **sg-2_nav VULN-102** (#7, CWE-345/639) | Yes | Yes — `stage_report` at `verify.py:322-328` every run | No — markers carry no authenticity binding; regex validates *shape* not authorization; self-documented accepted risk (`verify_resolve.py:218-233`) | Reduced to **Medium**: advisory verdict corruption + cross-report read within operator's own reports repo; no credential leak (uses `reports_token` to operator host); requires attacker to author/edit the issue | Distinct parameter (results-dir marker) from cred-leak; not subsumed | **CONFIRMED (Medium)** |
| **sg-2_nav VULN-103 / sink note** (#8, CWE-918) | Yes | Yes — pre-flight `resolve_repo_hint` | Partial — `allowed_clone_hosts` seeded with attacker issue `host` (`verify.py:909`); token correctly withheld (path-prefix scope, empty→none) | **Low** correct — blind SSRF (git clone to attacker host), no credential leak | Token-attach path verified denied (`inject_token` path gate) | **CONFIRMED (Low)** — shares root cause (unvalidated host) with cred-leak |
| **sg-3_inj VULN-001** (#9, CWE-88/78) | Yes | Yes — `shallow_clone` (`clone.py:120-139`) from `batch/run.py` cmd_scan; entry point + sink confirmed by fresh read | No — `["git","clone","--depth","1",url,target_dir]`, **no `--` separator**, no scheme allowlist; `url=-u…`/`ext::sh -c` → option-injection / transport RCE | Reduced to **High** (was High+): RCE on operator host, but the harness by design executes cloned repo code (`scan.py` runs `claude` with Bash/Edit); still fires pre-scan and under `--readonly` | Sink `clone.py:137` confirmed; batch entry confirmed | **CONFIRMED (High)** |
| **sg-3_inj VULN-002** (#10, CWE-88/78) | Yes | Yes — `clone_at_commit` (`clone.py:60-117`) from `benchmark/run.py` phase_clone | No — `git remote add origin repo_url` (:70), `git fetch --depth=1 origin commit_hash` (:75), `git checkout commit_hash` (:104), `git clone repo_url target_dir` (:96) — all lack `--`; leading-dash operand → option injection | **High**: distinct entry point (benchmark GT JSON `source_code`) from #9 → separate row per Anti-merge | Four git call sites confirmed by fresh read | **CONFIRMED (High)** |
| **sg-3_inj VULN-003** (#11, CWE-22) | Yes | Yes — `repo_name_from_url`/`target_dir_name` → `os.path.join(BASE, name)` | No — `name = url.rstrip("/").split("/")[-1]`, no `..`/separator strip; drives clone + `shutil.rmtree` | **Medium** correct — arbitrary-path write/delete outside clone base | Both join sites (batch + benchmark) noted | **CONFIRMED (Medium)** |
| **sg-4_inj VULN-403** (#14, CWE-88) | Yes | Yes — `setup_worktree.sh:107,109` (fresh read confirms) | No — `BASE_BRANCH` ($3, target repo default-branch, A-der) unvalidated (only KEY/SLUG guarded); quoted but leading-dash single argv element → `git fetch`/`git worktree add` option injection | Reduced to **Medium**: colon-suffixed refspec (`$B:$B`) limits clean `--upload-pack` on fetch; `worktree add` operand injection bounded; operator/CI-run | Both git sites confirmed | **CONFIRMED (Medium)** |
| **sg-4_inj VULN-401** (#12, CWE-88) | Yes | Yes — `clone_repo.sh:44`, `check_repo_access.sh:11,15` | No — `sed` leaves REPO_URL unchanged when no `github.com` (→ `--help`, `../../orgs/x`); no `^[\w.-]+/[\w.-]+$` check; `gh api repos/${OWNER_REPO}` API-path traversal, leading-dash `gh` option injection | **Medium** correct — operator's `gh` token, bounded to gh subcommands/endpoints | `gh repo fork`, `gh api` sites confirmed | **CONFIRMED (Medium)** |
| **sg-4_inj VULN-402** (#13, CWE-88) | Yes | Yes — `clone_repo.sh:44` | No — `FORK_TARGET="--org $FORK_ORG"` expanded **unquoted** (:40,44) → word-split injects `gh` flags | Reduced to **Low**: `FORK_ORG` from `--fork-org` flag / operator config.json (trust O), not attacker-controlled | Confirmed | **CONFIRMED (Low)** — operator-input arg-injection hardening |
| **sg-1_nav VULN-001** (#2, CWE-290/345) | Yes | Yes — `dedup()` unconditional in `post_issues` (`issues.py:920`) | No — `vulnfix_key` = bare SHA-256 prefix over `location\|cwe\|root_cause`, **no HMAC** (`issues_extract.py:115-121`), offline-computable; `fetch_open_issues_with_label` filters by label only, **no author filter** | **Medium→Low**: impact is finding *suppression* (process-integrity); applying `dedup_label` needs repo triage/write → low-priv insider precondition | `_key_pass` consumer + fetch author-filter absence confirmed in prose; label-write gate limits actor | **CONFIRMED (Low)** |
| **sg-1_inj VULN-S1** (#1, CWE-79) | Yes | Yes — `_render_clean_scan` on no-findings path (`issues.py:645`) | No — clean-scan path omits `_sanitize_for_issue_body` used on finding path (asymmetry); only REPORT_URL slot encoded | **Low** correct — GitHub strips active script; impact = spoofed markup/links; input bounded by cloneable repo path charset | Clean-scan render path confirmed | **CONFIRMED (Low)** |
| sink **CANDIDATE 2** (#16, CWE-532) | Gate 2a partial | Yes | Redaction present but pattern-enumerated; **no confirmed path** where an unpatterned secret reaches a log string today (agent's own words) | N/A | No live sink identified | **FALSE POSITIVE** — defense-in-depth gap, not a confirmed vuln. No attacker-reachable data flow cited (`_url.py:45-47` self-notes residual). Route to Code Quality. |
| sink **CANDIDATE 3** (#17, CWE-269) | Gate 2a fails | Yes | `collaborators.json` is operator-authored config in `SKILL_DIR` (trust O); fork is private; **no attacker write path** to the file in-scope | N/A | No attacker-reachable write to config | **FALSE POSITIVE** — no attacker-controlled input (Gate 2a fail). `role` default `write` is an operator hardening nit → Code Quality. |
| **CF-1 config.py SyntaxError** (#18) | Gate 2a fails | Module fails to import — `py_compile` confirms `SyntaxError` at `config.py:783` (unclosed `tuple(` at 775) | N/A — no attacker input; the whole module is non-functional so the scoping code is *unreachable*, not *bypassed* | N/A | N/A | **FALSE POSITIVE (as security finding)** — availability/functional break, no attacker-controlled input (fails Gate 2a). Route to **Code Quality** (build-breaking bug, should be fixed regardless). |

## Surviving CONFIRMED findings (→ Phase 3)

1. **VULN-VERIFY-CRED-LEAK** — High — CWE-918/522/441. Verify-mode scan GitHub
   token sent to unvalidated issue-URL host (2 sinks: httpx Bearer + git clone).
   Fix: allowlist `host` against `config.github.host` in `run_verify`.
2. **sg-3 VULN-001** — High — CWE-88/78. git-clone argument/transport injection
   (batch `shallow_clone`, no `--` guard / scheme allowlist).
3. **sg-3 VULN-002** — High — CWE-88/78. git argument injection (benchmark
   `clone_at_commit`, 4 call sites, no `--` guard).
4. **sg-3 VULN-003** — Medium — CWE-22. Path traversal via URL-derived clone dir
   name into `os.path.join` → clone/`rmtree` outside base.
5. **sg-2 VULN-102** — Medium — CWE-345/639. Unauthenticated issue markers select
   which scan report the verify verdict trusts.
6. **sg-4 VULN-401** — Medium — CWE-88. URL-derived `OWNER_REPO` unvalidated into
   `gh` argv / API path.
7. **sg-1 VULN-001** — Low — CWE-290/345. Forgeable offline `vulnfix-key` dedup
   marker suppresses legitimate findings (low-priv insider).
8. **sg-2 VULN-103** — Low — CWE-918. `repo_hint` clone allowlist trusts attacker
   issue host (tokenless SSRF).
9. **sg-4 VULN-403** — Medium — CWE-88. Unguarded `BASE_BRANCH` git option injection.
10. **sg-4 VULN-402** — Low — CWE-88. Unquoted `$FORK_TARGET` gh arg injection (operator input).
11. **sg-1 VULN-S1** — Low — CWE-79. Clean-scan issue body renders repo_slug/scan_id unescaped.

## Dropped (FALSE POSITIVE / Code Quality)

- sink CANDIDATE 2 (CWE-532 redact gap) — no confirmed live data flow.
- sink CANDIDATE 3 (fork collaborator `write` default) — operator config, Gate 2a fail.
- CF-1 (`config.py:783` SyntaxError) — availability/build bug, Gate 2a fail;
  fix strongly recommended as Code Quality (module currently won't import).
