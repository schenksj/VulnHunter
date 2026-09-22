# SG-6b NAV Trace Results — vulnhunter-fix gates/graph/delivery

Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution).
Mode: READ-ONLY, SEQUENTIAL-FALLBACK (file-by-file). Threat model: all-NONE (local CLI tooling, no inbound
listener, no sessions/cookies, no multi-principal resources). CSRF / IDOR / session classes have no sinks
in this partition (no HTTP server, no DB, no per-user resource IDs).

## Files traversed (all 32 in scope)

run-gates.py, check-scope.py, check-committed-test-naming.py, check-severity-mask.py,
check-body-completeness.py, check-idempotency.py, anti-merge-check.py, validate-finding.py,
validate-fix-plan.py, validate-result.py, validate-triage.py, validate-verification.py, pr-body-check.py,
validate_pr_body.py, build_graph.py, sweep-root-causes.py, cluster_score.py, compute-completeness-tier.py,
crypto-trust-chain-checkers.py, language-detect.py, heading-sync-lint.py, prompt-lint.py,
safe-phrase-sync-lint.py, worker-preamble-sync-lint.py, parse-tier-judgment.py, worktree-reset.py,
_skill_bootstrap.py, vulnhunter_fix/delivery.py, graph/{build,query,fallback,schema,config}.py.

## Dispositions

| Input | Disposition | Detail |
|---|---|---|
| #62 result.json `files_modified` / `test_file` | **CANDIDATE** | run-gates.py:85-91 -> check-scope.py:64-69 — Gate 3 scope allow-list is self-attested by the gated worker (VULN-NAV-6b-001) |
| #62 result.json `completeness_tier`/`status`/`sweep_ran` | SAFE (NAV) | run-gates.py:60-62 select Gate 2 required-section set; body-shape/honesty gate, not an authz decision. Worker self-attests weakest tier, but schema R-1/R-2 + delivery.py:107-124 cross-field guard; no privilege/identity consequence |
| #62 sidecar `anti_merge` (optional `--sidecar`) | SAFE (NAV) | run-gates.py:108-110 absent -> Gate 5 no-op. Absent-input fails open but gate is PR-grouping efficiency (REQ-GAT-006), not a security check; Gate 5 deliberately excluded from REQUIRED_GATES:208-215 |
| #62 `--sidecars-dir` absent (Gate 6) | SAFE | validate-verification.py:162-164,284-286 — any `yes` column-7 cell without sidecar fails closed |
| #62 `--default-branch` absent (Gate 7) | SAFE (NAV) | check-committed-test-naming.py:87-111 falls back to HEAD-only scan with warning; gate enforces test naming convention, not authz |
| #62 `--result` missing | SAFE | run-gates.py:266-271 strict load, fails closed (rc 2) |
| #62 PR body verification-table citations `(file:line)` | CROSS-CLASS (INJ) | validate-verification.py:49,98-106 — `worktree / file` with no containment; `(../../../etc/hosts:3)` probes host file existence/line count (existence oracle, pass/fail only). Suspected path traversal, low impact |
| #62 PR/issue bodies (Gate 1 severity mask, Gate 2, Gate 4, validate_pr_body) | NO-MATCH | regex/structure checks over text; no auth/identity sink |
| #62 findings JSON -> build_graph.py sidecars | SAFE | build_graph.py:39,66-70 vuln_id constrained to `VULN-\d+` before path join at :173 |
| #62 idempotency key `location|cwe|root_cause` (delivery.py:329-342) | SAFE (Gate 3) | `|`-join is ambiguous (e.g. loc=`a|`,root=`c` == loc=`a`,root=`|c`) -> dedup-identity collision, but only LLM-derived text controls it; an attacker who can steer those fields can already suppress the finding at scan time — no new capability. Noted for LOG/integrity review |
| #62 result `callers_routed_through_fix`, `discrimination_evidence` (compute-completeness-tier.py:137-165) | SAFE (NAV) | self-attested honesty signals; Gate 6 cross-checks routed set vs graph callers (validate-verification.py:210-217) |
| #63 target repo files -> graph build/cache | CROSS-CLASS (LOG) | graph/build.py:84-96 accepts cached graph.json if content_hash+schema_version match; hash is deterministic over repo sources (build.py:62-81), so in in-place mode (work-dir `<repo>/.vulnhunter-fix/`, build_graph.py:109-111) a repo-shipped `cache/graph.json` with forged `backend:"ast"`/edges spoofs sidecar `confidence:"high"` and `callers_of_sink`, steering Gate 6 coverage. Attacker = repo author (fixing own repo) -> no NAV privilege gain; integrity signal for LOG review |
| #63 language-detect.py / fallback.py grep | NO-MATCH | fallback.py:120-131 argv list, re.escape'd pattern; no NAV sink |
| #64 `--branch` / `--base-ref` (check-scope.py) | CROSS-CLASS (INJ) | check-scope.py:23-25 `_looks_like_ref` — `".." not in value.split("..",1)[0]` is always True (dead check); only leading `-` rejected. argv list, `--` terminator at :57; low. Not NAV |
| #64 `--repo-root` (check-committed-test-naming, worktree-reset) | NO-MATCH | git -C argv list; operator/LLM-supplied path; no authz sink |
| D5 GATE_ROUTING / REQUIRED_GATES | SAFE | static table (run-gates.py:162-192); required-gate zero-invocation fails closed (:300-311) |
| K37 git subprocess | NO-MATCH | INJ class; argv lists |
| K38 gate subprocess | NO-MATCH | sys.executable + static script paths |
| K39 grep | NO-MATCH | re.escape'd, argv list |
| K40 pytest (pr-body-check.py:61) | NO-MATCH | runs vulnhunter-fix's own suite with cwd=REPO_ROOT (tool repo), not target repo |
| K41 venv re-exec (_skill_bootstrap.py:76-78) | NO-MATCH | fixed bundled interpreter path; env guard VULNFIX_SKILL_REEXEC |

Absent-input analysis: performed for every optional gate input (`--issue-body`, `--sidecar`, `--sidecars-dir`,
`--default-branch`, `test_file`, `anti_merge`). Only fail-open cases (Gate 5, Gate 7 fallback) guard
non-security properties; security-relevant ones (Gate 6, `--result`, empty `files_modified` at
check-scope.py:30-38) fail closed.

Authorization-helper coverage audit: N/A — no request handlers / auth helpers in partition (CLI scripts).

## Candidates

#### [VULN-NAV-6b-001] Delivery scope gate trusts the fix worker's self-declared `files_modified` allow-list
- **Input**: #62 — result.json `files_modified[]` / `test_file` (LLM-derived; worker steered by untrusted repo content and GitHub issue content E4)
- **Class**: CWE-807 (Reliance on Untrusted Inputs in a Security Decision) / security-signal spoofing (self-attested authorization)
- **Severity**: Medium
- **Location**: vulnhunter-fix/scripts/run-gates.py:85-91; vulnhunter-fix/scripts/check-scope.py:64-69
- **Gate 0 (intended behavior?)**: No. Gate 3 is documented as "Any file outside that union fails the gate. Zero exceptions" (check-scope.py:2-6). Its purpose is to bound what a PR may touch; it is not designed to let the gated party define its own bound. The approved plan already carries `files_to_change` (references/fix_plan-schema.json:11,31) but is never consulted.
- **Gate 1 (reachable?)**: run-gates.py is the mandatory delivery gate (prompts/deliver.md:140,358,485; prompts/verify.md:531-540). `_build_gate3_invocations` is in GATE_ROUTING:172-175 and REQUIRED_GATES:211. Production path.
- **Gate 2a (attacker-controlled?)**: `files_modified` is written by the fix worker into `.work/<repo>/.vulnfix-manifests/group-NNN_result.json` (prompts/worker_agent_common.md:370,400) — the same agent that authors the diff, and that agent processes untrusted target-repo code and issue text (threat model E2/E3/E4).
- **Gate 2b (sanitization?)**: validate-result.py only checks JSON-schema shape (result-schema.json:137-141: array of non-empty strings). check-scope.py rejects only an empty list (:30-38). No comparison to `fix_plan.files_to_change`, no deny-list for sensitive paths (`.github/workflows/`, CI configs, build scripts, `CODEOWNERS`). Schema validation != authorization.
- **Gate 3 (new capability?)**: A prompt-injected worker (e.g., via a crafted GitHub issue body consumed at intake, whose author need not have write access) can add arbitrary files — e.g., a modified `.github/workflows/*.yml` — to the fix branch, list them in `files_modified`, and Gate 3 passes. The PR is then opened by the operator/bot identity (confused deputy) carrying the tool's "all gates passed" signal, presenting attacker-authored out-of-scope changes as a trusted security fix. The issue author lacked the ability to push branches/open PRs under that identity.
- **Entry Point**: `run-gates.py --result <result.json>` in Verify Step 8 / Deliver pre-gate
- **Data Flow**: worker writes result.json `files_modified` -> run-gates.py:267 `_load_json(result)` -> :85 `files = ctx.result.get("files_modified")` -> :87-90 `--files-modified *files --test-file test_file` -> check-scope.py:65-67 `allowed = set(files_modified) ∪ {test_file}` -> :69 `unexpected = diff_files - allowed` (empty) -> rc 0 -> run-gates.py:313 `pass: true` -> deliver.md `gh pr create`
- **Root Cause**: The scope gate's allow-list is supplied by the entity whose scope it is supposed to bound; the independently-approved plan (`files_to_change`) is not used.
- **Exploitability**: Requires successful prompt injection of the fix worker and a maintainer merging (human review is the remaining control) — Medium. Fix: derive `allowed` from `fix_plan.files_to_change` (+ plan-declared test file) and fail on any `files_modified` entry outside it; add a sensitive-path deny-list.
