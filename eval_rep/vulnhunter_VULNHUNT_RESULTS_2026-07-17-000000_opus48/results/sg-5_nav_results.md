# SG-5 NAV Trace Results (App 3: vulnhunter-fix — fix-graph / gates)

Partition class group: CSRF, IDOR, auth bypass, conditional validation bypass,
identity spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution.

**Summary:** This partition is a CLI-invoked, operator/CI-run graph builder + gate
orchestrator for the vulnhunter-fix tool. There is **no HTTP request surface, no
session/token authentication, no per-principal authorization boundary, and no web
request body deserialization** anywhere in the assigned files. The MANDATORY NAV
input gates (Request Body Gate / CWE-915, Resource ID Gate / CWE-639) are therefore
non-applicable: inputs are CLI args, local files, and self-authored GitHub issue
markers — not authorization-scoped resource IDs or web DTOs. No NAV-class CANDIDATE.
The one real security defect in this partition (git-ref/argument injection via
`--base`) belongs to the INJ class and is flagged CROSS-CLASS below.

---

## Per-Input Dispositions

### #40 — build_graph.py CLI `--repo-root`/`--work-dir`/`--findings`
**SAFE / NO-MATCH (NAV).** Operator/CI-supplied CLI paths (build_graph.py:108-121).
`.resolve()` + `is_dir()` check only; no authorization boundary, no per-principal
scoping. Not an IDOR/resource-ID selector (single-tenant local FS operation, caller
IS the subject). Path handling (traversal into `--work-dir`) is an INJ/traversal
concern, not NAV. → CROSS-CLASS(NAV→INJ) note: none of the path joins use
attacker-shaped separators reaching a NAV sink.

### #41 — Findings JSON (location/id/files/root_cause/proposed_fix)
**SAFE / NO-MATCH (NAV).** Request Body Gate evaluated: this is a local findings
file consumed to emit graph sidecars (build_graph.py:145-181), NOT a web request
body crossing a trust boundary into a persistence/authorization model. No sensitive
role/status/financial fields under mass-assignment risk; the only field copied to a
filesystem name is `id`, regex-constrained to `VULN-\d+` (build_graph.py:39,67-70)
— no traversal, no field injection into an authz decision. CWE-915 N/A.

### #42 — Source-repo file contents (walk/hash/AST/grep)
**NO-MATCH (NAV).** File-content ingestion feeding graph build + `grep_callers_of`
(build.py, fallback.py). Any risk here is command/regex injection into the grep
sink → INJ class, not NAV. No auth/identity flow.
**CROSS-CLASS (input #42, vulnhunter_fix/graph/fallback.py grep_callers_of, suspected class: INJ)**
if the sink symbol / caller pattern reaches a shell grep without argv-list + re.escape.

### #43 — VulnHunter README.md + poc/exploit_tests dirs
**NO-MATCH (NAV).** Parsed for content (parse_results.py:129-329). No authorization
decision, no identity/security-signal header derived from this content.

### #44 — GitHub issue markers + GraphQL edits (issue_intake.py)
**DESIGN-INTENT / SAFE (NAV), with observation.** Closest input to a NAV concern
(identity/tamper). Evaluated as Security-Signal / Identity Spoofing (CWE-290):
- `extract_markers` (issue_intake.py:56-83) pulls `vulnfix-key` (16-hex, regex
  `[0-9a-f]{16}`), `finding-id` (`VULN-\d{3}`), `results-dir` (`[^\s<>]+`). These
  are integrity/idempotency markers on the tool's OWN issues, not credentials or
  auth-scope selectors. No trust decision grants cross-principal access from them;
  `enforce_homogeneity` only asserts single-(owner,repo,results_dir) consistency.
- `reconstruct_original` (issue_intake.py:93-123) — tampered-body recovery — is
  **dead code** (docstring: "Currently unused — the v1 in-place flow trusts current
  bodies and skips edited ones"). Gate 1: no production caller. Not a finding.
- Observation (non-NAV, informational): the v1 flow trusting current (possibly
  edited) issue bodies is a data-integrity design choice, not an app-code auth
  bypass — the operator runs the tool against issues it authored; no cross-principal
  privilege is obtained.

### #45 — sweep-root-causes.py CLI repo/results/graph/triage + sink_symbol/file_path
**NO-MATCH (NAV).** CLI-driven root-cause sweep; `sink_symbol`/`file_path` feed
graph/grep queries. Injection surface = INJ.
**CROSS-CLASS (input #45, scripts/sweep-root-causes.py:249-355 sink→grep, suspected class: INJ)**
— verify `re.escape` + argv-list grep (no shell) per threat-model priority.

### #46 — run-gates.py CLI (pr-body/issue-body/result/branch/repo-root)
**SAFE (NAV).** Gate orchestrator. Fail-closed verified:
- `--result` load is `strict=True` → missing/corrupt halts (rc 2), does not default
  to weakest tier/status (run-gates.py:266-271).
- REQUIRED_GATES emptiness guard fails closed on routing drift, preventing a
  vacuous `all()` pass over an empty set (run-gates.py:300-311).
- `all_pass = all(rc==0)` — any gate non-zero fails the run (313-315).
No auth bypass / no conditional-validation-bypass in the orchestrator itself.
Absent-input analysis: omitting `--issue-body`/`--sidecar` only reduces optional
scope (best-effort {}), it does not skip a security-critical check that would
otherwise deny — these are content-quality gates, not authN/authZ/session/CSRF/
rate-limit gates, so the CVB pattern (shared §Absent-input) does not apply.

### #47 — Validator JSON (validate-*.py; validate_pr_body.py:98-107)
**SAFE / NO-MATCH (NAV).** Content/shape validators over attacker-derived bodies:
- `validate_pr_body.py` — regex-extracts `Closes #N` and compares to an expected
  set; `--expected-issues` parsed digit-only (`_parse_issue_list`). Bypassing this
  affects issue auto-close bookkeeping, not an authorization boundary.
- `check-severity-mask.py` (gate1) — normalizes zero-width/confusables then blocks
  the "critical" stem outside a safe-list. This is an output-convention/masking gate.
  Evaluated as Security-Signal Spoofing (CWE-290): a bypass ("critical" leaks into a
  PR body) does not grant the attacker access, escalate privilege, or spoof an
  identity/trust header consumed downstream for an authz/risk decision. Best-effort
  normalization is acknowledged in-source; no NAV trust boundary is crossed. NO-MATCH.
CVB check: these gates fail closed (non-zero exit on violation); no presence-gated
security check is skipped when an input is absent.

### #48 — check-committed-test-naming.py `--base` (no leading-dash guard)
**CROSS-CLASS (input #48, scripts/check-committed-test-naming.py:80,117
`git rev-parse/diff <cand>`, suspected class: INJ).** `--base` (default "main",
A-der, ultimately the target repo's default branch via run-gates `--default-branch`)
flows unguarded into `git rev-parse --verify --quiet <cand>` and
`git diff ... <ref>...HEAD` as a trailing positional. A value beginning with `-`
(or a crafted ref) is argument injection into git — an INJ-class sink, matching the
partition threat-model priority. Not NAV.
NAV note (SAFE, not a NAV finding): the HEAD-only fallback when no base resolves
(:100-111) degrades the scaffold-leak scan and can PASS while missing scaffolds in
earlier commits. This is a gate-integrity/quality degradation, not a
security-critical (authN/authZ/session/CSRF/rate-limit) conditional-validation
bypass, and it warns loudly on stderr — outside NAV CVB scope.

### #49 — worktree-reset.py CLI (worktree/branch-baseline/repo-work-root)
**CROSS-CLASS (input #49, scripts/worktree-reset.py:144-149 → git subprocess,
suspected class: INJ).** CLI branch/path args feeding git worktree/reset operations;
argument-injection surface belongs to INJ. No NAV auth/identity/authz boundary.

---

## NAV Post-Trace Audit: Authorization Helper Coverage
Not applicable. No controller/module with sibling handlers performs any
authentication/authorization call; there is no HTTP handler layer in this partition.
No CWE-306/862 structural-absence gap to flag (no security-scoped endpoints exist —
all entry points are local CLI tools where the caller IS the operator/subject).

## Absent-Input (CVB) Sweep — result
No security-critical block (auth, authz, session, CSRF, rate-limiting) is gated on
the presence of any assigned input. Optional inputs (`--issue-body`, `--sidecar`,
`--findings`) only widen/narrow best-effort processing scope; required inputs
(`--result`, `--repo-root`, `--branch`, `--pr-body`) fail closed. No CVB candidate.

## Final NAV Tally
- CANDIDATE (NAV): 0
- SAFE / NO-MATCH (NAV): #40, #41, #42, #43, #44, #45, #46, #47
- DESIGN-INTENT (NAV): #44 (markers/reconstruct — dead code + intended integrity marker)
- CROSS-CLASS → INJ: #42 (grep), #45 (grep), #48 (git ref/arg injection — priority), #49 (git args)
