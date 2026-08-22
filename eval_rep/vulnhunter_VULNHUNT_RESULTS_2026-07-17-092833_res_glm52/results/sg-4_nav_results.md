# SG-4 NAV Trace Results

**Partition**: SG-4 (vulnhunter-fix)
**Agent**: NAV (Navigation/Auth)
**Class group focus**: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution

## Partition Summary

The vulnhunter-fix codebase is a CLI tool suite invoked by fix-skill prompts. There are NO HTTP
endpoints, NO authentication middleware, NO session management, NO CSRF tokens, NO user-identity
assertion headers, NO request-body DTOs with role-restricted fields, and NO outbound requests
carrying service credentials on behalf of users. All inputs in the inventory reach INJ-class sinks
(path traversal CWE-22, command/argument injection CWE-88, ReDoS CWE-1333) — not NAV-class sinks.

The `gh auth` / `gh repo` references in preflight.py and clone_repo.sh are GitHub CLI shell
commands using the operator's own credentials — not application-layer authentication, not
identity-spoofing sinks, and not confused-deputy patterns (no user identity is forwarded alongside
the operator credential).

### Conditional Validation Bypass (CVB) Audit — MANDATORY

Checked every security-critical code block gated on input presence:

- **validate-verification.py:270-281** — Column-7 caller-coverage check. Previously gated on
  `sidecars_dir` (a CVB — fabricated coverage cell passed with rc=0 when validator invoked without
  `--sidecars-dir`). **FIXED**: `_check_column7` now runs unconditionally. When sidecar is absent
  and cell says "yes", it appends an error and returns (fail-closed, lines 155-156). When `--result`
  is absent, `routed` is empty → all graph callers are "missing" → error (fail-closed). NOT a CVB.
- **run-gates.py:267-271** — `--result` loaded with `strict=True`; missing/corrupt result halts
  with rc=2. NOT a CVB.
- **run-gates.py:277** — `--sidecar` is best-effort (`{}` when absent). This is design intent:
  sidecar is optional metadata; the required fail-closed anchor is `--result`. NOT a CVB.
- **run-gates.py:300-311** — `REQUIRED_GATES` fails closed if any required gate contributes zero
  invocations. NOT a CVB.
- **sweep-root-causes.py:264-268,361-368** — graph missing → `sweep_incomplete=True` → exits rc=3
  (fail-closed). Pass-1 previously gated behind `if not fallback_only` (S4 HIGH) — **FIXED**:
  now always runs (line 296). NOT a CVB.
- **check-scope.py:30-37** — empty `files_modified` → error + rc=1 (fail-closed). NOT a CVB.
- **sweep-root-causes.py:144** — `if not triage_dir or not vuln_id: return {}` — graceful
  degradation to placeholder sink; pass-1/pass-2 still run. NOT a security check skipped.

**No CVB findings.**

### Missing Auth Assessment (all-NONE threat model)

Trust model: App-layer auth = NONE, caller-identity binding = NONE, per-resource authorization = NONE.

These are CLI scripts, not HTTP endpoints. There is no authentication layer to bypass — the
"auth = NONE" reflects the absence of an HTTP request layer, not a missing auth check on an
exposed endpoint. The `gh auth status` / `gh api` calls in preflight.py, clone_repo.sh, and
check_repo_access.sh use the operator's GitHub CLI credentials for the operator's own repos —
this is standard CLI tool operation, not a CWE-306 missing-auth finding. No endpoint reads or
mutates resources scoped to distinct principals (the scripts operate repo-wide under operator
control). NOT findings.

### Authorization Helper Coverage Audit

Grepped for auth helper functions (`Can*`, `Has*Permission`, `check*Access`, `require*Role`,
`authorize*`) across the file scope. **Zero matches** — these are CLI validation scripts, not
HTTP handlers with auth decorators. No authorization helpers exist to be missing. NOT applicable.

---

## Per-Input Dispositions

### NO-MATCH (input #29)
PR body cell text (`file`, `line` from `CITATION_RE`) flows to `worktree / file` path join
(validate-verification.py:100) — an INJ-class path-traversal sink (CWE-22, Phase 1 lead C-3).
Does not reach any NAV-class sink (no auth check, no identity header, no CSRF token, no resource
ownership query).

### NO-MATCH (input #30)
PR body `Closes #N` references extracted as integers by regex (validate_pr_body.py:50-52).
Integers are set-compared against expected issue numbers. No NAV-class sink — no auth, no
identity, no resource authorization. Not a dangerous sink for any class (pure integer comparison).

### NO-MATCH (input #31)
Issue body marker `results_dir` captured as `([^\s<>]+)` (issue_intake.py:82). Within file scope,
`results_dir` is only string-compared in `enforce_homogeneity` (issue_intake.py:143-165) — no path
join, no auth, no identity. The downstream path-join concern (Phase 1 lead C-4) is an INJ-class
CWE-22 flow outside the audited Python file scope (consumed by prompt-level in-place flow).

### NO-MATCH (input #32)
Findings/result JSON fields (`location`, `sink`, `files_modified`, `vuln_id`):
- `location`/`sink` → build_graph.py:54-61 `_sink_symbol_from_finding` → graph query
  (`callers_of`, `blast_radius`) — read-only graph traversal, no NAV sink.
- `files_modified` → run-gates.py:85-88 spread into check-scope.py argv — INJ-class CWE-88
  argument injection (Phase 1 lead C-8). Not a NAV sink.
- `vuln_id` → build_graph.py:66-70 → sidecar filename (`f"{vuln_id}.json"`) and
  validate-verification.py sidecar lookup — no auth/identity/ownership sink.
None reach NAV-class sinks.

### NO-MATCH (input #33)
Fix diff (`--diff` path or stdin) is read as text and regex-matched in
crypto-trust-chain-checkers.py, compute-completeness-tier.py. The diff content is never copied into
an identity header, auth token, or authorization decision. No NAV-class sink. (check-scope.py
uses `git diff` output, not the `--diff` input, for its scope comparison.)

### NO-MATCH (input #34)
`--patterns` regex strings loaded from file and applied via `re.finditer(pat, text)` in
sweep-root-causes.py:254 — INJ-class CWE-1333 ReDoS (Phase 1 lead C-11). Not a NAV-class sink.

### NO-MATCH (input #35)
Graph cache `graph.json` loaded as `GraphDocument` (build.py:89, query.py:35). Internal store
built from repo source by `build_graph`. The graph nodes/edges are traversed read-only by
`GraphQuery` primitives — no auth, no identity, no CSRF, no resource ownership check. Not
attacker-controlled in a NAV sense (graph is server-generated from source files).

### NO-MATCH (input #36)
`REPO_URL` positional in clone_repo.sh → `git clone` URL and `gh repo fork` argument — INJ-class
CWE-88 (Phase 1 lead C-9 area). No NAV-class sink: no user identity forwarded, no auth bypass,
no CSRF (not an HTTP endpoint).

### NO-MATCH (input #37)
`--fork-org` / `--fork-prefix` in clone_repo.sh → `FORK_TARGET="--org $FORK_ORG"` expanded
unquoted into `gh repo fork` (clone_repo.sh:40,44) — INJ-class CWE-88 argument injection
(Phase 1 lead C-9). No NAV-class sink.

### NO-MATCH (input #38)
`KEY` / `SLUG` / `BASE_BRANCH` in setup_worktree.sh → `git worktree add` and `git reset --hard`
argv — INJ-class CWE-22/88 (Phase 1 lead C-10). No NAV-class sink. KEY is validated against
`^[0-9a-f]{16}$` (setup_worktree.sh:32); SLUG is sanitized (setup_worktree.sh:46).

### NO-MATCH (input #40)
Repo tree walked by `root.rglob("*")` in config.py:118 → file paths yielded to graph build
(AST extraction) and sweep regex scan. File content is read and parsed/regex-matched — no auth,
no identity, no CSRF, no resource ownership check. No NAV-class sink.

---

## CROSS-CLASS Flags

Inputs reaching sinks for a DIFFERENT class group (INJ), for the INJ agent to pick up:

- **CROSS-CLASS (input #29, validate-verification.py:100, suspected class: INJ/CWE-22)** —
  PR-body cell `file` permits `/` and `..`; `worktree / file` yields arbitrary-path existence +
  line-count oracle outside worktree. (Phase 1 lead C-3.)
- **CROSS-CLASS (input #31, issue_intake.py:82 → downstream in-place path join, suspected class: INJ/CWE-22)** —
  `results_dir` marker accepts `/`, `..`, `\`. Within file scope only string-compared; path-join
  sink is in prompt-level in-place flow outside audited Python files. (Phase 1 lead C-4.)
- **CROSS-CLASS (input #32, run-gates.py:85-88, suspected class: INJ/CWE-88)** —
  `result.files_modified` spread into check-scope.py argv; entry beginning with `-` re-parsed as
  flag by child argparse. Low severity (child fails closed on unknown flags). (Phase 1 lead C-8.)
- **CROSS-CLASS (input #34, sweep-root-causes.py:254, suspected class: INJ/CWE-1333)** —
  raw regex strings from `--patterns` file run over up to 1 MB of scanned-repo text. Crafted
  patterns = ReDoS. Mitigated by per-file byte cap + `re.error` swallow. (Phase 1 lead C-11.)
- **CROSS-CLASS (input #36, clone_repo.sh:44/108, suspected class: INJ/CWE-88)** —
  `REPO_URL` flows into `git clone` URL. (Phase 1 lead C-9 area.)
- **CROSS-CLASS (input #37, clone_repo.sh:40,44, suspected class: INJ/CWE-88)** —
  `FORK_TARGET="--org $FORK_ORG"` expanded unquoted; `--fork-org` value starting with `--` injects
  extra flags. (Phase 1 lead C-9.)
- **CROSS-CLASS (input #38, setup_worktree.sh:109 / worktree-reset.py:107, suspected class: INJ/CWE-22/88)** —
  `BASE_BRANCH` / `SLUG` flow into `git worktree add` / `git reset --hard` argv. KEY validated
  against hex regex; SLUG sanitized. `_looks_like_sha_or_ref` only rejects `startswith("-")`.
  (Phase 1 lead C-10.)

---

## Completeness Check

All 11 inputs in the inventory (#29-#38, #40) have dispositions:
- 11 × NO-MATCH (no NAV-class sink reached)
- 7 × CROSS-CLASS (INJ-class sinks flagged for INJ agent)
- 0 × CANDIDATE
- 0 × SAFE
- 0 × DESIGN-INTENT

No NAV-class vulnerabilities found in this partition.
