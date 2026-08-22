# SG-3 NAV Trace Results

Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution).
Partition: vulnhunter-fix/scripts/*.py + vulnhunter_fix/{delivery,graph/*}.py — local CLI
toolchain, no app-layer auth (per partition threat model).

## Summary

No NAV-class candidates. The partition is a single-principal (operator) local CLI
toolchain: there is no authentication boundary, no per-caller resource ownership
concept, no outbound identity/security-signal headers, and no request-body DTOs with
role-restricted fields. All semi-trusted (#20) flows terminate in JSON rendering,
schema validation, string comparison, or sanitized (regex-constrained / re.escape'd /
argv-list) sinks that belong to the INJ class group.

## Per-Input Dispositions

### Input #19 — CLI argv (`args.*`, operator/skill trust)
**Disposition: NO-MATCH (NAV)** — with DESIGN-INTENT note.
Argv feeds git/gh subprocess argv lists (worktree-reset.py:107/117, check-scope.py:56,
check-committed-test-naming.py:55, clone_repo.sh:44-108, check_repo_access.sh:15) and
path construction. These are INJ-class sinks (CWE-78/88), not NAV. Ref/flag hygiene is
present: worktree-reset.py:55-57 `_looks_like_sha_or_ref` rejects leading `-`;
check-scope.py:23-25 `_looks_like_ref` same for branch/base; setup_worktree.sh:32
pins KEY to `^[0-9a-f]{16}$` and sanitizes SLUG to `[a-z0-9-]`. Operator-misuse-only
residuals are DESIGN-INTENT per partition threat model.

### Input #20 — findings/results JSON (`payload`, LLM-produced, semi-trusted)
**Disposition: NO-MATCH (NAV)** — Request Body Gate (CWE-915) and Resource ID Gate
(CWE-639) executed and satisfied as no-match:

- **Request Body Gate**: findings/result/sidecar JSON are pipeline artifacts, not HTTP
  DTOs; there is no second principal whose role could be exceeded by an unfiltered
  field. Fields are copied into sidecar JSON (build_graph.py:92-103, 174), stdout JSON
  (cluster_score.py:166, sweep-root-causes.py:358), or compared as strings. No
  role/permission/status field is consumed for an authorization decision anywhere in
  scope. No mass-assignment sink exists.
- **Resource ID Gate**: the only IDs are VULN-NNN identifiers and operator's-own
  issue/PR numbers. They select artifacts inside the operator's own workspace/GitHub
  repo, accessed with the operator's own credentials — single-principal scope, so
  there is no cross-principal ownership check to be missing. VULN-NNN is additionally
  shape-constrained (`VULN_ID_RE`, build_graph.py:39/67-70; `^VULN-\d{3}$`,
  validate_findings_draft.py:50) before it becomes a filename.
- **Confused deputy**: the only credentialed outbound calls in scope
  (clone_repo.sh:44-96, check_repo_access.sh:15) take targets from operator argv /
  operator config, never from findings JSON. No #20-derived value reaches an outbound
  credentialed call in the in-scope files (gh pr/issue creation lives in prompts/,
  outside this partition's file scope).
- **Identity spoofing / security-signal spoofing**: no identity field is extracted
  from findings JSON for attribution, and no outbound header is set anywhere in scope.
- Traced #20 flows that terminate in INJ-class sinks (flagged below as CROSS-CLASS)
  were checked for sanitization: build_graph.py:67-70 constrains vuln_id before
  filename use (build_graph.py:173-174); sweep-root-causes.py:176-177 →
  fallback.py:119 applies `re.escape` and argv-list grep; validate-*.py apply
  jsonschema only.

### Input #21 — collaborators.json / config.json (`data`, operator)
**Disposition: DESIGN-INTENT.**
collaborators.json `username`/`role` → clone_repo.sh:80-86 `gh api
repos/{fork}/collaborators/{user} -f permission={role}` grants operator-chosen users
operator-chosen roles on the operator's own freshly-created private fork. There is no
principal boundary to cross: the operator is authorizing access to their own
resource, which is the script's designed purpose (Gate 0). config.json values
(fork_org, branch prefix, etc.) similarly parameterize the operator's own run.
Partition threat model: "pure operator-misuse is DESIGN-INTENT."

## CROSS-CLASS flags (for the INJ agent; sanitization status noted)

- CROSS-CLASS (#20, vulnhunter-fix/scripts/run-gates.py:293, suspected class: INJ) —
  result.json fields (`files_modified`, `test_file`, `completeness_tier`, `status`,
  `sweep_ran`; run-gates.py:60-91) are interpolated into gate-script argv and executed
  via subprocess. argv is a list (no shell); downstream check-scope.py only
  string-compares files_modified/test_file, and branch/base refs are flag-validated
  (check-scope.py:39-44). INJ agent should confirm argparse `nargs="*"` handling of
  `-`-prefixed values (CWE-88 surface).
- CROSS-CLASS (#20, vulnhunter-fix/scripts/sweep-root-causes.py:177 →
  vulnhunter_fix/graph/fallback.py:119-129, suspected class: INJ) — finding-derived
  `sink`/`file_path` reaches a grep pattern; `re.escape` applied at fallback.py:119
  and argv is a list. Recorded here for completeness; appears sanitized.
- CROSS-CLASS (#20, vulnhunter-fix/scripts/build_graph.py:173-174, suspected class:
  INJ/CWE-22) — vuln_id → sidecar filename; constrained to `VULN-\d+` uppercase at
  build_graph.py:67-70. Appears sanitized.

## Absent-input analysis (mandatory)

Security-relevant presence gates checked for fail-open behavior:

- run-gates.py:267 — `--result` loads with `strict=True`; missing/corrupt result
  halts the run (rc=2) rather than defaulting tier/status. **Fails closed.**
- check-scope.py:30-38 — empty `--files-modified` is a hard error (rc=1), preventing
  a vacuous scope pass. **Fails closed.**
- validate-verification.py:155-157, 271-281 — a 'yes' caller-coverage cell with no
  sidecar available is an error; column-7 check runs unconditionally (not gated on
  `--sidecars-dir`). **Fails closed.**
- run-gates.py:108-110 (Gate 5 anti-merge) — the gate no-ops when the sidecar lacks
  an `anti_merge` block. Deliberate, documented design (single-finding PRs have no
  grouping decision; REQUIRED_GATES at run-gates.py:208-215 intentionally omits
  gate5). Not a CVB: anti-merge is a PR-grouping review-economy check, not an
  authentication/authorization/session/CSRF/rate-limit block, and the block's
  presence is produced by the skill's own plan phase, not by any findings-JSON field
  value (partition Gate 3 baseline). **Not a candidate.**
- check-body-completeness.py:111-116 — conditional sections keyed off result.json
  tier/status (#20). A fabricated FULL tier skips the Residual-Risk requirement, but
  tier↔residual consistency is independently enforced at render time
  (delivery.py:107-124) and by result-schema cross-field rule R-2
  (validate-result.py against references/result-schema.json), and tier is
  cross-checked by the deterministic classifier (compute-completeness-tier.py,
  conservative-first, LLM_REVIEW default). **Defense-in-depth intact; not a CVB.**

## Authorization helper coverage audit (mandatory)

No authorization helpers exist in this partition (grep for
`Can*|Has*Permission|check*Access|require*Role|authorize*` over in-scope files: no
matches). All CLI entry points are invoked directly by the same principal (the
operator); there are no sibling handlers with inconsistent auth invocation.
Nothing to flag (CWE-306/862 not applicable to a single-principal local toolchain).

## Multi-auth branch enumeration

Not applicable — no authentication exists in the partition (local CLIs, no tokens,
no sessions, no identity assertions).
