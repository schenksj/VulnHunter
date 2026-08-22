# SG-4 NAV Trace Results (partition SG-4 — fix-scripts / VCS)

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment, parameter
pollution.

**Context finding:** vulnhunter-fix is an operator/CI-run CLI toolchain (shell +
python). No HTTP server, request handlers, sessions, cookies, or request bodies
exist (grep for flask/fastapi/handlers hits only tests + references). Therefore
web-shaped NAV classes (CSRF, request-body mass assignment, session/JWT, IDOR via
HTTP path/query) have **no attack surface** here. NAV-relevant surface reduces to
auth-gating shell logic and config-driven role assignment. The partition threat
model itself points at INJ-class sinks (argv injection, git ref injection), which
are CROSS-CLASS for this agent.

## Per-Input Dispositions

### #33 — REPO_URL (clone_repo.sh:8)
- **NO-MATCH (NAV)**. Operator/attacker-supplied repo URL selects which repo to
  fork/clone — the tool's designed purpose (Gate 0). No identity/auth/authz sink.
- **CROSS-CLASS (input #33, clone_repo.sh:44, suspected class: INJ)** — REPO_URL →
  OWNER_REPO → unquoted expansion in `gh repo fork "$OWNER_REPO" ... $FORK_TARGET`
  (argument injection).

### #34 — FORK_ORG / FORK_PREFIX / TARGET_DIR (clone_repo.sh:20-21, O)
- **NO-MATCH (NAV)**. Operator flags; no auth boundary.
- **CROSS-CLASS (input #34, clone_repo.sh:40,44, suspected class: INJ)** —
  `FORK_TARGET="--org $FORK_ORG"` then unquoted `$FORK_TARGET` in `gh repo fork`
  (option/argument injection).

### #35 — OWNER_REPO / REPO_NAME (clone_repo.sh:27-28; check_repo_access.sh:11, A-der)
- **NO-MATCH (NAV)**. URL-derived resource selector; no ownership/authz boundary
  in-repo (the caller's own `gh` token bounds access).
- **CROSS-CLASS (input #35, clone_repo.sh:44,96,108 / check_repo_access.sh:15,
  suspected class: INJ)** — no post-parse well-formedness validation after `sed`;
  flows into gh/git argv and URL construction.

### #36 — collaborators.json username / role (clone_repo.sh:61-91) — PRIORITY
- **DESIGN-INTENT**. `role` → `gh api repos/{fork_full}/collaborators/{user} -X PUT
  -f permission={role}` is the file's explicit purpose: assign operator-chosen
  collaborators to the newly-created private fork. Source is a static config in
  `SKILL_DIR` (skill install dir, NOT the untrusted target repo — line 15/61), so it
  is operator-controlled, not attacker-controlled request input. Not a request body;
  Request Body Gate (CWE-915) N/A — no cross-endpoint/lower-trust caller. `user`/`role`
  passed via subprocess argv list (no shell). NAV: no trust boundary crossed.
  Note: `role` has no allowlist validation, but with a trusted source that is not a
  NAV vuln. (If a future change sourced collaborators.json from the cloned target
  repo, revisit as privilege-escalation.)

### #37 — env VULNFIX_GH_HOST / VULNFIX_SKILL_DIR / VULNFIX_SKILL_REEXEC / GRAPHIFY_PARALLEL (O)
- **NO-MATCH (NAV)**. Operator-controlled env; no auth/identity sink. VULNFIX_GH_HOST
  → GH_HOST is a config selector (Gate 0). Any command-context concern is INJ, not NAV.

### #38 — setup_worktree.sh KEY / SLUG / BASE_BRANCH (O / A-der)
- **NO-MATCH (NAV)**. KEY validated `^[0-9a-f]{16}$` (line 32); SLUG sanitized
  (line 46). No auth/authz decision. BASE_BRANCH is unvalidated but its sink is git,
  not an auth boundary.
- **CROSS-CLASS (input #38, setup_worktree.sh:107,109, suspected class: INJ)** —
  BASE_BRANCH lacks a leading-dash guard; flows into `git fetch origin
  "$BASE_BRANCH:$BASE_BRANCH"` and `git worktree add -b "$BRANCH" "$WT_PATH"
  "$BASE_BRANCH"` (git ref / argument injection).

### #39 — detect_mode.sh TARGET_REPO / RESULTS_PATH + git remote get-url (O / A)
- **SAFE**. Inputs only select a mode string printed to stdout (in_place/fork/
  ambiguous/none). Genuine-conflict case fails to `mode=ambiguous` exit 2 (fail-safe,
  requires disambiguation). No authorization decision, no identity assertion, no sink.

### #50 — config.json host / org / prefix (O)
- **NO-MATCH (NAV)**. Operator config defaults (host, fork_org, fork_prefix,
  behavior flags). Config-key selection is design intent (Gate 0); no auth boundary.

## Auth-Helper / CVB / Absent-Input Audit
- **check_repo_access.sh**: authz check on gh push permission. Fails **closed** —
  gh api error → exit 1 (line 15-18); `HAS_PUSH != "True"` → exit 1 (line 25-27).
  Absent/omitted permission ⇒ deny. No CVB.
- No presence-gated security blocks that fail open across the partition.
- delivery.py: pure string rendering / honesty guards; no auth/identity sink.

## Summary
No NAV-class CANDIDATE findings. collaborators.json role assignment (#36) is
DESIGN-INTENT (trusted operator config, argv-safe). The partition's real defects
(unquoted `$FORK_TARGET`/`$OWNER_REPO`, unguarded BASE_BRANCH) are INJ-class and
handed off as CROSS-CLASS(INJ) for the SG INJ agent.
