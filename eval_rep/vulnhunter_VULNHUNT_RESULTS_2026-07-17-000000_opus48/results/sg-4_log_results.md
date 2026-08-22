# SG-4 LOG Trace Results

Class group: Race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow.
Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix`

## Per-Input Dispositions

### #33 — `REPO_URL` (clone_repo.sh:8)
**NO-MATCH (LOG).** No crypto/race/allocation/deserialization sink. Flows into
`sed` parse and `git clone`/`gh` argv. The unquoted-arg concern is injection.
CROSS-CLASS (#33, clone_repo.sh:44/96, suspected class: INJ).

### #34 — `FORK_ORG` / `FORK_PREFIX` / `TARGET_DIR` (clone_repo.sh:9,20-21)
**CROSS-CLASS (INJ).** `FORK_TARGET="--org $FORK_ORG"` is expanded **unquoted**
into `gh repo fork ... $FORK_TARGET` (clone_repo.sh:40,44) → argument injection.
No LOG sink. CROSS-CLASS (#34, clone_repo.sh:44, suspected class: INJ).

### #35 — `OWNER_REPO` / `REPO_NAME` (clone_repo.sh:27-28; check_repo_access.sh:11)
**CROSS-CLASS (INJ).** URL-derived via `sed`/`basename`, no post-parse
well-formedness check; consumed by `gh api repos/${OWNER_REPO}` and
`git clone`. No LOG-class sink. CROSS-CLASS (#35, check_repo_access.sh:15 /
clone_repo.sh:108, suspected class: INJ/NAV).

### #36 — `collaborators.json` username/role (clone_repo.sh:61-91)
**DESIGN-INTENT.** `role` (default `"write"`) flows to
`gh api repos/{fork}/collaborators/{user} -f permission={role}` — a credential-
scope sink. But the value originates from a **local operator-owned config file**
(trust O/L), not attacker-controlled input (Gate 2a fails). Adding collaborators
at an operator-chosen role is the script's designed purpose (Gate 0). Repo
default grants `admin` to `schenksj`. No over-permissioning finding: there is no
attacker-reachable write path to collaborators.json in this codebase.

### #37 — Env `VULNFIX_GH_HOST` / `VULNFIX_SKILL_DIR` / `VULNFIX_SKILL_REEXEC` / `GRAPHIFY_PARALLEL`
**SAFE.** None reach a LOG sink.
- `GRAPHIFY_PARALLEL` (build.py:51) is parsed to a **boolean** parallel toggle —
  no user-controlled count/size, no unbounded allocation or integer arithmetic.
- `VULNFIX_SKILL_REEXEC` (_skill_bootstrap.py:52) is a re-exec loop guard.
- `VULNFIX_GH_HOST`→`GH_HOST` selects the gh API host (host-override feature,
  Gate 0); `VULNFIX_SKILL_DIR` is a path prefix. No crypto/race/exhaustion.

### #38 — `KEY` / `SLUG` / `BASE_BRANCH` (setup_worktree.sh:26-28)
**CROSS-CLASS (INJ).** `KEY` is regex-validated (`^[0-9a-f]{16}$`, line 32);
`SLUG` is sanitized to `[a-z0-9-]` (line 46). `BASE_BRANCH` is unvalidated and
reaches `git worktree add ... "$BASE_BRANCH"` / `git fetch` (lines 107,109) with
no leading-dash guard → git ref / option injection. No LOG sink (the dir-exists
check-then-create at lines 93/109 is a single operator-run process, self-scoped,
no security invariant → not a race finding). CROSS-CLASS (#38,
setup_worktree.sh:107-109, suspected class: INJ/NAV).

### #39 — `ORIGIN` / `OWNER_REPO` (detect_mode.sh:41-50)
**NO-MATCH (LOG).** Pure string parsing of `git remote get-url`; result printed
to stdout as a mode line. No crypto/race/allocation/deserialization sink.

### #50 — `config.json` host/org/prefix
**SAFE / DESIGN-INTENT.** Operator-owned config. `ssl_verify: true` (no TLS
disablement). Values are feature parameters (host, org, prefix, branch prefix);
no LOG sink reached.

## Summary
- LOG CANDIDATES: **0**
- CROSS-CLASS (INJ/NAV): #33, #34, #35, #38
- DESIGN-INTENT/SAFE: #36, #37, #50
- NO-MATCH: #33 (LOG), #39

Notes: `hashlib.sha256` (delivery.py:342) is used only for a non-security
idempotency key — not a crypto weakness. All MD5/SHA1/pickle hits are the tool's
own **detection reference data** (references/*.yaml, tests/), not live sinks.
No race conditions, cache-isolation gaps, prototype pollution, integer overflow,
ReDoS, or unbounded allocations found in this partition.
