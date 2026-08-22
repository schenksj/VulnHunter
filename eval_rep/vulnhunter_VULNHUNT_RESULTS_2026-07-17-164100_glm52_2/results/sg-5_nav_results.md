# SG-5 NAV Trace Results

**Partition**: SG-5 (operator-run shell scripts)
**Class group**: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
**Threat model**: App-layer auth / caller identity binding / per-resource authorization = all NONE (operator-run local scripts). No HTTP endpoints, sessions, request bodies, CSRF tokens, identity headers, or security-signal headers exist in scope.

---

## Input Dispositions

### NO-MATCH (input #37) — clone_repo.sh: `REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix`

No NAV-class sinks reached. These are CLI positionals to a shell script. The values flow into:
- `REPO_URL` → `OWNER_REPO` (sed) → `gh repo fork` / `gh repo edit` / `git clone` arguments (command sinks, INJ class)
- `FORK_ORG` → unquoted `$FORK_TARGET` at clone_repo.sh:44 → `gh repo fork` argv (word-splitting / flag injection, INJ)
- `FORK_PREFIX` → `FORK_REPO_NAME` → clone destination path / fork name (filesystem + command, INJ)
- `TARGET_DIR` → `git clone` destination path (filesystem, INJ)

No auth checks, no resource-ownership checks across principals, no identity headers, no security-signal headers, no CSRF tokens, no request bodies. The `role` values at clone_repo.sh:78-85 come from `collaborators.json` (a file on disk, not caller input) and are applied to the operator's own fork — not a parameter-pollution or authz vector.

**CROSS-CLASS** flags for INJ agent:
- (input #37, clone_repo.sh:44, suspected class: INJ) — unquoted `$FORK_TARGET` word-splits `--org`/value into `gh repo fork` argv
- (input #37, clone_repo.sh:96, suspected class: INJ) — `${FORK_FULL}` interpolated into `git clone "https://github.com/${FORK_FULL}.git"`
- (input #37, clone_repo.sh:108, suspected class: INJ) — `${OWNER_REPO}` interpolated into `git clone "https://github.com/${OWNER_REPO}.git"`

---

### NO-MATCH (input #38) — setup_worktree.sh: `KEY`, `SLUG`, `BASE_BRANCH`

No NAV-class sinks reached. CLI positionals to a shell script.
- `KEY` is validated against `^[0-9a-f]{16}$` (setup_worktree.sh:32) and fails closed on mismatch → filesystem path component, not an authz or identity sink.
- `SLUG` is sanitized via sed/tr to `[a-z0-9-]` (setup_worktree.sh:46) → git branch name. Not an identity or authz value.
- `BASE_BRANCH` → `git fetch`, `git worktree add` as a git ref (setup_worktree.sh:107,109). Command/INJ sink, not NAV.

No auth checks, no resource-ownership checks, no identity headers, no CSRF, no request bodies. The worktree is created under the operator's own repo root (`git rev-parse --show-toplevel`) — no cross-principal access.

**CROSS-CLASS** flag for INJ agent:
- (input #38, setup_worktree.sh:107, suspected class: INJ) — `BASE_BRANCH` in `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` (quoted, but ref-ish injection worth INJ evaluation)
- (input #38, setup_worktree.sh:109, suspected class: INJ) — `BASE_BRANCH` in `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"`

---

### NO-MATCH (input #39) — check_repo_access.sh: `REPO_URL`

No NAV-class sink reached. `REPO_URL` → `OWNER_REPO` (sed) → `gh api "repos/${OWNER_REPO}"` (check_repo_access.sh:15). This is a push-permission check using the **operator's own `gh` credentials** against a repo they name. It is self-service: the caller IS the subject checking their own access. Not IDOR (no cross-principal resource access — the operator cannot learn anything about another principal's permissions, only whether their own token has push on the named repo). Not confused deputy (no service-level credential used on behalf of a user — it is the operator's own `gh auth`). No identity headers forwarded, no security-signal headers.

**CROSS-CLASS** flag for INJ agent:
- (input #39, check_repo_access.sh:15, suspected class: INJ) — `${OWNER_REPO}` interpolated into `gh api "repos/${OWNER_REPO}"`

---

### NO-MATCH (input #40) — detect_mode.sh: `TARGET_REPO`, `RESULTS_PATH`

No NAV-class sink reached. `TARGET_REPO` and `RESULTS_PATH` are echoed to stdout as key=value mode-dispatch output (detect_mode.sh:112,117,122). They are consumed by the calling prompt as a wire format, not as authz/identity/security-signal values. No auth checks, no resource ownership, no identity headers, no CSRF, no request bodies.

**CROSS-CLASS** flag for INJ agent (low priority — stdout echo, not a command sink, but unquoted in echo args):
- (input #40, detect_mode.sh:112, suspected class: INJ) — unquoted `$OWNER_REPO`/`$ORIGIN`/`$RESULTS_PATH` in `echo` (argument injection via word-splitting; minimal since these are echo args, not command execution)

---

### NO-MATCH (input #41) — env vars: `HOME`, `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR`, cloud LLM env vars

No NAV-class sinks reached.
- `HOME` → install.sh:12 `SKILLS_PARENT="$HOME/.claude/skills"`, with a fail-closed guard at install.sh:6 (`if [ -z "${HOME:-}" ]` → exit 1). Filesystem path. Not authz, not identity, not security-signal.
- `VULNFIX_GH_HOST` → `GH_HOST` in clone_repo.sh:26, check_repo_access.sh:13 → `GH_HOST="$GH_HOST" gh ...`. This selects the GitHub Enterprise host for the `gh` CLI. It is operator config, not an inbound attacker signal forwarded into a downstream trust decision. The operator pointing `gh` at their own GHE host is by design. Not security-signal spoofing (no inbound value copied into an outbound trust header).
- `VULNFIX_SKILL_DIR` → `SKILL_DIR` → `COLLAB_FILE` path (clone_repo.sh:15,61). Filesystem. Not NAV.
- Cloud LLM env vars — not consumed in the in-scope scripts for any NAV sink.

**CROSS-CLASS** flag for INJ agent (low priority):
- (input #41, install.sh:118, suspected class: INJ) — `rm -rf "$dst"` where `dst` derives from `$HOME` (guarded against empty, but untrusted-`HOME` path manipulation is INJ/path-traversal territory)

---

## Absent-Input Analysis (Conditional Validation Bypass)

Checked every input that gates a security-critical code block:
- **install.sh:6** — `if [ -z "${HOME:-}" ]` guards `rm -rf "$dst"` (install.sh:118). Omitting `HOME` → **fails closed** (exit 1, refuses to run). NOT a CVB.
- **setup_worktree.sh:32** — `[[ "$KEY" =~ ^[0-9a-f]{16}$ ]]` guards worktree creation. Omitting/invalid `KEY` → **fails closed** (exit 1). NOT a CVB.
- No other security-critical blocks are gated on input presence. clone_repo.sh, check_repo_access.sh, detect_mode.sh contain no presence-gated security checks.

**No CVB findings.**

## Authentication Branch Enumeration

No multi-auth endpoints in scope. All scripts are unauthenticated operator-run CLI tools. No auth branches to enumerate.

## Authorization Helper Coverage Audit

No HTTP handlers, controllers, or auth-decorated endpoints in scope. Shell scripts have no auth helpers (`Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize*`) to compare across siblings. Audit not applicable to this partition's file type.

## Summary

| Input | Disposition | NAV sink? | CROSS-CLASS |
|---|---|---|---|
| #37 | NO-MATCH | none | INJ (clone_repo.sh:44,96,108) |
| #38 | NO-MATCH | none | INJ (setup_worktree.sh:107,109) |
| #39 | NO-MATCH | none | INJ (check_repo_access.sh:15) |
| #40 | NO-MATCH | none | INJ (detect_mode.sh:112 — echo, low priority) |
| #41 | NO-MATCH | none | INJ (install.sh:118 — rm -rf path, low priority) |

**NAV candidates: 0.** No CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security signal spoofing, mass assignment, or parameter pollution sinks exist in SG-5's operator-run shell scripts. All attacker-controlled inputs reach INJ-class (CWE-78) command/argument sinks, flagged CROSS-CLASS for the INJ trace agent.
