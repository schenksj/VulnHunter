# SG-4 INJ Results — fix-scripts / VCS (PRIORITY partition)

Class group: SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload.
Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/`

## Disposition Summary

| # | Variable | Disposition |
|---|----------|-------------|
| 33 | REPO_URL | CANDIDATE (VULN-401 arg/API-path injection via derived OWNER_REPO) |
| 34 | FORK_ORG / FORK_TARGET | CANDIDATE (VULN-402 arg injection, unquoted) |
| 35 | OWNER_REPO / REPO_NAME (URL-derived) | CANDIDATE (folded into VULN-401) |
| 36 | collaborators.json username/role | SAFE / DESIGN-INTENT (list-form subprocess, no shell) |
| 37 | env VULNFIX_* / GRAPHIFY_PARALLEL | SAFE / DESIGN-INTENT (boolean/path/env, operator) |
| 38 | BASE_BRANCH | CANDIDATE (VULN-403 git argument injection → RCE) |
| 39 | detect_mode ORIGIN/OWNER_REPO | SAFE (shell-parsed, stdout only, no sink) |
| 50 | config.json host/org/prefix | SAFE / DESIGN-INTENT (operator config; feeds #34/#37) |

---

## [VULN-403] `BASE_BRANCH` argument injection into git (setup_worktree.sh)
- **Input**: #38 — `setup_worktree.sh $3` BASE_BRANCH (A-der, unvalidated)
- **Class**: CWE-88 / CWE-78 (argument injection → command execution)
- **Severity**: High
- **Location**: `scripts/setup_worktree.sh:107` (`git fetch origin "$BASE_BRANCH:$BASE_BRANCH"`), `:109` (`git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"`)
- **Gate 0**: Not intended — a base-branch name is data, not a git option.
- **Gate 1**: Reachable; production worktree-setup script invoked by the fix orchestration.
- **Gate 2a**: `$3`, classified A-der by partition; unvalidated (only KEY has a `^[0-9a-f]{16}$` guard at :32; SLUG sanitized at :46; BASE_BRANCH has neither).
- **Gate 2b**: No leading-dash guard, no sanitization. A value like `--upload-pack=<cmd>` is passed as an argv element beginning with `-`; `git fetch` parses it as an option, not a refspec, enabling `--upload-pack`/`--exec`-style option injection (RCE vector). `git worktree add` similarly parses leading-dash operands as options.
- **Gate 3**: New capability — inject arbitrary git options where only a ref name was expected.
- **Data Flow**: caller `$3` → `BASE_BRANCH` (:28) → git fetch (:107) / git worktree add (:109), unsanitized.
- **Root Cause**: BASE_BRANCH not validated/`--`-terminated before use as a git operand.

## [VULN-402] Unquoted `$FORK_TARGET`/`$FORK_ORG` argument injection into `gh repo fork`
- **Input**: #34 — `--fork-org ORG` flag → FORK_ORG (trust O)
- **Class**: CWE-88 (argument injection)
- **Severity**: Medium (operator/CI-controlled input)
- **Location**: `scripts/clone_repo.sh:44` — `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false`
- **Gate 0**: Not intended — org name is data; word-splitting lets it add gh flags.
- **Gate 1**: Reachable on the `--fork` path.
- **Gate 2a**: FORK_ORG from CLI flag / config.json (#50); FORK_TARGET built as `--org $FORK_ORG` (:40) and used UNQUOTED at :44.
- **Gate 2b**: None. `FORK_ORG="x --flag val"` splits into extra `gh` arguments.
- **Gate 3**: Inject arbitrary `gh repo fork` options.
- **Root Cause**: `$FORK_TARGET` (and `$FORK_ORG` within it) interpolated unquoted.

## [VULN-401] URL-derived `OWNER_REPO` reaches `gh` as argument / API path (no post-parse validation)
- **Input**: #33 REPO_URL → #35 OWNER_REPO/REPO_NAME
- **Class**: CWE-88 arg injection + CWE-88/CWE-918-style API path injection
- **Severity**: Medium
- **Location**: `clone_repo.sh:27-28,44` (`gh repo fork "$OWNER_REPO"`); `check_repo_access.sh:11,15` (`gh api "repos/${OWNER_REPO}"`)
- **Gate 0**: Not intended — sed parse has no well-formedness check.
- **Gate 1**: Both scripts production-reachable.
- **Gate 2a**: REPO_URL is attacker-controlled (trust A). `sed -E 's|.*github\.com[:/]||; ...'` leaves the string UNCHANGED when it contains no `github.com` (e.g. `--help` → OWNER_REPO=`--help`; `../../orgs/x` passes through).
- **Gate 2b**: No allowlist/format check on OWNER_REPO. Leading `-` → `gh` option injection; `../` sequences in `gh api "repos/${OWNER_REPO}"` traverse to a different API endpoint (API path injection with operator's gh token).
- **Gate 3**: Reach unintended gh subcommand options / different API endpoints.
- **Root Cause**: URL→owner/repo parse without validating the result is `^[\w.-]+/[\w.-]+$`.

---

## SAFE / DESIGN-INTENT notes
- **#36** collaborators username/role → `subprocess.run([...], ...)` list form (clone_repo.sh:80-88): no shell; args passed as vector. `user` appears in an API path but source is the operator's own `collaborators.json`. DESIGN-INTENT.
- **#37** `GRAPHIFY_PARALLEL` compared only to boolean strings (build.py:51-55); `VULNFIX_SKILL_REEXEC` compared to `"1"` then execs a FIXED venv path (_skill_bootstrap.py:49-57); `VULNFIX_SKILL_DIR`/`VULNFIX_GH_HOST` are operator path/host config. No injection sink. SAFE.
- **#39** detect_mode.sh: ORIGIN/OWNER_REPO parsed via shell parameter expansion and only `echo`ed as key=value to stdout — exits codebase, no sink. SAFE.
- **#50** config.json host/org/prefix: operator config feeding #34/#37 sinks (covered there); host → `GH_HOST` env for gh. DESIGN-INTENT.
- **delivery.py**: pure markdown/string/regex/hashlib rendering; no exec/SQL/filesystem/URL sink. SAFE.

## CROSS-CLASS
- None. No LOG/NAV-only sinks observed for these inputs beyond the INJ sinks above.
