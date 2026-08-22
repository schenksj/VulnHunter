# Partition SG-5 (shell) — Trace Agent Data

**Entry point**: operator-run shell scripts. PRODUCTION.

**App-specific files (scope)**:
- `install.sh` — symlinks skill dirs into `$HOME/.claude/skills/`; env `HOME`, `VULNFIX_SKILL_DIR`
- `vulnhunter-fix/scripts/clone_repo.sh` — `REPO_URL`/`TARGET_DIR`/`--fork-org`/`--fork-prefix` positional (:8-9); `FORK_FULL` from `REPO_URL` arg via sed; `OWNER_REPO` from sed into `git clone https://github.com/${FORK_FULL}.git` (:96,108); **unquoted `$FORK_TARGET`** (:44)
- `vulnhunter-fix/scripts/setup_worktree.sh` — `KEY`/`SLUG`/`BASE_BRANCH` positional (:26-28); `BASE_BRANCH` used as git ref-ish
- `vulnhunter-fix/scripts/detect_mode.sh` — `TARGET_REPO`/`RESULTS_PATH` (:41-42)
- `vulnhunter-fix/scripts/check_repo_access.sh` — `REPO_URL` (:8)
- repo-root `uninstall.sh`

**Shared infrastructure nodes used**: none.

## Assigned inputs

| # | Source | Location | Variable | Entry | Trust |
|---|---|---|---|---|---|
| 37 | CLI positional | `clone_repo.sh:8-9` | `REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix` | `clone_repo.sh` | local |
| 38 | CLI positional | `setup_worktree.sh:26-28` | `KEY`, `SLUG`, `BASE_BRANCH` | `setup_worktree.sh` | local |
| 39 | CLI positional | `check_repo_access.sh:8` | `REPO_URL` | `check_repo_access.sh` | local |
| 40 | CLI/env | `detect_mode.sh:41-42` | `TARGET_REPO`, `RESULTS_PATH` | `detect_mode.sh` | local |
| 41 | env var | `install.sh:6,12`; `clone_repo.sh:15,26`; `preflight.py:287` | `HOME`, `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR`, cloud LLM env vars | install/scripts | config |

## Phase-1 sink hints (candidates to evaluate; verify in source)

- **`clone_repo.sh:44`** — **unquoted `$FORK_TARGET`** — word-splitting / glob expansion on operator-supplied input; if it flows into a command it can inject flags/args. CWE-78 (shell injection) candidate. Verify quoting and whether `$FORK_TARGET` is derived from `REPO_URL`.
- **`clone_repo.sh:96,108`** — `git clone https://github.com/${FORK_FULL}.git` where `FORK_FULL` from `REPO_URL` arg via sed. Double-quote context; verify whether a crafted `REPO_URL` can break out of the `https://github.com/...git` framing (e.g., embedded `$(...)` or `;`).
- `setup_worktree.sh` — `BASE_BRANCH` (operator-supplied) used as a git ref in `git worktree add`/`git checkout`. Verify it is not passed where a flag could be injected (shell context → CWE-78 if unquoted).
- `detect_mode.sh` — `TARGET_REPO`/`RESULTS_PATH` in shell; verify quoting at use sites.
- `check_repo_access.sh:8` — `REPO_URL` in `gh`/`git` invocation; verify quoting.
- `install.sh` — symlink targets from `$SCRIPT_DIR`/`$HOME`; verify no path traversal in symlink construction.

## Threat model (from Phase 1 Step 2)

- App-layer auth / caller identity binding / per-resource authorization: all `NONE` (operator-run local scripts).
- **Attacker profile**: the operator supplying `REPO_URL`/`SLUG`/`BASE_BRANCH`. In CI/automation contexts, these may derive from PR metadata (attacker-influenced).
- **Attacker controls**: `REPO_URL`/`SLUG`/`BASE_BRANCH` (#37-40) and the env vars (#41) insofar as the deployment exposes them.
- **Attacker does NOT control**: operator-controlled secrets/hosts not in the listed env vars.

## Phase-1 prioritization note (5th priority)
SG-5 is small. Top candidate: `clone_repo.sh:44` unquoted `$FORK_TARGET` and `:96,108` `${FORK_FULL}` interpolation into `git clone`. Shell-injection (CWE-78) viability depends on quoting and whether inputs derive from PR metadata in automation.
