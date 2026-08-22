# SG-4 — fix-scripts / VCS (App 3: vulnhunter-fix) — **PRIORITY partition**

**Entry points:** `clone_repo.sh`, `setup_worktree.sh`, `detect_mode.sh`, `check_repo_access.sh`, delivery.py
**Target codebase root:** `/Users/schenksj/tmp/x/vulnhunter`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 33 | `clone_repo.sh $1` repo URL | scripts/clone_repo.sh:8 | `REPO_URL` | A |
| 34 | `clone_repo.sh` flags `--fork-org`/`--fork-prefix`/`$2` target dir | scripts/clone_repo.sh:9,20-21 | `FORK_ORG`,`FORK_PREFIX`,`TARGET_DIR` | O |
| 35 | URL→owner/repo via `sed`/`basename` (no post-parse validation) | scripts/clone_repo.sh:11,27-28; check_repo_access.sh:11 | `OWNER_REPO`,`REPO_NAME` | A-der |
| 36 | `collaborators.json` username/role | scripts/clone_repo.sh:61-91; collaborators.json | `data` | O/L |
| 37 | Env `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR`, `VULNFIX_SKILL_REEXEC`, `GRAPHIFY_PARALLEL` | clone_repo.sh:26; _skill_bootstrap.py:57; build.py:51 | env | O |
| 38 | `setup_worktree.sh $1/$2/$3` KEY/SLUG/**BASE_BRANCH** | scripts/setup_worktree.sh:26-28 | `KEY`,`SLUG`,`BASE_BRANCH` | A-der (BASE_BRANCH unvalidated) |
| 39 | `detect_mode.sh` TARGET_REPO/RESULTS_PATH + `git remote get-url` | scripts/detect_mode.sh:41-50 | `ORIGIN`,`OWNER_REPO` | O/A |
| 50 | `config.json` (host/org/prefix) | vulnhunter-fix/config.json | config | O |

## App-Specific Files
vulnhunter-fix/scripts/*.sh, vulnhunter_fix/delivery.py

## Shared Nodes Used
config.json, collaborators.json

## Threat Model
Operator/CI-run VCS scripts. Attacker controls repo URL (#33) and URL-derived
owner/repo (#35), plus A-der BASE_BRANCH (#38). Priority:
- `gh repo fork` unquoted `$FORK_TARGET`/`FORK_ORG` at clone_repo.sh:44 (arg-injection).
- Missing leading-dash guard on `BASE_BRANCH` (setup_worktree.sh:101-109) → git ref injection.
- URL→sed owner/repo with no post-parse well-formedness validation.
