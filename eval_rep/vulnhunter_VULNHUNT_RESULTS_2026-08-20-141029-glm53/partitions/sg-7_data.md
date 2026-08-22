# Partition SG-7 — fix shell helpers + installers

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Path resolution: `vulnhunter-fix/scripts/*.sh`, `install.sh` are relative to repo root.

## Partition Definition

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-7 fix shell helpers + installers | #45-48,51,52 | EP-F, EP-G | vulnhunter-fix/scripts/*.sh, install.sh, uninstall.sh, install.cmd, uninstall.cmd | — |

SG-7 is small but thematically distinct (different language + execution context); not merged because shell + installers share no Python app functions with other partitions.

Call-graph context:
- EP-F: `clone_repo.sh` (gh fork/clone), `check_repo_access.sh` (gh api), `setup_worktree.sh` (git worktree/fetch), `detect_mode.sh`. Sinks: gh api with interpolated path; git clone/fetch/worktree.
- EP-G: `install.sh`→`build_vulnfix_venv`(pip install), cp -R to ~/.claude/skills. Sinks: rm -rf of skill dirs; pip from PyPI.

## Assigned Inputs (from Phase 1 inventory)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 45 | issue body markers | vulnhunter-fix/scripts/issue_intake.py:41-47 | `vulnfix-key`, `vulnhunt-finding-id`, `vulnhunt-results-dir` regexes from issue bodies | in-place fix flow | remote-content (issue editors) |
| 46 | shell args + env | vulnhunter-fix/scripts/clone_repo.sh:8-10,15 | `REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix`, `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR` | fix skill Bash | local/skill-LLM |
| 47 | shell args + env | vulnhunter-fix/scripts/check_repo_access.sh:8,13 | `REPO_URL` positional, `VULNFIX_GH_HOST` | fix skill Bash | local/skill-LLM |
| 48 | shell args | vulnhunter-fix/scripts/setup_worktree.sh:26-28 | `KEY` (16-hex validated :32), `SLUG` (sanitized :46), `BASE_BRANCH` | fix skill Bash | local/skill-LLM |
| 51 | env + script path | install.sh:6,11-19 | `HOME`, repo dir; installs skills to `~/.claude/skills/`, builds venv from PyPI | install.sh / install.cmd | local |
| 52 | env | vulnhunter-fix/scripts/detect_mode.sh | mode detection env/args | fix skill | local |

Note: shell-arg inputs (#46-#48) are driven by the skill LLM, whose outputs are 2nd-order influenced by scanned-repo/issue content — treat as untrusted-in-practice for quoting/injection analysis.

## File Scope

- vulnhunter-fix/scripts/clone_repo.sh
- vulnhunter-fix/scripts/check_repo_access.sh
- vulnhunter-fix/scripts/setup_worktree.sh
- vulnhunter-fix/scripts/detect_mode.sh
- vulnhunter-fix/scripts/issue_intake.py (input #45 marker regexes)
- install.sh
- uninstall.sh
- install.cmd
- uninstall.cmd

## Shared Infrastructure Catalog

None — this partition shares no Python app functions with other partitions.

## Threat Model

No network listeners; every entry point is local CLI invocation (shell scripts invoked by the vulnhunter-fix skill or the operator).

- **Attacker profile**: (a) local CLI user (full trust); (b) issue editors on the target repo (#45 — remote-content markers parsed from issue bodies); (c) 2nd-order: scanned-repo authors influencing the skill LLM that supplies shell args (#46-#48).
- **Attacker controls**: issue body marker content (#45); shell args/env as supplied by skill LLM (#46-#48, #52); `HOME` (installer #51).
- **Attacker does NOT control**: operator identity, gh/git credentials.
- **Existing capabilities (Gate 3 baseline)**: fix shell helpers run gh api / git clone/fetch/worktree in the operator's environment; installers copy skill trees and build a venv.

## Trust Boundaries (relevant rows)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI argv/env → process | fix shell helpers (clone_repo.sh, check_repo_access.sh, setup_worktree.sh) | local operator / skill LLM | quoting as written; `KEY` 16-hex validated at setup_worktree.sh:32; `SLUG` sanitized at :46 |
| Issue tracker content → marker regexes | vulnhunter-fix/scripts/issue_intake.py:41-47 | issue editors | anchored regexes |
| Skill-install boundary | install.sh:93-134 | repo checkout → `~/.claude/skills/` | SKILL.md presence check; pip install pinned deps |
