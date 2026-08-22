# Partition SG-6 — vulnhunter-fix core (delivery, graph, gates, clone)

## Scan context

- **Repo root (codebase under audit):** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability:** PRODUCTION — invoked by the `/vulnhunter-fix` skill via Bash; `install.sh` copies these scripts into `~/.claude/skills/vulnhunter-fix`. Installers (`install.sh`, `uninstall.sh`, `bin/install_codex.sh`) are folded into this partition's scope for triage (local bash, HOME-guarded).
- **Scan mode:** read-only. The Bash tool is unavailable — use Read/Grep/Glob/Write only.
- **Exclusions:** `vulnhunter-fix/tests/**` is TEST CODE — out of scope. External dependencies `graphifyy` / `jsonschema` are third-party — note the dependency boundary, focus on first-party callers.
- **Coverage note:** input #39 is also assigned to SG-7 (lint/validators); aggregation dedups.

## Assigned inputs (#38–#42)

Trust levels: **local** = requires shell on the operator workstation; **2nd-order** = scan output consumed as input (attacker-influenced if a third party controlled the scanned repo); **remote** = GitHub API response content.

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 38 | Findings/PR-body/verification JSON files | vulnhunter-fix/scripts/parse_results.py:329, build_graph.py:145, validate-*.py, pr-body-check.py:103 | parsed JSON | fix-skill scripts | 2nd-order (scan output) |
| 39 | CLI args to fix scripts | scripts/*.py `argparse` (`--repo-root`, `--results-dir`, `--graph`, `--body`, ...) | paths | fix-skill scripts | local |
| 40 | collaborators.json | vulnhunter-fix/scripts/clone_repo.sh:68-91 | `fork_full`, `user`, `role` | clone_repo.sh --fork | local file |
| 41 | Repo URL arg | clone_repo.sh:8 | `REPO_URL` → sed → `OWNER_REPO` | clone_repo.sh | local |
| 42 | GitHub API responses (labels/issues/PRs via `gh`) | clone_repo.sh:44-58; SKILL-driven Bash | `gh` outputs | fix skill | remote |

## File scope

**Entry point group:** fix-skill scripts (parse_results, build_graph, sweep-root-causes, preflight, run-gates, worktree-reset, clone_repo.sh).

**App-specific files** (paths relative to repo root):
- vulnhunter-fix/vulnhunter_fix/delivery.py
- vulnhunter-fix/vulnhunter_fix/graph/build.py
- vulnhunter-fix/vulnhunter_fix/graph/config.py
- vulnhunter-fix/vulnhunter_fix/graph/fallback.py
- vulnhunter-fix/vulnhunter_fix/graph/query.py
- vulnhunter-fix/vulnhunter_fix/graph/schema.py
- vulnhunter-fix/scripts/parse_results.py
- vulnhunter-fix/scripts/build_graph.py
- vulnhunter-fix/scripts/sweep-root-causes.py
- vulnhunter-fix/scripts/preflight.py
- vulnhunter-fix/scripts/run-gates.py
- vulnhunter-fix/scripts/worktree-reset.py
- vulnhunter-fix/scripts/_skill_bootstrap.py
- vulnhunter-fix/scripts/clone_repo.sh
- vulnhunter-fix/scripts/check_repo_access.sh
- vulnhunter-fix/scripts/detect_mode.sh
- vulnhunter-fix/scripts/setup_worktree.sh
- install.sh, uninstall.sh, bin/install_codex.sh (installer triage)

**Shared nodes used:** graphifyy/jsonschema (external — dependency boundary only).

**Indirect dispatch (Step 1c):** `vulnhunter_fix/graph/fallback.py:25-31 CALL_PATTERN_LANG` — regex selected by file language (repo-content-derived, flagged benign in recon — verify).

## Threat model (Phase 1)

No entry point enforces, binds, or authorizes an *inbound* caller.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| vulnhunter-fix scripts + clone_repo.sh + installers | NONE | NONE | NONE |

- **Attacker profile:** any local process executor (controls #39–#41); anyone who controlled a scanned repo controls the findings/PR-body JSON content (#38); GitHub API response content (#42) reflects remote state.
- **Attacker controls:** #38 (via scan output of a repo they control), #39–#41 (local executor), #42 (remote GitHub content).
- **Attacker does NOT control:** operator GitHub credentials, the fix-skill's own code, the operator's repo unless it is the scanned one.
- **Existing attacker capabilities (Gate 3 baseline):** can cause arbitrary JSON content from scan output to reach graph construction and gate validation; can cause chosen repo URLs into clone/fork bash flows. Downstream operations (git clone/fork, PR creation, worktree manipulation) remain subject to standard gate evaluation.

**Build-time note:** `vulnhunter-fix/scripts/_skill_bootstrap.py:49-57` re-execs scripts under the bundled `.venv/bin/python3` via `os.execv` — interpreter swap only, no code swap. `install.sh:93-134` copies skill trees into `~/.claude/skills/` — repo copies are authoritative.
