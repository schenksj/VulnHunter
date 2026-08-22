# SG-3 (fix-skill scripts) — Partition Data

Target repo: /Users/schenksj/tmp/x/vulnhunter (`vulnhunter-fix/` directory).
Entry points: each `vulnhunter-fix/scripts/*.py` CLI (invoked by the vulnhunter-fix skill).
Marker: PRODUCTION.
Read-only audit: do NOT modify target files or run exploit code.
Ignore: scan results dirs (`*_VULNHUNT_RESULTS_*`, `eval_rep/`), tests, docs, vendored code.

## Assigned Inputs

| # | Source | Location | Variable | Trust |
|---|---|---|---|---|
| 19 | CLI argv (findings JSON paths, repo root, refs) | vulnhunter-fix/scripts/*.py (argparse throughout) | `args.*` | operator/skill |
| 20 | Findings/results JSON files | build_graph.py:145, parse_results.py, sweep-root-causes.py:116-150, cluster_score.py:157, validate-*.py | `payload` | **LLM-produced (semi-trusted)** — content derives from scanned attacker repos via LLM extraction |
| 21 | collaborators.json / config.json | vulnhunter-fix/config.json, collaborators.json; clone_repo.sh:73-75 | `data` | operator |

## File Scope

vulnhunter-fix/scripts/: preflight.py, run-gates.py, build_graph.py, parse_results.py,
validate-*.py, check-*.py, sweep-root-causes.py, cluster_score.py, worktree-reset.py,
issue_intake.py, pr-body-check.py, validate_pr_body.py
vulnhunter-fix/vulnhunter_fix/: delivery.py, graph/*
Shared: vulnhunter-fix/scripts/_skill_bootstrap.py (interpreter re-exec)

## Shared Infrastructure (catalog)

| Module | Role | Files |
|---|---|---|
| Skill bootstrap | interpreter re-exec | vulnhunter-fix/scripts/_skill_bootstrap.py |
| Logging | stdlib logging | all modules |

(Agent-side shared infra — config.py/auth/token_client/_url/_github/_llm/audit — is NOT
imported by this partition; the fix-skill is standalone Python + git/gh subprocess calls.)

## Threat Model

- No app-layer auth; entry points are local CLI scripts run by the skill/operator.
- Attacker model nuance for #20: findings JSON is produced by LLMs reading attacker-controlled
  repo content — treat field VALUES (file paths, branch names, titles, code snippets,
  VULN IDs, repo names) as attacker-influenceable data even though the file is written by
  the pipeline. Trace these values into: file path construction (CWE-22), subprocess/git/gh
  argument lists (CWE-78/88 argument injection), branch/ref names (git option injection),
  markdown/PR bodies (CWE-77 less relevant; note stored-content issues only if they cross
  into a new execution context).
- #19, #21 are operator/skill-side: only report if handling is unsafe AND reachable from
  semi-trusted data; pure operator-misuse is DESIGN-INTENT.
- Gate 3 baseline: attacker can influence content of scanned repos and (via prior pipeline
  stages) findings JSON fields. Nothing more.

## Phase 1 Priority Hints for This Partition

- #20: findings-JSON/schema validation gaps feeding file paths into file writes and
  subprocess args — check jsonschema coverage in validate-*.py vs. actual consumers
  (build_graph.py:145, sweep-root-causes.py:116-150, cluster_score.py:157).
- worktree-reset.py / delivery.py: git/gh subprocess calls with JSON-derived refs.
- _skill_bootstrap.py re-exec: interpreter/env handling.
