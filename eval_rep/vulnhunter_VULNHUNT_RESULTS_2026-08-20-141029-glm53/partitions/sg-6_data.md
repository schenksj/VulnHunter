# Partition SG-6 — fix graph CLI + gate scripts

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Path resolution: `vulnhunter-fix/...` paths are relative to repo root.

## Partition Definition

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-6 fix graph+gates | #44,49,50 | EP-E | vulnhunter-fix/vulnhunter_fix/graph/*.py, vulnhunter-fix/scripts/*.py | — |

Call-graph context (EP-E): `build_graph`→`build_or_load`(graphifyy or `build_fallback_graph`)→`grep_callers_of`; validate_*/check-* scripts (file parse + git plumbing). Sinks: subprocess grep; git plumbing; cache/sidecar writes.

## Assigned Inputs (from Phase 1 inventory)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 44 | fix-skill CLI args | vulnhunter-fix/scripts/build_graph.py (argparse: `--repo-root --work-dir --findings`), validate_*.py, sweep-root-causes.py, parse_results.py, run-gates.py, preflight.py | paths + findings JSON | vulnhunter-fix skill phases | local/skill-LLM |
| 49 | env var | vulnhunter-fix/vulnhunter_fix/graph/build.py:51 | `GRAPHIFY_PARALLEL` | graph build | config |
| 50 | env vars | vulnhunter-fix/scripts/preflight.py:340-352 | cloud-LLM env var presence check (`CLOUD_LLM_ENV_VARS`) | preflight | config |

Findings JSON (#44) is itself 2nd-order attacker-influenced: it derives from LLM output over a scanned repo (see inventory row #37).

## File Scope

- vulnhunter-fix/vulnhunter_fix/graph/build.py
- vulnhunter-fix/vulnhunter_fix/graph/query.py
- vulnhunter-fix/vulnhunter_fix/graph/fallback.py
- vulnhunter-fix/vulnhunter_fix/graph/config.py
- vulnhunter-fix/vulnhunter_fix/graph/schema.py
- vulnhunter-fix/scripts/build_graph.py
- vulnhunter-fix/scripts/validate_*.py
- vulnhunter-fix/scripts/sweep-root-causes.py
- vulnhunter-fix/scripts/parse_results.py
- vulnhunter-fix/scripts/run-gates.py
- vulnhunter-fix/scripts/preflight.py

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| graph lib | AST/grep graph | vulnhunter-fix/vulnhunter_fix/graph/* |

## Threat Model

No network listeners; every entry point is local CLI invocation (invoked by the vulnhunter-fix skill's LLM-driven phases).

- **Attacker profile**: (a) local CLI user (full trust); (b) the skill LLM itself drives these CLIs with arguments derived from findings JSON — 2nd-order influence from scanned-repo authors flows in via findings content (#44).
- **Attacker controls**: findings JSON content (#44 — ids, titles, severity, paths, exploit text); env var presence/absence (#49, #50).
- **Attacker does NOT control**: operator identity, local FS outside work dirs (absent a vulnerability).
- **Existing capabilities (Gate 3 baseline)**: fix scripts run git plumbing and grep subprocesses in the operator's checkout/work-dir.

## Trust Boundaries (relevant rows)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI argv/env → process | fix scripts argparse (build_graph.py, validate_*.py, preflight.py, etc.) | local operator / skill LLM | argparse; findings JSON parsed by parse_results.py |
| Findings JSON → graph/gate scripts | vulnhunter-fix/scripts/*.py | LLM output over scanned repo (2nd-order attacker-influenced) | schema/shape checks as implemented |
