# SG-5 — fix-graph / gates (App 3: vulnhunter-fix)

**Entry points:** `build_graph.py`, `parse_results.py`, `issue_intake.py`, `sweep-root-causes.py`, `run-gates.py`, validators
**Target codebase root:** `/Users/schenksj/tmp/x/vulnhunter`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 40 | `build_graph.py` CLI `--repo-root`/`--work-dir`/`--findings` | scripts/build_graph.py:108-115 | `args.*` | A repo / A-der findings |
| 41 | Findings JSON (location/id/files/root_cause/proposed_fix) | scripts/build_graph.py:145; scripts/parse_results.py:46-126 | `finding` | A-der |
| 42 | Source-repo file contents (walk/hash/AST/grep) | vulnhunter_fix/graph/build.py:63-181; fallback.py:100-149 | `iter_source_files`,`grep_callers_of` | A |
| 43 | VulnHunter `README.md` + `poc/`/`exploit_tests/` dirs | scripts/parse_results.py:129-329 | `content`,`results_dir` | A |
| 44 | GitHub issue markers + GraphQL edits | scripts/issue_intake.py:56-123 | `ExtractedMarkers`,`reconstruct_original` | A |
| 45 | `sweep-root-causes.py` CLI repo/results/graph/triage + sink_symbol/file_path | scripts/sweep-root-causes.py:249-355 | `args.*`,`sink` | A/A-der |
| 46 | `run-gates.py` CLI pr-body/issue-body/result/branch/repo-root | scripts/run-gates.py:247-260 | `args.*` | A-der |
| 47 | Validator JSON (finding/triage/result/fix_plan/pr-body) | scripts/validate-*.py; validate_pr_body.py:98-107 | `payload`,`body` | A-der |
| 48 | `check-committed-test-naming.py --base` (no dash-guard) | scripts/check-committed-test-naming.py:125-131 | `base` | A-der |
| 49 | `worktree-reset.py` CLI worktree/branch-baseline/repo-work-root | scripts/worktree-reset.py:144-149 | `args.*` | A-der |

## App-Specific Files
vulnhunter-fix/scripts/*.py, vulnhunter_fix/graph/*

## Shared Nodes Used
graph builder, validators

## Threat Model
Operator/CI-run graph builder + gates. Attacker controls source-repo contents
(#42 walk/hash/AST/grep), findings JSON (#41 A-der from LLM), VulnHunter README +
poc/exploit_tests dirs (#43), issue markers (#44). Priority:
- `check-committed-test-naming.py --base` no leading-dash guard (git ref injection).
- Findings `location`/`sink_symbol` → graph/grep: `re.escape` + argv-list grep (verify no shell).
- Path handling in build_graph `--repo-root`/`--work-dir`, parse_results results_dir.
