# Partition SG-5: vulnhunter-fix scripts

## Entry Point
`build_graph.py + various scripts`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 40 | CLI args (vulnhunter-fix scripts) | vulnhunter-fix/scripts/build_graph.py:15 | `--repo-root`, `--work-dir`, `--findings` | local/operator |
| 41 | CLI args (various scripts) | vulnhunter-fix/scripts/*.py | argparse args | various CLI scripts | local/operator |
| 47 | Env var GRAPHIFY_PARALLEL | vulnhunter-fix/vulnhunter_fix/graph/build.py:49-56 | `GRAPHIFY_PARALLEL` | local/operator |
| 49 | CLI arg `--fork-org` | vulnhunter-fix/scripts/clone_repo.sh:20 | `FORK_ORG` | local/operator |
| 54 | File: PR body markdown | vulnhunter-fix/scripts/check-body-completeness.py et al. | body text | local/operator |
| 55 | File: result.json | vulnhunter-fix/scripts/run-gates.py | parsed JSON | local (scan output) |
| 56 | File: Unified diff | vulnhunter-fix/scripts/compute-completeness-tier.py, crypto-trust-chain-checkers.py | diff text | local/operator |
| 57 | File: sweep-patterns.md | vulnhunter-fix/scripts/sweep-root-causes.py:254 | regex patterns | local/operator |
| 58 | CLI arg `--branch` | vulnhunter-fix/scripts/check-scope.py:39 | `args.branch` | local/operator |
| 59 | Env: `VULNFIX_SKILL_REEXEC` | vulnhunter-fix/scripts/_skill_bootstrap.py:52 | env var | local/operator |
| 60 | Env: API key env vars | vulnhunter-fix/scripts/preflight.py:254-259 | `ANTHROPIC_API_KEY` et al. | privileged |

## App-Specific Files
- vulnhunter-fix/scripts/build_graph.py
- vulnhunter-fix/scripts/run-gates.py
- vulnhunter-fix/scripts/check-scope.py
- vulnhunter-fix/scripts/_skill_bootstrap.py
- vulnhunter-fix/scripts/preflight.py
- vulnhunter-fix/scripts/sweep-root-causes.py
- vulnhunter-fix/scripts/clone_repo.sh
- vulnhunter-fix/scripts/check_repo_access.sh
- vulnhunter-fix/scripts/setup_worktree.sh
- vulnhunter-fix/scripts/detect_mode.sh
- vulnhunter-fix/scripts/worktree-reset.py
- vulnhunter-fix/vulnhunter_fix/graph/build.py
- vulnhunter-fix/vulnhunter_fix/graph/query.py
- vulnhunter-fix/vulnhunter_fix/graph/config.py
- vulnhunter-fix/vulnhunter_fix/graph/fallback.py
- vulnhunter-fix/vulnhunter_fix/graph/schema.py

## Shared Infrastructure Used
- graph module: vulnhunter-fix/vulnhunter_fix/graph/*.py

## Sinks
| # | Location | Sink Type | Expression |
|---|---|---|---|
| S18 | vulnhunter-fix/scripts/_skill_bootstrap.py:57 | os.execv | `os.execv(_VENV_PY, [_VENV_PY, *sys.argv])` |
| S19 | vulnhunter-fix/scripts/check-scope.py:55-58 | subprocess.run | git diff `f"{base_ref}...{args.branch}"` |
| S20 | vulnhunter-fix/scripts/run-gates.py:237 | subprocess.run | `[sys.executable, str(script), *argv_tail]` |
| S21 | vulnhunter-fix/scripts/worktree-reset.py:41 | subprocess.run | git operations with `cwd` from CLI `--worktree` |
| S22 | vulnhunter-fix/scripts/preflight.py:71-199 | subprocess.check_output | `git --version`, `gh --version`, hardcoded commands |
| S23 | vulnhunter-fix/scripts/preflight.py:154-248 | subprocess.run | `check_git_clone_writable()`, `check_in_place_mode()` |
| F8 | vulnhunter-fix/vulnhunter_fix/graph/build.py:78 | p.read_bytes() | source file reading |
| F10 | vulnhunter-fix/vulnhunter_fix/graph/build.py:78 | Path.read_bytes() | Content hashing over source files |

## Threat Model
- **No app-layer auth enforcement.** CLI tool, local operator.
- **Attacker controls:** CLI args, environment variables, file contents read during graph building.
- **Most dangerous data flow:** Gate routing table in run-gates.py (D1) — gate names from CLI control which scripts are dispatched; regex patterns from sweep-patterns.md (D7) used in `re.finditer()` against source files.

## Pre-Existing Defenses
- S19: `--branch` guarded by `_looks_like_ref()`
- All subprocess: List-form argv (no `shell=True`)

## Dynamic Dispatch Patterns
- D1: `GATE_ROUTING` dict in run-gates.py:162-192 maps gate names → `{script, build_invocations}`
- D2: `CWE_CLASS_ROUTING` dict in sweep-root-causes.py:34-44 maps CWE integers to class names
- D5: `os.execv` re-exec in _skill_bootstrap.py:57 (loop-guarded by env)
- D6: Dynamic graph backend in sweep-root-causes.py:169-178 — `if graph["backend"] == "grep":` imports `grep_callers_of`
- D7: Regex from reference file in sweep-root-causes.py:254 — patterns from `sweep-patterns.md` used in `re.finditer()`

## Shell Script Attack Surface (already noted by Phase 1)
- SH-1: Unquoted `$FORK_TARGET` enables argument injection via `--fork-org` (clone_repo.sh:44) — Medium
- SH-2: JSON output with unsanitized user input (clone_repo.sh:96-108, check_repo_access.sh:23) — Medium
- SH-3: Shell-expanded path inside inline Python string (install.sh:65-70) — Low-Medium
- SH-4: Unsanitized `BASE_BRANCH` in `git fetch` (setup_worktree.sh:107) — Low

## Codebase root
`/Users/schenksj/tmp/x/hunting/vulnhunter`
