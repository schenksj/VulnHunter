# SG-8 — fix intake + results parsing

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry points:** EP-10 `scripts/parse_results.py`; `scripts/issue_intake.py` (library, EP-11); also audit `scripts/language-detect.py` and `scripts/preflight.py` in scope.

**Call graph (parse_results):** read README → 12 regexes → `iterdir` `poc/`, `exploit_tests/` → JSON to stdout.
**Call graph (issue_intake):** parse issue body + `userContentEdits` → extract markers.
**preflight.py** takes no arguments; it runs `git`/`gh` version probes and `mkdtemp` + `rmtree` **in the current working directory** (SK-20).

## File scope (all under `vulnhunter-fix/scripts/`)

`parse_results.py`, `issue_intake.py`, `language-detect.py`, `preflight.py`
Shared node: `_skill_bootstrap.py`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 64 | LLM-written README | `scripts/parse_results.py:329,373` | `content`, `results_path`, `f.name` | **M** |
| 74 | GitHub issue bodies + `userContentEdits` | `scripts/issue_intake.py:56,93,143` | `body`, `edits`, `markers.results_dir` | **U** (AP-B) |

## Recon leads for this partition (verify independently — do not assume)

- **`issue_intake.py` is AP-B surface** — any GitHub user who can comment on or edit an issue controls `body` and `edits`. `markers.results_dir` is extracted from that body and is a **filesystem path**. The parallel code path in `vulnhunter-agent` (`verify_extract.py` → `verify_resolve.py:249-252`) was flagged as explicitly unbound; check whether this intake path has the same gap (CWE-22). Also check `edits` handling for the same "oldest edit is the authoritative original body" assumption as `_body_reconstruct.py:81`.
- `parse_results.py:329,373` — 12 regexes over an LLM-written README. Check each for ReDoS (nested quantifiers, alternation over unbounded input) and check whether any capture is interpolated into a path, argv, or another regex. `results_path` and `f.name` reach `iterdir` — verify containment and symlink handling.
- `preflight.py` — `mkdtemp` + `rmtree` **in the cwd**. Check the rmtree target derivation: if it globs or reuses a predictable name, a pre-planted symlink or directory in the cwd could redirect the delete (CWE-59/CWE-22). Note it takes no CLI input; the input is the cwd contents.
- `language-detect.py` — check what it reads from the target tree and whether extension/content dispatch can be steered into a subprocess or import.
