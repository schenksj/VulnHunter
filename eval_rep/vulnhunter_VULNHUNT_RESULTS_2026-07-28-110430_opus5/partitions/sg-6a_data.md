# SG-6a — fix gate dispatch chain (`run-gates.py` + dispatched gate scripts)

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

SG-6 was marked **DEPTH-SPLIT** in recon (15 files). This is half (a): the **argv-injection dispatch chain**. Half (b) — standalone validators and `worktree-reset.py` — is `sg-6b_data.md`; do not audit those files here.

**Entry point:** EP-11 `scripts/run-gates.py` and the 7 gate scripts it dispatches.

**Call graph:** `_load_json`×2 → 7 builders → `_run` → each gate script → `git diff` / `git rev-parse` / `git show`, `worktree/file` open.

## File scope (all under `vulnhunter-fix/scripts/`)

`run-gates.py`, `check-scope.py`, `check-severity-mask.py`, `check-body-completeness.py`, `check-idempotency.py`, `anti-merge-check.py`, `validate-verification.py`, `check-committed-test-naming.py`, `validate_pr_body.py`, `pr-body-check.py`, `compute-completeness-tier.py`, `crypto-trust-chain-checkers.py`
Shared node: `_skill_bootstrap.py`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 65 | CLI + LLM result JSON | `scripts/run-gates.py:247-259,267,277` | `args.*`; `result["files_modified"/"test_file"/"completeness_tier"/"status"]`, `sidecar["anti_merge"]` | **M** |
| 69 | LLM-authored PR body markdown | `scripts/validate-verification.py:49,230-235` | `file`, `line`, `callers` from citation regex | **M** |
| 72 | PR/issue body markdown | `scripts/{check-body-completeness.py:102, check-severity-mask.py:91, check-idempotency.py:26, validate_pr_body.py:107, pr-body-check.py:103}` | `text`/`body` | **M** |
| 73 | Unified diff (stdin or file) | `scripts/{compute-completeness-tier.py:59,229, crypto-trust-chain-checkers.py:120,353}` | `added`/`removed` | **M** |
| 77 | Env var | `scripts/_skill_bootstrap.py:52,56` | `VULNFIX_SKILL_REEXEC` (re-exec guard) | E |

## Recon leads for this partition (verify independently — do not assume)

- **Primary lead:** trust boundary "LLM output → subprocess argv" at `run-gates.py:267-293` — values from the LLM-written result/sidecar JSON reach gate-script argv with **no schema validation and no `--` separator**. Trace `result["files_modified"]` and `result["test_file"]` specifically: a value starting with `-` becomes an option; a path with `..` escapes the worktree. Then follow into each gate script to see what it does with the argument (`git show <arg>`, `open(arg)`, subprocess).
- `_skill_bootstrap.py:52-57` performs an **import-time `os.execv`** guarded only by an env var. Every script in this partition imports it. Evaluate what the re-exec target path is derived from and whether `VULNFIX_SKILL_REEXEC` unset/set changes trust (fail-open?).
- The gate scripts run `git diff` / `git rev-parse` / `git show` against a worktree path — check whether the worktree/ref arguments are attacker-influenced.
- `#72`/`#73` are regex-parsed markdown and unified diffs from the model — check for ReDoS and for regex captures interpolated into argv, paths, or another regex.
- `validate-verification.py:49,230-235` extracts `file`, `line`, `callers` from a citation regex in a PR body and then (verify) reads those files — path traversal candidate.
