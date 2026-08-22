# Partition SG-4 (vulnhunter-fix) — Trace Agent Data

**Partition ID**: SG-4 (vulnhunter-fix)
**Entry points**: fix scripts invoked by the fix skill prompts (`issue_intake.py`,
`build_graph.py`, `run-gates.py`, `validate-verification.py`, `sweep-root-causes.py`,
`worktree-reset.py`, `check-scope.py`, `check-committed-test-naming.py`,
`check-severity-mask.py`, `check-body-completeness.py`, `check-idempotency.py`,
`validate_pr_body.py`, `validate-*.py`, `compute-completeness-tier.py`, `cluster_score.py`,
`parse_results.py`, `parse-tier-judgment.py`, `crypto-trust-chain-checkers.py`,
`preflight.py`, `pr-body-check.py`, `clone_repo.sh`, `setup_worktree.sh`) +
`vulnhunter_fix/{delivery.py,graph/*}`.
**Trust model (from Phase 1)**: App-layer auth = NONE, caller-identity binding = NONE,
per-resource authorization = NONE. Highest-reachability attacker = an unauthenticated
external party who authors fix PRs/issues (PR-body cells, issue-body markers), controls
result-sidecar/findings JSON, or controls fix-diff contents. Operator CLI/flags/regex-files
are local-trust.
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`

## Assigned inputs (trace ALL)

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 29 | vulnhunter-fix: PR body (cell text) | `vulnhunter-fix/scripts/validate-verification.py:95` | `file`,`line` | external-issue (PR) |
| 30 | vulnhunter-fix: PR body (`Closes #N`) | `vulnhunter-fix/scripts/validate_pr_body.py:107` | body | external-issue |
| 31 | vulnhunter-fix: issue body markers | `vulnhunter-fix/scripts/issue_intake.py:82` | `results_dir` | external-issue |
| 32 | vulnhunter-fix: `findings.json`/`result.json`/triage sidecar | `vulnhunter-fix/scripts/build_graph.py:145`; `run-gates.py:224`; `sweep-root-causes.py:127,150` | `location`,`sink`,`files_modified`,`vuln_id` | external-report |
| 33 | vulnhunter-fix: fix diff (target repo code) | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:91`; `compute-completeness-tier.py:59`; `check-scope.py:57` | diff | external-repo |
| 34 | vulnhunter-fix: `--patterns` regex file | `vulnhunter-fix/scripts/sweep-root-causes.py:82` | regex strings | local (any path) |
| 35 | vulnhunter-fix: graph cache `graph.json` | `vulnhunter-fix/vulnhunter_fix/graph/build.py:89`; `query.py:35` | `GraphDocument` | internal |
| 36 | shell: `REPO_URL` positional | `vulnhunter-fix/scripts/clone_repo.sh:8`; `check_repo_access.sh:8` | `REPO_URL` | local/external |
| 37 | shell: `--fork-org`/`--fork-prefix` | `vulnhunter-fix/scripts/clone_repo.sh:20-21` | `FORK_ORG`,`FORK_PREFIX` | local |
| 38 | shell: `KEY`/`SLUG`/`BASE_BRANCH` | `vulnhunter-fix/scripts/setup_worktree.sh:26-28` | `KEY`,`SLUG`,`BASE_BRANCH` | local |
| 40 | vulnhunter-fix: repo tree walked by graph build | `vulnhunter-fix/vulnhunter_fix/graph/config.py:118` | `root.rglob` | external-repo |

## File scope (app-specific; production only)

`vulnhunter-fix/scripts/*.py`, `vulnhunter-fix/vulnhunter_fix/**/*.py`,
`vulnhunter-fix/scripts/clone_repo.sh`, `vulnhunter-fix/scripts/setup_worktree.sh`.

## Shared infrastructure nodes

graph schema/query (`vulnhunter-fix/vulnhunter_fix/graph/{schema,query,config,build,fallback}.py`).

## Relevant trust boundaries (Phase 1)

- PR body cell → file path: `vulnhunter-fix/scripts/validate-verification.py:95-107` —
  `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` excludes `:()` only; **`/`/`..` permitted**.
- in-place issue marker → path: `vulnhunter-fix/scripts/issue_intake.py:41-42,82` —
  `([^\s<>]+)` permissive, no traversal rejection (contrast hardened `agent/verify_extract.py`).
- indirect dispatch: `vulnhunter-fix/scripts/run-gates.py:162-192` `GATE_ROUTING` maps gate
  names → `{script, build_invocations}`; hardcoded. `_RELATION_MAP`, `_CWE_DESCRIPTOR_MAP`,
  `CWE_CLASS_ROUTING` fixed dict lookups with default fallback. No `getattr`/`importlib`/
  dynamic-plugin dispatch of attacker-named code. No actor/message framework dispatch.
- `worktree-reset.py:_unsafe_worktree_reason` (`:60-86`) refuses non-linked-worktree roots.
- `vulnhunter_fix/graph/fallback.py:119` uses `re.escape` on grep patterns.

## Phase 1 candidate leads in this partition (verify or refute; do NOT inherit as findings)

- C-3 [external-issue→CWE-22] `vulnhunter-fix/scripts/validate-verification.py:100`:
  `p = worktree / file` where `file` captured from PR-body cell by `CITATION_RE`. `file` permits
  `/` and `..`; crafted PR cell `(../../etc/passwd:1)` yields arbitrary-path existence + line-count
  oracle outside the worktree. Trace: who can author the PR body → which gate consumes it.
- C-4 [external-issue→CWE-22] `vulnhunter-fix/scripts/issue_intake.py:41-42,82`:
  `results_dir` marker captured as `([^\s<>]+)` — accepts `/`, `..`, `\`. Only string-compared
  for homogeneity here, but designed to be joined to a work root downstream by the in-place fix
  phase. Differential: hardened agent path (`agent/verify_extract.py:88-95`). Trace where the
  in-place flow consumes `results_dir` as a path.
- C-8 [external-report→CWE-88] `vulnhunter-fix/scripts/run-gates.py:85-88,293`: spreads
  `result.files_modified` (external result JSON) into `check-scope.py` argv; entry beginning
  with `-` re-parsed as flag by child argparse (argument injection). Low severity (child fails
  closed on unknown flags) — confirm no child accepts a dangerous flag from `files_modified`.
- C-9 [local→CWE-88] `vulnhunter-fix/scripts/clone_repo.sh:40,44`: `FORK_TARGET="--org
  $FORK_ORG"` expanded unquoted as `$FORK_TARGET` on `gh repo fork …`. `--fork-org` value
  starting with `--` or whitespace injects extra flags. Operator trust. Fix: pass `--org` and
  `$FORK_ORG` as separate quoted argv elements.
- C-10 [local→CWE-22/88] `vulnhunter-fix/scripts/check-scope.py:23-25,57` +
  `worktree-reset.py:55-57,107`: `_looks_like_sha_or_ref`/`_looks_like_ref` only reject
  `startswith("-")`; `check-scope`'s `..` check is logically broken
  (`".." not in value.split("..",1)[0]` inspects only the prefix). Refspecs flow into
  `git diff`/`git reset --hard <baseline> --`. Operator trust; `worktree-reset` has strong
  mitigation in `_unsafe_worktree_reason`.
- C-11 [local→CWE-1333] `vulnhunter-fix/scripts/sweep-root-causes.py:254`: runs raw regex
  strings loaded from `--patterns` over up to 1 MB of scanned-repo text
  (`MAX_SWEEP_FILE_BYTES`). Crafted patterns file = ReDoS. Local-by-convention but `--patterns`
  accepts any path; scanned text is external. Mitigated by per-file byte cap + `re.error` swallow.
