# SG-5 — vulnhunter-fix shell entry points

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry points:** EP-6 `scripts/clone_repo.sh`, EP-7 `scripts/setup_worktree.sh`, EP-8 `scripts/check_repo_access.sh`, EP-9 `scripts/detect_mode.sh`

These are **shell scripts** — audit for word splitting, unquoted expansion, `eval`, command substitution, argv option injection, and path traversal. Read them in full; they are short.

## File scope (all under `vulnhunter-fix/`)

`scripts/clone_repo.sh`, `scripts/setup_worktree.sh`, `scripts/check_repo_access.sh`, `scripts/detect_mode.sh`, and the `collaborators.json` it reads.

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 58 | Shell positionals | `scripts/clone_repo.sh:8-9,20-21` | `REPO_URL`, `TARGET_DIR`, `FORK_ORG`, `FORK_PREFIX` | **U** |
| 59 | Env vars | `scripts/clone_repo.sh:15,26`; `check_repo_access.sh:13` | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | E |
| 60 | Config file | `scripts/clone_repo.sh:61-68` | `collaborators.json` → `username`, `role` | P |
| 61 | Shell positionals | `scripts/setup_worktree.sh:26-28` | `KEY` (validated `:32`), `SLUG` (sanitized `:46`), **`BASE_BRANCH` (unvalidated)** | **U** |
| 62 | Shell positional | `scripts/check_repo_access.sh:8` | `REPO_URL` → `OWNER_REPO` (via `sed`) | **U** |
| 63 | Env/positional + git origin | `scripts/detect_mode.sh:41-42,50` | `TARGET_REPO`, `RESULTS_PATH`, `ORIGIN` | **U** |

## Sinks reached

SK-10/11/12 (`gh repo fork`, `gh api user`, `gh repo edit`×2, inline python `gh api collaborators`, `git clone`), SK-13 (`gh api repos/<owner_repo>`), SK-14 (`git rev-parse`, append to `.git/info/exclude`, `git worktree prune`, `git fetch`, `git worktree add`), SK-74 (`git rev-parse`, `git remote get-url origin`, prints `key=value`).

## Recon leads for this partition (verify independently — do not assume)

- **`setup_worktree.sh:107`** — `BASE_BRANCH` is explicitly noted as **unvalidated** while `KEY` (`:32`) and `SLUG` (`:46`) are validated/sanitized. It reaches `git fetch` / `git worktree add` argv with no option-injection guard. This is the strongest lead in the partition (CWE-88 / CWE-78).
- `clone_repo.sh:61-68` runs an **inline python** block against `collaborators.json` — check how `username`/`role` are interpolated into that python source and into the `gh api` call.
- `check_repo_access.sh:8` derives `OWNER_REPO` from `REPO_URL` **via `sed`** — check whether the sed expression can be escaped, and whether the result is interpolated into an API path unquoted.
- `detect_mode.sh:41-42,50` prints `key=value` lines that a caller likely `eval`s or sources — grep for the consumer. If `RESULTS_PATH`/`ORIGIN` can contain newlines or `$(...)`, injected `key=value` lines may reach an evaluating consumer.
- Check every script for `set -u` / `set -e` / `IFS` hygiene and for unquoted `$VAR` in argv position.
