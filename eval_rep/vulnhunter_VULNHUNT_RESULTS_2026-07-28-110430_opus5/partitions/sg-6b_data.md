# SG-6b — fix standalone validators, `worktree-reset.py`, delivery/lint utilities

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

SG-6 was marked **DEPTH-SPLIT** in recon. This is half (b): the **standalone validators, the destructive worktree-reset tool, and the merged SG-10 delivery/lint utilities**. Half (a) — `run-gates.py` and the dispatched gate scripts — is `sg-6a_data.md`; do not audit those files here.

**Entry point:** EP-11 (`worktree-reset.py`, `parse-tier-judgment.py`, `validate-*.py`) plus the `vulnhunter_fix/delivery.py` library API.

## File scope (all under `vulnhunter-fix/`)

`scripts/worktree-reset.py`, `scripts/parse-tier-judgment.py`, `scripts/validate_findings_draft.py`, `scripts/validate-finding.py`, `scripts/validate-result.py`, `scripts/validate-fix-plan.py`, `scripts/validate-triage.py`, `scripts/prompt-lint.py`, `scripts/heading-sync-lint.py`, `scripts/safe-phrase-sync-lint.py`, `scripts/worker-preamble-sync-lint.py`, `vulnhunter_fix/delivery.py`
Shared nodes: `_skill_bootstrap.py`, `references/*-schema.json`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 66 | CLI args | `scripts/worktree-reset.py:144-149` | `--worktree --branch-baseline --vuln-id --reason --repo-work-root` | P/M |
| 70 | LLM stdout / `--in` file | `scripts/parse-tier-judgment.py:96,101` | `primary`, `sidecar` (schema-validated) | M |
| 71 | LLM JSON artifacts | `scripts/{validate_findings_draft.py:139, validate-finding.py, validate-result.py, validate-fix-plan.py, validate-triage.py}` | `payload` (schema-validated) | M |
| 77 | Env var | `scripts/_skill_bootstrap.py:52,56` | `VULNFIX_SKILL_REEXEC` (re-exec guard) | E |

SG-10 (merged here) has **no external inputs** — `delivery.py` and the four `*-lint.py` scripts are library/lint surfaces. Audit them for sinks reachable from the inputs above or from their own file/argv handling; if no input reaches them, record NO-MATCH with that reasoning.

## Recon leads for this partition (verify independently — do not assume)

- **`worktree-reset.py` is destructive** (SK-18/SK-42): `_unsafe_worktree_reason` (3× `git rev-parse`) → `git status` → **`git reset --hard`** → **`git clean -fdx`** → append `retry_log.jsonl`. The safety check is the only thing standing between an attacker-influenced `--worktree` value and irreversible deletion of an arbitrary directory tree. Audit `_unsafe_worktree_reason` closely: does it normalize the path, resolve symlinks, and verify containment under `--repo-work-root` **before** the reset? Is it fail-closed if `git rev-parse` errors? Can `--branch-baseline` inject a git option?
- `--reason` / `--vuln-id` are appended to `retry_log.jsonl` — check for log injection (newlines) and for whether a later consumer parses that file.
- `#70`/`#71` are described as schema-validated. **Verify the schema actually constrains the dangerous fields** — `jsonschema` with a permissive schema (no `type`, no `pattern`, `additionalProperties: true`) is not validation. Read the referenced `references/*-schema.json` files and check whether path/identifier fields are constrained, then trace where the validated payload is used.
- `_skill_bootstrap.py:52-57` import-time `os.execv` guarded only by `VULNFIX_SKILL_REEXEC` — evaluate fail-open behavior and how the re-exec interpreter path is derived.
- `delivery.py` — if it shells out to `gh`/`git` to open PRs or issues, audit those argv constructions and any body content interpolation.
