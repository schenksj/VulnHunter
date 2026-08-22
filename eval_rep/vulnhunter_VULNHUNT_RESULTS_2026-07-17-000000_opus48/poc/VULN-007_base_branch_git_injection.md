# VULN-007 — unguarded BASE_BRANCH git option injection in setup_worktree.sh

- Severity: Medium — CWE-88
- Sink: `vulnhunter-fix/scripts/setup_worktree.sh:107, 109`
- Entry point: `BASE_BRANCH` ($3) — attacker-derived target-repo default branch name

## Static Data Flow Trace

```
1. ENTRY: setup_worktree.sh <key> <slug> "--upload-pack=touch /tmp/pwned"
   -> setup_worktree.sh:28  BASE_BRANCH="${3:-}"
   Only KEY (:32 regex) and SLUG (:46 sanitize) are validated. BASE_BRANCH is NOT.

2. SINK: setup_worktree.sh:107 (branch not present locally path)
   git -C "$REPO_ROOT" fetch origin "$BASE_BRANCH:$BASE_BRANCH"
   argv element = "--upload-pack=touch /tmp/pwned:--upload-pack=touch /tmp/pwned"
   colon-suffix limits the clean --upload-pack form, but:
   :109  git -C "$REPO_ROOT" worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"
   BASE_BRANCH is a standalone argv element -> leading-dash operand is parsed as an
   option to `git worktree add` (e.g. "--" / "-f" / unknown flag) → operand injection.

3. IMPACT: git option injection on the operator/CI host during fix-worktree setup.
```

## Fix
Validate BASE_BRANCH as a git ref (`git check-ref-format --branch "$BASE_BRANCH"` and/or
`^[A-Za-z0-9._/-]+$`, reject leading dash); pass it after `--` where the git subcommand
supports it. Reject empty/dash-leading values before line 106.
