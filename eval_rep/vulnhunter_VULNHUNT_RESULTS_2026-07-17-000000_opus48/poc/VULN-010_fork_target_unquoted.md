# VULN-010 — unquoted $FORK_TARGET word-splits into `gh` flags

- Severity: Low — CWE-88 (operator-input arg injection hardening)
- Sink: `vulnhunter-fix/scripts/clone_repo.sh:40, 44`
- Entry point: `--fork-org` flag / operator config.json `FORK_ORG` (trust: operator)

## Static Data Flow Trace

```
1. ENTRY: clone_repo.sh ... --fork --fork-org "victim --json name -q .x"
   -> clone_repo.sh:39-40
      FORK_TARGET="--org $FORK_ORG"          # = "--org victim --json name -q .x"

2. SINK: clone_repo.sh:44
   gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false
   $FORK_TARGET is UNQUOTED -> word-splits into separate argv tokens:
     --org victim --json name -q .x
   injecting extra gh flags beyond the intended --org value.

3. IMPACT: attacker-influenced fork org value injects arbitrary gh flags. Bounded —
   FORK_ORG is operator-supplied (trust O), so impact is a hardening gap, not a
   remote-attacker primitive.
```

## Fix
Pass the org as a single quoted token array: build `gh_args=(--org "$FORK_ORG")` and expand
`"${gh_args[@]}"`, never an unquoted string. Validate FORK_ORG as `^[A-Za-z0-9._-]+$`.
