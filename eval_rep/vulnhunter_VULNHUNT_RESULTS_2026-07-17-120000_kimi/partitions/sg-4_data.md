# SG-4 Data — Fixer helper scripts

## Inputs

Script-specific CLI flags and file paths; consult individual `vulnhunter-fix/scripts/*.py` argument parsers. These are operator-driven and not exposed to unauthenticated network input.

## Entry Points

Individual `vulnhunter-fix/scripts/*.py` invocations.

## App-Specific Files

- `vulnhunter-fix/scripts/*.py`
- `vulnhunter-fix/vulnhunter_fix/graph/*.py`

## Shared Infrastructure Nodes Used

N/A.

## Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization | Attacker profile |
|---|---|---|---|---|
| Fixer scripts | NONE | NONE | NONE | Operator / CI runner. |

| Entry-point group | Attacker controls | Attacker does NOT control | Existing attacker capabilities |
|---|---|---|---|
| Fixer scripts | script CLI args and config files | git binary itself, GitHub tokens (indirectly via env) | Can run validation/gating scripts against chosen repo paths. |
