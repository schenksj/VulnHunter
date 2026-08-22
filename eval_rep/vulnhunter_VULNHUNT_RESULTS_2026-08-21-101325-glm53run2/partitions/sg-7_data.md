# Partition SG-7 — vulnhunter-fix lint/validators (merged, low risk)

## Scan context

- **Repo root (codebase under audit):** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability:** PRODUCTION — invoked by the `/vulnhunter-fix` skill via Bash; `install.sh` copies these scripts into `~/.claude/skills/vulnhunter-fix`.
- **Scan mode:** read-only. The Bash tool is unavailable — use Read/Grep/Glob/Write only.
- **Exclusions:** `vulnhunter-fix/tests/**` is TEST CODE — out of scope.
- **Coverage note:** input #39 is also assigned to SG-6; aggregation dedups. This partition exists because these validators share one input class and one risk profile — do not skip them, but calibrate expectations: they are gate/lint scripts, not network services.

## Assigned input (#39)

Trust levels: **local** = requires shell on the operator workstation.

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 39 | CLI args to fix scripts | vulnhunter-fix/scripts/*.py `argparse` (`--repo-root`, `--results-dir`, `--graph`, `--body`, ...) | paths and flag values | fix-skill scripts | local |

Note: these scripts also READ files named by those args (findings JSON, PR bodies, repo trees) — treat the *file contents* as 2nd-order scan output per the SG-6 threat model when tracing what the args select.

## File scope

**Entry point group:** fix-skill validator/lint scripts (invoked individually via Bash by the skill).

**App-specific files** (paths relative to repo root — all under vulnhunter-fix/scripts/):
- validate-finding.py, validate-fix-plan.py, validate-result.py, validate-triage.py, validate-verification.py, validate_findings_draft.py, validate_pr_body.py
- check-body-completeness.py, check-committed-test-naming.py, check-idempotency.py, check-scope.py, check-severity-mask.py
- anti-merge-check.py
- cluster_score.py, compute-completeness-tier.py
- crypto-trust-chain-checkers.py
- heading-sync-lint.py, prompt-lint.py, safe-phrase-sync-lint.py, worker-preamble-sync-lint.py
- issue_intake.py
- language-detect.py
- parse-tier-judgment.py
- pr-body-check.py

**Shared nodes used:** none (self-contained).

## Threat model (Phase 1)

No entry point enforces, binds, or authorizes an *inbound* caller.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| vulnhunter-fix scripts | NONE | NONE | NONE |

- **Attacker profile:** any local process executor (controls #39); file contents read by the scripts derive from scan output (2nd-order — see SG-6).
- **Attacker controls:** #39 (local executor); file contents selected by those args (2nd-order).
- **Attacker does NOT control:** operator credentials, the scripts' own code.
- **Existing attacker capabilities (Gate 3 baseline):** can cause chosen paths/values to reach the validators and can cause scan-derived file content to be parsed by them. Downstream operations (file reads/writes, exit-code gating of delivery decisions) remain subject to standard gate evaluation.
