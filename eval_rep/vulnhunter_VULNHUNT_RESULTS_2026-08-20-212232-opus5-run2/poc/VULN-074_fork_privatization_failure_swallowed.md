# VULN-074 — Fork privatization failure swallowed by `|| true`, then reported as success

- **Severity:** Medium
- **CWE:** CWE-390 (Detection of Error Condition Without Action) / CWE-703
- **Phase 2b origin:** SG-11 NAV VULN-SG11-006 (phase2b_output.md:382)

## Static Data Flow Trace

### Step 1 — ENTRY (attacker/environment-controlled condition)
`gh repo edit --visibility private` fails. Concretely reachable without any
attacker at all: the token lacks the `repo` scope, the org enforces
"members cannot change repository visibility", or GitHub returns
`HTTP 403 {"message": "Visibility change is disabled for this organization"}`.
The forked repository therefore remains **public** — it is a fork of a public
upstream, so the default visibility is public.

### Step 2 — PROPAGATION: exit status discarded
`vulnhunter-fix/scripts/clone_repo.sh:55`
```sh
  gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true
```
`|| true` forces the pipeline status to `0`. There is no `if !`, no captured
`$?`, and no read-back (`gh repo view --json visibility`) anywhere in the file.

### Step 3 — PROPAGATION: script continues unconditionally
`vulnhunter-fix/scripts/clone_repo.sh:58` enables issues, `:60-91` grants the
collaborator ACLs (see VULN-073), `:96` clones the fork. Nothing consults the
visibility state.

### Step 4 — SINK: hardcoded success literal returned to the caller
`vulnhunter-fix/scripts/clone_repo.sh:99`
```sh
    echo "{\"status\": \"ok\", \"path\": \"...\", \"repo\": \"${FORK_FULL}\", \"upstream\": \"${OWNER_REPO}\", \"visibility\": \"private\"}"
```
The string `"visibility": "private"` is a **literal**, not derived from any
observation. The caller is affirmatively told the confidentiality control
succeeded, and the script exits `0` (`:100`).

Note `:58` (`--enable-issues`) also uses `|| true`, but it is not a
confidentiality control — `:55` is the only one.

## IMPACT
The pipeline pushes fix branches and PR bodies — which enumerate the target's
vulnerabilities, including those not yet patched upstream — into a repository
that is still world-readable, while reporting `"visibility": "private"` to its
caller and to the operator. This is a pre-disclosure leak of unpatched
vulnerability detail with an affirmative false assurance layered on top.

## Fix strategy

**Strategy.** Fail closed on the privatization step: check its exit status, read back
the actual visibility from GitHub, and abort before any clone/push/ACL work if the
fork is not private — and never emit a visibility claim that was not observed.

**Files to change.**
- `vulnhunter-fix/scripts/clone_repo.sh:55` — drop `|| true`; wrap in
  `if ! gh repo edit ... ; then echo '{"status":"error",...}'; exit 1; fi`.
- `vulnhunter-fix/scripts/clone_repo.sh:56` (new) — read back:
  `VIS="$(gh repo view "$FORK_FULL" --json visibility --jq .visibility)"` and
  `[ "$VIS" = "PRIVATE" ] || { echo error JSON; exit 1; }`.
- `vulnhunter-fix/scripts/clone_repo.sh:60-96` — gate the ACL grant and the clone on
  that verified state so nothing is pushed into a public fork.
- `vulnhunter-fix/scripts/clone_repo.sh:99` — replace the hardcoded
  `\"visibility\": \"private\"` with the observed `$VIS` value.
- Consider `set -euo pipefail` at the top of the script so future control steps
  cannot silently fail the same way.

**Why this works.** Two root causes compound here: an unchecked side effect, and a
success report that is asserted rather than measured. Verifying by read-back makes
the control's outcome an observed fact, and threading that fact into both the abort
decision and the JSON means the caller can never again be told `private` about a
public repository — regardless of *why* the edit failed.

---

**Exploit test:** [../exploit_tests/test_vuln_074_fork_privatization_failure_swallowed.py](../exploit_tests/test_vuln_074_fork_privatization_failure_swallowed.py)
**Report:** [../README.md](../README.md) — see the [VULN-074 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
