# VULN-041 — `VULNFIX_GH_HOST` not propagated to privacy / ACL / clone calls

- **Severity:** Medium
- **CWE:** CWE-1188 (insecure default) / CWE-668 (exposure of resource to wrong sphere)
- **Phase 2b origin id:** SG-8 LOG VULN-L3

## Step 1 — ENTRY (operator config, unauthenticated-class outcome)

Operator runs the skill against a GitHub Enterprise install:

```
VULNFIX_GH_HOST=github.corp.example.com
TARGET_REPO=https://github.corp.example.com/acme/payments
```

`prompts/implement.md:160` invokes `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" --fork`.

## Step 2 — PROPAGATION

- `scripts/clone_repo.sh:26` — `GH_HOST="${VULNFIX_GH_HOST:-github.com}"` → `GH_HOST=github.corp.example.com`
- `scripts/clone_repo.sh:44` — **only** call that exports it:
  `GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" ...` → fork created on GHE ✅

## Step 3 — SINKS (host lost)

| file:line | literal command | host actually used |
|---|---|---|
| `scripts/clone_repo.sh:50` | `gh api user --jq '.login'` | github.com |
| `scripts/clone_repo.sh:55` | `gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences` | github.com |
| `scripts/clone_repo.sh:58` | `gh repo edit "$FORK_FULL" --enable-issues` | github.com |
| `scripts/clone_repo.sh:80-88` | `subprocess.run(["gh","api", f"repos/{fork_full}/collaborators/{user}", "-X","PUT", ...])` | github.com |
| `scripts/clone_repo.sh:96` | `git clone --depth 1 "https://github.com/${FORK_FULL}.git"` | **hardcoded** `https://github.com/` |

The literal that reaches the sink at `:96` is
`https://github.com/alice/payments.git` — a public github.com URL — while the
fork actually lives at `github.corp.example.com/alice/payments`.

## IMPACT

On any GHE deployment the fork created at `:44` is **never privatized** (`:55`
targets the wrong host and is additionally suppressed by `|| true`), so the
fork — which will carry branches containing working exploit code for the
operator's private codebase — remains at its default visibility. `:99` still
prints `"visibility": "private"`. The clone at `:96` either fails or, worse,
silently clones an unrelated same-named github.com repo, so the fixes are
authored against attacker- or third-party-controlled source.

---

**Exploit test:** [../exploit_tests/test_vuln_041_gh_host_not_propagated.py](../exploit_tests/test_vuln_041_gh_host_not_propagated.py)
**Report:** [../README.md](../README.md) — see the [VULN-041 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
