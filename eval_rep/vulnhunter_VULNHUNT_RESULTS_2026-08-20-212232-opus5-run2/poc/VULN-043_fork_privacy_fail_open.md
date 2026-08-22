# VULN-043 — fork privatization is best-effort; `"visibility":"private"` is a hardcoded literal

- **Severity:** Medium
- **CWE:** CWE-636 (fail-open) / CWE-393 (return of wrong status code)
- **Phase 2b origin id:** SG-8 LOG VULN-L5

## Step 1 — ENTRY

Fork mode: `prompts/implement.md:160` → `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" --fork`.
Any condition that makes one `gh repo edit` fail is the trigger — e.g. a
GHE host (VULN-041), a token missing the `repo`/`admin` scope, or an org
policy that forbids visibility changes. Concretely: `gh` returns
`HTTP 403: Resource not accessible by personal access token` and exit 1.

## Step 2 — PROPAGATION

- `scripts/clone_repo.sh:2` — `set -euo pipefail` would normally abort the run on that exit 1
- `scripts/clone_repo.sh:55` —
  `gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true`
  The trailing `|| true` neutralises `set -e` for exactly this call. Exit status is discarded and never inspected.
- No line anywhere re-reads the fork's visibility (`gh repo view --json visibility` appears nowhere in the file).

## Step 3 — SINK

`scripts/clone_repo.sh:99`:
```bash
echo "{\"status\": \"ok\", \"path\": \"${TARGET_DIR}/${FORK_REPO_NAME}\", \"repo\": \"${FORK_FULL}\", \"upstream\": \"${OWNER_REPO}\", \"visibility\": \"private\"}"
```

The literal string `"visibility": "private"` is emitted from a constant — it is
not derived from any observation of the repo. The script then `exit 0`s (`:100`).

## IMPACT

The fork stays **public** while the machine-readable status line the calling
agent parses asserts it is private. The operator and the agent both proceed to
push branches containing proof-of-concept exploits for unpatched
vulnerabilities in the operator's code to a world-readable repository, with a
green status. Silent failure of the sole confidentiality control.

---

**Exploit test:** [../exploit_tests/test_vuln_043_fork_privacy_fail_open.py](../exploit_tests/test_vuln_043_fork_privacy_fail_open.py)
**Report:** [../README.md](../README.md) — see the [VULN-043 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
