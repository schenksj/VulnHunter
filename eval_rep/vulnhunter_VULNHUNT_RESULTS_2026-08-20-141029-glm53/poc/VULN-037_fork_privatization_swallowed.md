# [VULN-037] Fork privatization failure swallowed; JSON hardcodes `private`

**Severity: Medium (CONFIRMED)** · CWE-755 / CWE-1188 · Exploit test: `exploit_tests/test_vuln_037_fork_privatization_swallowed.py`

## Static PoC — data flow trace

1. ENTRY: `/vulnhunter-fix` fork mode runs
   `vulnhunter-fix/scripts/clone_repo.sh <url> <dir> --fork`
   (`implement.md:160`). The fork is supposed to become **private** before
   working exploit code is committed to it.

2. PROPAGATION: `clone_repo.sh:44` creates the fork with
   `GH_HOST="$GH_HOST" gh repo fork ...`, but the privatization and
   issue-enable calls at `:55` and `:58` run **without** `GH_HOST`, and the
   clone at `:96` hardcodes `https://github.com/${FORK_FULL}.git`. With the
   documented GHE knob `VULNFIX_GH_HOST` set
   (README.md:111, SKILL.md:389), the fork exists on the GHE host while
   `gh repo edit` targets github.com → **404** on a nonexistent repo.

3. SINK: `clone_repo.sh:55`:
   ```bash
   gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true
   ```
   The `|| true` **swallows the failure** (GHE 404, rate-limit, policy — any
   cause), and the success JSON at `:99` hardcodes the claim:
   ```json
   {"status": "ok", ..., "visibility": "private"}
   ```

4. IMPACT: Working exploit code for unfixed vulnerabilities is pushed to a
   fork that **stays public** (internet-readable on github.com / the GHE
   host) while the operator is told it is private. No active attacker needed;
   on plain github.com any transient `repo edit` failure produces the same
   deception. (This finding also folds the GHE GH_HOST non-propagation
   inconsistency — `:50/:55/:58/:96` vs `:26/:44` — recorded as VULN-036's
   aggravating path in Phase 2b.)

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_037_fork_privatization_swallowed.py` runs the **real**
`clone_repo.sh --fork` with stubbed `gh`/`git` on PATH (the stub `gh` fails
the `--visibility private` edit and logs every call's `GH_HOST`; the stub
`git` makes the clone succeed). Asserts: (a) the script exits 0 and prints
`"visibility": "private"` **even though the privatization call failed**;
(b) under `VULNFIX_GH_HOST=ghe.corp.example`, `gh repo fork` ran with the GHE
host but both `gh repo edit` calls ran without it (github.com), and the clone
URL was hardcoded to github.com — the deterministic 404 path.
Result: **PASS (static verification — `|| true` re-read at `:55`; JSON
hardcode at `:99`; GH_HOST deltas at `:26/:44` vs `:50/:55/:58/:96`).**

---

[Exploit Test](../exploit_tests/test_vuln_037_fork_privatization_swallowed.py) · [Back to README](../README.md)
