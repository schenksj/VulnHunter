# [VULN-024] Static PoC: Fork-privacy control fails open; output hardcodes `"visibility": "private"` (CWE-754/CWE-200)

Severity: Medium (Phase 2b row 24 — "conditional on gh edit failure;
silent public disclosure of exploit material")
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

No direct attacker action required — the trigger is an environmental
failure (org policy forbidding visibility changes, `gh` version without
`--accept-visibility-change-consequences`, rate limit, permission
revocation). The VICTIM of the impact is the operator whose exploit
material becomes public.

## Trace

1. ENTRY: operator runs `/vulnhunter-fix` in fork mode. The skill forks
   the target repo:
   -> vulnhunter-fix/scripts/clone_repo.sh:44
      `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" ...`
      GitHub forks default to the PARENT's visibility — public if the
      target is public.

2. PROPAGATION: the skill then attempts to make the fork private:
   -> vulnhunter-fix/scripts/clone_repo.sh:53-55
      ```bash
      # Set fork to private
      echo "Setting fork to private..."
      gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true
      ```
      `|| true` swallows ANY failure — org policy denial, API error,
      unsupported flag — and the script continues as if the fork were
      private. The actual visibility state is never re-read.

3. SINK: the script reports success with a hardcoded visibility claim:
   -> vulnhunter-fix/scripts/clone_repo.sh:98-100
      ```bash
      if [ -d "${TARGET_DIR}/${FORK_REPO_NAME}" ]; then
          echo "{\"status\": \"ok\", \"path\": \"${TARGET_DIR}/${FORK_REPO_NAME}\", \"repo\": \"${FORK_FULL}\", \"upstream\": \"${OWNER_REPO}\", \"visibility\": \"private\"}"
          exit 0
      ```
      The `"visibility": "private"` field is a literal — it is emitted
      whenever the local clone directory exists, regardless of the
      fork's real state.

4. IMPACT: the downstream deliver phase trusts the ok/private receipt
   and pushes the fix branch containing EXPLOIT DEMOS, PoCs, and
   vulnerability details to a fork that is actually PUBLIC — silent
   publication of weaponizable security material derived from
   not-yet-disclosed findings. Attacker goal achieved (for any attacker
   monitoring public forks): disclosure of exploit material without any
   action on their part.

## Verification performed

- clone_repo.sh:53-55 read: `|| true` fail-open confirmed.
- clone_repo.sh:94-104 read: hardcoded `"visibility": "private"` in the
  ok receipt; no `gh api repos/... --jq .visibility` re-read anywhere in
  the script.
- Both fork/non-fork branches read (Phase 2b CC).

See ../exploit_tests/test_vuln_024_fork_privacy.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_024_fork_privacy.py) · [Back to report](../README.md)*
