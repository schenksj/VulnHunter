# [VULN-038] `BASE_BRANCH` git option injection in `setup_worktree.sh`

**Severity: Medium (CONFIRMED)** · CWE-88 · Exploit test: `exploit_tests/test_vuln_038_base_branch_injection.py`

## Static PoC — data flow trace

1. ENTRY: `setup_worktree.sh <key> <slug> [base_branch]` is invoked by the fix
   skill (`implement.md:30`) — the optional `$3` base-branch argument is
   chosen by the skill LLM session, which runs over untrusted issue/report
   content (prompt-injection-steerable; the taint requires the LLM to pass the
   optional argument).

2. PROPAGATION: `setup_worktree.sh:28` takes `$3` with **no validation**
   (KEY is hex-checked at `:32`; SLUG is sanitized at `:46`; BASE_BRANCH has
   nothing between `:28` and the git sinks).

3. SINK: `setup_worktree.sh:106-107`:
   ```bash
   if ! git -C "$REPO_ROOT" show-ref --verify --quiet "refs/heads/${BASE_BRANCH}"; then
       git -C "$REPO_ROOT" fetch origin "$BASE_BRANCH:$BASE_BRANCH" >/dev/null 2>&1 || true
   fi
   ```
   Payload `BASE_BRANCH="--upload-pack=touch /tmp/vuln038_pwned"` makes the
   fetch argv `git fetch origin "--upload-pack=touch /tmp/…:--upload-pack=touch /tmp/…"`
   — a single leading-dash operand that git's parse-options consumes as
   `--upload-pack=<cmd>`; for a local-path `origin` git executes the value
   **through the shell** (`sh -c '<value> "$@"'`). The `git worktree add` sink
   at `:109` is option-inert (Phase 2b), but the fetch sink fires first.
   (An `https://` origin degrades this to an inert error — hence Medium, not
   High. Phase 2 recorded empirical marker-file confirmation of this exact
   primitive by the SG-7 agent on this machine.)

4. IMPACT: Command execution in the operator environment (constrained: steered
   `$3` + non-https origin remote — e.g. the fork/clone layouts this same
   script family produces with local-path remotes).

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_038_base_branch_injection.py` creates a real git repo
with a local bare `origin`, runs the **real** `setup_worktree.sh` with
`BASE_BRANCH="--upload-pack=touch <marker>"`, and asserts the marker file is
created (the phase-2b-requested re-execution). WARNING: performs real (benign)
command execution in temp dirs. Result: **PASS (static verification — sinks
re-read at `:107` and `:109`; validation gap between `:28` and the sinks;
Phase 2 empirical marker confirmation recorded in `phase2b_output.md`).**

---

[Exploit Test](../exploit_tests/test_vuln_038_base_branch_injection.py) · [Back to README](../README.md)
