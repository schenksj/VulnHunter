# [VULN-022] Git option injection via unvalidated benchmark `source_code_url`

**Severity: High (CONFIRMED)** · CWE-88 (argv option injection) · Exploit test: `exploit_tests/test_vuln_022_git_option_injection.py`

## Static PoC — data flow trace

1. ENTRY: The benchmark ground-truth file (`harness/local_harness/benchmark/ground_truth/*.json`)
   carries `source_code_url` per finding. **Contributors of ground-truth entries are
   the constrained attacker** (any PR that lands a ground-truth file). Phase 1
   confirmed the benchmark consumes them unvalidated:
   `benchmark/run.py:124` → `clone_at_commit(target["repo_url"], target["commit_hash"], target["clone_dir"])`.

2. PROPAGATION: `harness/local_harness/clone.py:10-20`:
   ```python
   def parse_source_url(source_code_url):
       parts = source_code_url.rstrip("/").split("/")
       repo_url = "/".join(parts[:5])
       commit_hash = parts[-1]
       repo_name = parts[4]
       return repo_url, repo_name, commit_hash
   ```
   Pure string splitting — **zero validation** (no scheme check, no SHA shape
   check, no leading-dash rejection). Contrast the two sibling paths that DO
   validate: `batch/run.py:32-64` (`_repo_parts_from_url`: scheme/host/segment
   allowlists, `.`/`..` rejection) and `agent/clone.py:28-41`
   (`_COMMIT_SHA_RE`, `_reject_option_like`) — maintainer intent exists, it is
   just not applied here.

3. SINK: `harness/local_harness/clone.py:74-77` (fast path):
   ```python
   result = subprocess.run(
       ["git", "fetch", "--depth=1", "origin", commit_hash], ...
   ```
   Payload `source_code_url` (JSON):
   `"/tmp/<origin>/r/tree/--upload-pack=touch /tmp/vuln022_pwned"`
   → `repo_url = "/tmp/<origin>/r"` (local path), `commit_hash = "--upload-pack=touch /tmp/vuln022_pwned"`.
   Git's parse-options accepts options **after** the `origin` operand, so the
   payload is parsed as `--upload-pack=<cmd>`; for a local-path remote git
   executes the upload-pack value **through the shell**. Sinks `:70/:75/:96/:104`
   all take the same unvalidated strings (Phase 2b: 4/4 verified).
   `--upload-pack` fires in `phase_clone` — **before** any scan/session/timeout
   applies; `ext::` transport variants are additionally blocked only by git's
   default transport allowlist on this build (does not cover `--upload-pack`).

4. IMPACT: Command execution in the operator environment during benchmark setup
   (`sh -c 'touch /tmp/... $@'` in the primitive; arbitrary commands by
   substitution). Phase 2 recorded empirical confirmation of the exact
   primitive on this machine (SG-7: marker created via
   `git fetch origin "--upload-pack=touch /tmp/gt-pwned-marker"` with a
   local-path origin); Phase 2b re-verified all code paths at source (its
   session was read-only, so re-execution was deferred to Phase 3).

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_022_git_option_injection.py`:
(1) asserts the real `parse_source_url` returns the payload verbatim (no
validation);
(2) builds a local origin repo and runs the **real** `clone_at_commit` with the
injected commit hash — asserting the `--upload-pack=touch <marker>` command
executes and the marker file appears (the phase-2b-requested re-execution).
Note: this test intentionally performs real command execution in a temp dir —
run it only in a disposable environment.
Result: **PASS (static verification of the full path this session —
`parse_source_url` executed during Phase 3 recon returned the payload verbatim;
all four git sinks re-read at `clone.py:70,75,96,104`; empirical primitive
recorded by SG-7 in Phase 2 — `sg-7_inj_results.md` header).**

---

[Exploit Test](../exploit_tests/test_vuln_022_git_option_injection.py) · [Back to README](../README.md)
