# [VULN-041] `stage_report` copytree follows attacker-planted symlinks (host-file disclosure into verify session)

**Severity: High (CONFIRMED)** · CWE-59 / CWE-22 · Exploit test: `exploit_tests/test_vuln_041_stage_report_symlink.py`
*Discovered by Phase 3d sweep (RC-5 pattern: unsandboxed copytree of attacker-influenced trees).*

## Static PoC — data flow trace

1. ENTRY: `--mode=verify` stages the report named by the issue's
   `vulnhunt-results-dir` marker (`verify.py:323-328` →
   `verify_resolve.stage_report:201-255`). The report content comes from the
   publish destination repo via `download_named_report`
   (`issues_remote_report.py:169-284`) — writable by the destination-repo
   writer, the documented threat actor of VULN-009/010/016. **Git trees can
   store symlinks**, and the sparse checkout (`:217-236`) materializes them.

2. PROPAGATION: `verify_resolve.py:247-253` copies the downloaded tree into
   the verify scratch:
   ```python
   target = destination_dir / results_dir_name
   if target.exists():
       shutil.rmtree(target)
   shutil.copytree(downloaded.path, target)     # default symlinks=False → FOLLOWS
   ```
   `shutil.copytree` without `symlinks=True` **dereferences** every symlink in
   the source tree, reading the target through the agent process's (operator,
   unsandboxed) privileges. No symlink refusal, no containment check, no
   path-allowlist exists between the checkout and the copy. The in-code
   accepted-risk docstring (`:218-232`) covers marker authenticity and name
   traversal only — not symlink dereference.

3. SINK: the dereferenced content lands at `run_dir/report/...` — inside the
   verify session's working tree (`cwd=run_dir`, `verify.py:834`), where
   `_VERIFY_ALLOWED_TOOLS` includes Read. The planted report README steers the
   session (VULN-005-class steering) to read/quote the "PoC material"; verdict
   comments and audit records are posted under the operator identity
   (`verify_post.py`). The read itself happens in the **agent process** —
   outside the Claude Code sandbox — so it does **not** depend on the VULN-004
   `denyRead` gap and survives a hardened (`/home`-denying) Linux deployment.

4. IMPACT: arbitrary operator-readable host-file disclosure (e.g. the whole
   `~/.ssh` directory via one planted symlink `poc/loot -> /Users/victim/.ssh`)
   into the verify pipeline and out through the operator's GitHub identity.
   Same actor and trust boundary as VULN-009/016 (destination-repo write
   access); those findings give integrity attacks (fabricated reports) — this
   adds a **confidentiality** breach they do not provide.

## Empirical result (this machine)

`exploit_tests/test_vuln_041_stage_report_symlink.py` builds a real local git
destination repo whose marker-named report dir contains `poc/loot` — a symlink
to a victim secret directory **outside** the repo — then runs the **real**
`verify_resolve.stage_report` (only `inject_token`/`get_github_token`
redirected to the local repo; clone, sparse-checkout, checkout, and copytree
all execute for real). Assertions: the victim key file's content appears at
`<staged>/poc/loot/id_rsa`, and the staged entry is a regular file, not a
symlink (the copytree followed it).
Result: **PASS — both tests passed on this machine** (run:
`vulnhunter-agent/.venv/bin/python test_vuln_041_stage_report_symlink.py`).

## Gate record

- **Gate 0**: staging the report is by design; dereferencing symlinks *out of*
  the staged tree into operator-private paths is not (nothing in the design
  intends the report tree to reach outside the destination repo's content).
- **Gate 1**: production-reachable — `verify.py:323` on every `--mode=verify`.
- **Gate 2a**: attacker-controlled — destination-repo writer commits the
  symlink (git supports symlink objects; checkout materializes them).
- **Gate 2b**: no defense — `copytree` default `symlinks=False`; no
  containment check in `stage_report` (empirically verified by the test).
- **Gate 3**: new capability — arbitrary operator-readable file read + exfil
  under operator identity for the destination-repo writer; NOT subsumed by
  VULN-004 (that gap is sandbox-side and closed on hardened Linux
  deployments; this read is unsandboxed) nor by VULN-009/016 (integrity-only).

## Proposed fix

`verify_resolve.stage_report`: copy with `shutil.copytree(src, dst,
symlinks=True)` (or refuse symlinks outright), then assert
`Path(staged).resolve().is_relative_to(destination_dir.resolve())` before
returning. Mirror the guard in `publish.py:343` and
`harness/local_harness/batch/utils.py:73` (same default-`symlinks` copytree
shape — see sweep triage RC-5 for why those two are subsumed today but should
be hardened together).

---

[Exploit Test](../exploit_tests/test_vuln_041_stage_report_symlink.py) · [Back to README](../README.md)
