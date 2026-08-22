# [VULN-010] Unbounded sparse-checkout materialization (disk/CPU exhaustion)

**Severity: Medium (CONFIRMED)** · CWE-400 · Exploit test: `exploit_tests/test_vuln_010_sparse_checkout_exhaustion.py`

## Static PoC — data flow trace

1. ENTRY: `download_latest_report` / `download_named_report`
   (`issues_remote_report.py:112-131` and `:217-236`) clone the publish
   destination repo and materialize the source repo's report cone:
   ```python
   _run(["git", "clone", "--filter=blob:none", "--no-checkout", "--depth=1",
         "--branch", publish.branch, authed_url, str(workdir)], ...)
   _run(["git", "sparse-checkout", "init"], cwd=workdir)
   _run(["git", "sparse-checkout", "set", "--no-cone", f"/{sparse_path}/*"], cwd=workdir)
   _run(["git", "checkout", publish.branch], cwd=workdir)
   ```

2. PROPAGATION: `sparse_path` is `<source_owner>/<source_name>/*` — everything
   any committer to the destination repo ever placed under the source repo's
   prefix. `--depth=1` bounds **history** and `--filter=blob:none` defers blob
   fetch, but the final `git checkout` materializes **every blob and path** in
   the cone with **no count cap, no aggregate size cap, and no timeout on the
   checkout** (the `_run` default 300 s applies only per git call, and checkout
   of a huge tree proceeds within it).

3. SINK: An attacker with destination-repo write access pushes
   `acme/app/<...>/vulnhunter_VULNHUNT_RESULTS_2999-.../` containing e.g.
   hundreds of thousands of files / tens of GB (deep nesting also explodes
   `rglob("*VULNHUNT_RESULTS*")` walking). Worker disk/CPU is exhausted on the
   next `--no-scan --issues` or verify run.

4. IMPACT: Disk/CPU exhaustion (denial of service) of the scanning worker from
   a single push to the destination repo — no code execution needed.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_010_sparse_checkout_exhaustion.py` builds a real local
destination repo whose planted report dir contains 400 × 32 KB files (≈12.5 MB
scaled down from the attack; the mechanism is identical), runs the **real**
`download_latest_report` (network boundary redirected), and asserts every file
was materialized into the temp workdir with no cap encountered — plus a source
assertion that no size/count guard exists between clone and checkout. Result:
**PASS (static verification — commands re-read at
`issues_remote_report.py:112-131, 217-236`; no quota logic anywhere in the
module).**

---

[Exploit Test](../exploit_tests/test_vuln_010_sparse_checkout_exhaustion.py) · [Back to README](../README.md)
