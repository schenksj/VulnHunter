# VULN-028 Static PoC: A `..`/`.` repo basename resolves the clone target outside the clone base

- Phase 2b: CAND-001 | CWE-22 | Severity: **Low** (downgraded; the URL comes from the operator CLI)
- Exploit test: `exploit_tests/test_vuln_028_dotdot_repo_basename.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The scan URL is `https://github.com/org/..` (op-cli, __main__.py:902). Verify hints reach the same code at verify_resolve.py:148/180/188.
2. **PROPAGATION.** clone.py:44-53 `_derive_repo_name`: the path's last segment `..` survives the `[^A-Za-z0-9._-]` filter. `…/..git` yields `.`.
3. **SINK.** clone.py:81 sets `target = base / ".."`. `target.exists()` is always True (:83), so:
   - without `--re-clone`, :86 returns the parent dir as the "clone";
   - with `--re-clone`, :88 runs `shutil.rmtree(base/"..")`.
4. **IMPACT.** Either the parent of the clone base is deleted, or an arbitrary operator directory becomes the scan cwd and publish source.

---

**Report footer.** Exploit test: [test_vuln_028_dotdot_repo_basename.py](../exploit_tests/test_vuln_028_dotdot_repo_basename.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
