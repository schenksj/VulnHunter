# VULN-016 Static PoC: Predictable `scan_manifest.json.tmp` written through a planted symlink

- Phase 2b: CAND-022 | CWE-59 | Severity: **Medium**
- Origins: (a) a bash-mode scan (sandboxed `ln -s`) plus injection; (b) a symlink committed to the reports repo, checked out by `--no-scan --issues` (__main__.py:997, 1081, written before `download.cleanup()` at :1085).
- Exploit test: `exploit_tests/test_vuln_016_manifest_tmp_symlink_write.py` (NOT EXECUTED; static verdict PASS, using a canary target under tmp_path)

1. **ENTRY.** `<results_dir>/scan_manifest.json.tmp` exists as a symlink to a file outside the results dir.
2. **PROPAGATION.** `_persist_manifest` runs on every exit path (__main__.py:886, 954, 995, 1072, 1081) and calls `write_manifest(results_dir, …)`.
3. **SINK.** manifest.py:102-104: `tmp_path.write_text(json.dumps(manifest…))` follows the link and truncates and overwrites the target. `os.replace(tmp_path, final_path)` (:105) then renames the *link*, so the overwritten target persists.
4. **IMPACT.** An arbitrary operator-writable file is overwritten with manifest JSON (integrity and DoS). Finding text inside the JSON can carry shell syntax into an rc file.

---

**Report footer.** Exploit test: [test_vuln_016_manifest_tmp_symlink_write.py](../exploit_tests/test_vuln_016_manifest_tmp_symlink_write.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
