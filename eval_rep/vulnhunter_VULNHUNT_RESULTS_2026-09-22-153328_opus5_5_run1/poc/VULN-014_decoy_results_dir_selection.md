# VULN-014 Static PoC: A decoy `*_VULNHUNT_RESULTS_*` dir wins results selection and stays pinned as "latest"

- Phase 2b: CAND-020 | CWE-345 | Severity: **Medium**
- Preconditions: prompt injection steers the scan agent's auto-approved Write (VULN-004 policy) to create a dir.
- Exploit test: `exploit_tests/test_vuln_014_decoy_results_dir_selection.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The injected agent writes `zzz_VULNHUNT_RESULTS_x/README.md` into the clone, or nested inside the real results dir.
2. **PROPAGATION.**
   - runner.py:714 sets `results_dir = _find_results_dir(clone_dir)`. runner.py:236-244 picks the newest-mtime dir whose name *contains* `_VULNHUNT_RESULTS_`, ignoring the pre-created `results_dir` (runner.py:565).
   - A nested decoy is copied along with the real dir by publish.py:343.
3. **SINK.** issues_remote_report.py:140-152 `max(candidates, key=lambda p: p.name)` over `rglob("*VULNHUNT_RESULTS*")` at any depth. The `zzz…` name sorts after every genuine `<repo>_VULNHUNT_RESULTS_<tag>_<ts>` name.
4. **IMPACT.** Every later `--no-scan --issues` run on that repo uses the attacker's README, even after clean re-scans. Forged findings or a forged clean result persist beyond the injected scan.

---

**Report footer.** Exploit test: [test_vuln_014_decoy_results_dir_selection.py](../exploit_tests/test_vuln_014_decoy_results_dir_selection.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
