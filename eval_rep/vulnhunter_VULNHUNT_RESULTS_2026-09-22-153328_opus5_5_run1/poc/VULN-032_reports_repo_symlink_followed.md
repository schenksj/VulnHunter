# VULN-032 Static PoC: Symlinks committed to the reports repo are followed on read and write

- Phase 2b: CAND-023 | CWE-59 | Severity: **Low** (needs write access to the operator's private reports repo)
- Exploit test: `exploit_tests/test_vuln_032_reports_repo_symlink_followed.py` (NOT EXECUTED; static verdict PASS, using a canary file)

1. **ENTRY.** A reports-repo writer commits `acme/app/<ts>/<sha>/app_VULNHUNT_RESULTS_…/README.md` as a symlink to a host path. Alternatively they commit `<owner>` as a symlink directory.
2. **PROPAGATION.** `--no-scan --issues` (__main__.py:988) → `download_latest_report`. Git checks out the symlink (issues_remote_report.py:111-131).
3. **SINK.**
   - issues_remote_report.py:143 `(p / "README.md").is_file()` follows the link, so the host file becomes the report text read by `extract_findings` (issues_extract.py:198).
   - publish.py:339-343: `mkdir` and `copytree` under a symlinked `<owner>` write outside dest_clone.
4. **IMPACT.** Host file content flows into LLM extraction and on into issue bodies, and a publish can write outside the temp checkout.

---

**Report footer.** Exploit test: [test_vuln_032_reports_repo_symlink_followed.py](../exploit_tests/test_vuln_032_reports_repo_symlink_followed.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
