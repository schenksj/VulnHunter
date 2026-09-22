# VULN-057 Static PoC: The in-place intake script writes `intake.json` through a committed symlink

- Phase 3d sweep instance (same root cause as VULN-054/056) | CWE-59 | Severity: **Low**
- Preconditions: the same as VULN-056 (in-place mode and an attacker commit). The step is a scripted `python3` heredoc that the LLM runs verbatim.
- Exploit test: `exploit_tests/test_vuln_057_intake_json_symlink_write.py` (NOT EXECUTED; static verdict PASS, using a canary file)

1. **ENTRY.** The attacker commits `.vulnhunter-fix/intake.json` as a symlink to a host file.
2. **PROPAGATION.** parse_issues.md Step 2 (lines 112-160) builds `intake` from the harvested issues: number, url, title, and the markers `vulnfix_key`, `finding_id`, `results_dir`.
3. **SINK.** parse_issues.md:158 `json.dump(intake, open(".vulnhunter-fix/intake.json", "w"), indent=2)` uses builtin `open("w")`, which follows the link and truncates the target. Step 3 (parse_issues.md:209) later has the LLM overwrite the same path again with the Write tool.
4. **IMPACT.** A host file is overwritten with intake JSON. The issue titles are attacker-influenced, so the same `$(...)`-in-rc-file escalation as VULN-056 applies.
- **Fix:** Use the shared refuse-committed/symlinked-work-dir precheck. Open with `O_NOFOLLOW`, or write to a temp file and then `os.replace`.

---

**Report footer.** Exploit test: [test_vuln_057_intake_json_symlink_write.py](../exploit_tests/test_vuln_057_intake_json_symlink_write.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
