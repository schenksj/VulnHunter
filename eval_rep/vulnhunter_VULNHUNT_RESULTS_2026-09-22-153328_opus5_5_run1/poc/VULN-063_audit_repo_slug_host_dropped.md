# VULN-063 Static PoC: The audit/findings `repo_slug` drops the host, so a foreign-host scan is recorded as the victim repository

- Phase 3d sweep instance (root cause of VULN-013: the host is dropped when deriving `owner/repo`) | CWE-706 / CWE-345 | Severity: **Low**
- Preconditions: the same as VULN-013, an attacker who can supply scan targets (a queue-fed orchestrator), with audit enabled.
- Exploit test: `exploit_tests/test_vuln_063_audit_repo_slug_host_dropped.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The scan target is `https://git.attacker.example/victim-org/app`, which is cloned with no host allow-list (clone.py:79-121).
2. **PROPAGATION.**
   - runner.py:570 `_git_context(clone_dir)` → `_git_repo_url` (runner.py:296-300) → `_normalize_repo_url` gives `https://git.attacker.example/victim-org/app`.
   - runner.py:571 `_repo_slug_from_url` (runner.py:331-345) keeps only the last two path segments. The result is `victim-org/app`.
3. **SINK.**
   - `repo_slug` is stamped on `scan_started`, `scan_completed` and every finding event (runner.py:578, 595, 623, 751, 850 → audit.py:381-387, 766).
   - It is also passed as `audit_repo_slug` through the issues stage.
   - The audit records carry no host or repo URL (audit.py has no `repo_url` field), so a consumer cannot tell the two repositories apart.
4. **IMPACT.** The compliance and audit stream attributes findings and scan events for attacker-authored code to the victim repository `victim-org/app`. This can inject false findings or record false "clean" scans against the victim app in downstream inventory. It needs no `repo_properties` opt-in, unlike VULN-059.
- **Fix:** Include the host in the slug, or reject targets whose host is not `config.github.host`. Use the same host-bound repo-URL parser as VULN-013, and add `repo_url` to the audit envelope.

---

**Report footer.** Exploit test: [test_vuln_063_audit_repo_slug_host_dropped.py](../exploit_tests/test_vuln_063_audit_repo_slug_host_dropped.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
