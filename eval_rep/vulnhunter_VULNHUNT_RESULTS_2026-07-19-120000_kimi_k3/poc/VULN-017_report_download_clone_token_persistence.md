[VULN-017] Static PoC: Report-download clone token persistence (CWE-312)

READ-ONLY AUDIT — static data flow trace, not executed.

1. ENTRY: Operator runs --no-scan --issues or --mode=verify; the agent
   downloads a published report from the destination repo:
   -> agent/issues_remote_report.py:108   authed_url = inject_token(
        publish.destination_repo, reports_token, host)   (reports-role token)
   -> :110  workdir = tempfile.mkdtemp(prefix="vulnhunt-fetch-")   (0700)
   -> :112-125  git clone ... authed_url workdir     (download_latest_report)
   -> :211-236  same shape for download_named_report (:215 mkdtemp,
      :217-230 clone).

2. PROPAGATION: token sits in workdir/.git/config as remote origin URL.
   Grep-verified: NO `remote set-url` scrub follows either clone site
   (the only scrub in the package is clone.py:145-155).

3. SINK: Coverage analysis:
   -> :164-166 / :282-284  exception paths rmtree the workdir.
   -> Production caller verify_resolve.py:254-255 honors cleanup in
      `finally: downloaded.cleanup()`.
   Gaps: (a) hard-kill residue (SIGKILL bypasses finally) in /tmp;
   (b) cleanup is caller-contract, not enforced by the dataclass — a future
   caller that drops cleanup() leaks silently; (c) the token outlives its
   useful lifetime: after `git checkout` (:131/:236) the credential is never
   needed again, yet remains on disk until caller cleanup.

4. IMPACT: Live reports-role credential at rest beyond need, same-UID
   post-crash residue. mkdtemp 0700 + honored cleanup narrow it — Low
   severity per Phase 2b downgrade.


---

**Exploit test**: [exploit_tests/test_vuln_017_report_download_clone_token_persistence.py](../exploit_tests/test_vuln_017_report_download_clone_token_persistence.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
