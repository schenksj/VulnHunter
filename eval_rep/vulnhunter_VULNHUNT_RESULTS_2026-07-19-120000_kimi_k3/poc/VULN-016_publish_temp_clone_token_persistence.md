[VULN-016] Static PoC: Publish temp-clone token persistence (CWE-312)

READ-ONLY AUDIT — static data flow trace, not executed.

1. ENTRY: Operator publishes scan results to the configured destination:
   -> agent/publish.py:253-257  authed_url = inject_token(
        publish.destination_repo, get_github_token("reports", config), host)
   -> agent/publish.py:266      workdir = Path(tempfile.mkdtemp(...))  (0700)

2. PROPAGATION:
   -> agent/publish.py:288-292  _run(["git", "remote", "add", "origin",
        authed_url], cwd=dest_clone, ...)
   The reports-role TOKEN is now stored in dest_clone/.git/config.
   Grep-verified: NO `remote set-url` scrub call exists anywhere in
   publish.py (contrast clone.py:145-155 which scrubs).

3. SINK: The token-bearing .git/config lives for the FULL operation
   duration (init/fetch/copy/commit/push) in /tmp. Cleanup coverage:
   -> agent/publish.py:390-391  finally: shutil.rmtree(workdir, ...)
      covers every HANDLED exit. Gap: a fatal signal (SIGKILL/OOM-kill,
      power loss) bypasses finally and leaves the token-bearing clone as
      residue in /tmp (same-UID readers after reboot/crash).

4. IMPACT: Live reports-role credential at rest in a world-shared /tmp
   namespace for the operation window plus post-crash residue. Narrowed by
   mkdtemp 0700 (cross-user reads blocked) and finally-cleanup — Low
   severity per Phase 2b downgrade. Contrast VULN-015's persistent,
   potentially world-readable artifact.


---

**Exploit test**: [exploit_tests/test_vuln_016_publish_temp_clone_token_persistence.py](../exploit_tests/test_vuln_016_publish_temp_clone_token_persistence.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
