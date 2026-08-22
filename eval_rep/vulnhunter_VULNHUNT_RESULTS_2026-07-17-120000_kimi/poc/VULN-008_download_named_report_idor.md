# VULN-008: IDOR in verify-mode named-report download

## Static PoC

1. **ENTRY**: A closed issue's body carries the marker
   `<!-- vulnhunt-results-dir: <results_dir_name> -->`. An attacker who can
   edit or create an issue controls the marker value.

2. **PROPAGATION**: `agent/verify.py` reads the marker and calls
   `agent/issues_remote_report.py:169` `download_named_report(...)`.

3. **SINK**: The function parses `source_owner` and `source_name` from the
   target repo URL (`issues_remote_report.py:209-210`), sparse-checks the
   whole owner/name subtree, and returns **any** directory whose basename
   matches the marker (`issues_remote_report.py:245-249`):
   ```python
   matches = [
       p
       for p in owner_dir.rglob(results_dir_name)
       if p.is_dir() and p.name == results_dir_name
   ]
   ```
   Path-traversal tokens are blocked, but the marker is not bound to the
   specific issue/scan that produced it.

## Impact

An attacker can make the verifier consume a different published scan under
the same `owner/name` prefix, causing the verification verdict to be based on
arbitrary data.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_008_download_named_report_idor.py)

