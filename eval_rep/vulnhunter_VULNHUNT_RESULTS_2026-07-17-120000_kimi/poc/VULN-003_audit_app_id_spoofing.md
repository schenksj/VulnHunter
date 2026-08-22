# VULN-003: Identity spoofing via `audit.app_id`

## Static PoC

1. **ENTRY**: Attacker sets `--app-id attacker-controlled-app-id` or the
   `VULNHUNT_AUDIT_APP_ID` environment variable.

2. **PROPAGATION**: Every audit-event builder receives that string verbatim.
   For example, `agent/runner.py:576` calls
   `build_scan_started(app_id=config.audit.app_id, ...)`.
   -> `agent/audit.py:399-417` -> `_common_scan_fields`

3. **SINK**: `_common_scan_fields` at `agent/audit.py:377-391` stamps the
   value directly into the emitted record:
   ```python
   return {
       "event_time": event_time_now(),
       "repo_slug": repo_slug or None,
       "app_id": app_id,
       "report_id": report_id or None,
       "actor": actor or None,
   }
   ```
   No validation ties `app_id` to an authenticated application principal.

## Impact

All scan audit events are attributed to an application identity chosen by the
attacker, poisoning downstream SIEM/ingest pipelines and complicating
incident attribution.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_003_audit_app_id_spoofing.py)

