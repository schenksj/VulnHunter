# VULN-005: Security-signal spoofing via `--repo-property`

## Static PoC

1. **ENTRY**: Attacker supplies one or more `--repo-property NAME=VALUE`
   pairs on the command line, e.g.:
   ```text
   --repo-property app_id=attacker-app --repo-property severity=critical
   ```

2. **PROPAGATION**: The mapping reaches `agent/audit.py:723`
   `build_finding_event(..., repo_properties={...})`.

3. **SINK**: The function first constructs a canonical finding record with
   built-in fields (`app_id`, `severity`, etc.) at `audit.py:763-791`, then
   blindly overwrites any matching keys with attacker values at `audit.py:792-794`:
   ```python
   for key, value in (repo_properties or {}).items():
       if value:
           record[key] = value
   ```

## Impact

An attacker can shadow fields in the findings event stream, e.g. change the
reported severity, assign findings to a different application, or hide true
ownership metadata before downstream aggregation.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_005_repo_properties_shadow_fields.py)

