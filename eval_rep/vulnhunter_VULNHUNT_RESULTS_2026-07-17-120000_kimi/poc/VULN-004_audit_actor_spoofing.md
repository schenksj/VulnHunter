# VULN-004: Identity spoofing via `audit.actor`

## Static PoC

1. **ENTRY**: Attacker sets `--audit-actor security-team@example.com` or the
   `VULNHUNT_AUDIT_ACTOR` environment variable.

2. **PROPAGATION**: The value flows from `config.audit.actor` into every audit
   record. Example call site: `agent/runner.py:577`
   `build_scan_started(..., actor=config.audit.actor, ...)` ->
   `agent/audit.py:399-417` -> `_common_scan_fields`.

3. **SINK**: `_common_scan_fields` writes the raw string into the `actor`
   field at `agent/audit.py:390`:
   ```python
   "actor": actor or None,
   ```
   There is no cross-check against the authenticated operator, OAuth user, or
   Kerberos principal.

## Impact

Audit events falsely claim to have been performed by a trusted actor. An
attacker can impersonate a security engineer in the immutable audit trail.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_004_audit_actor_spoofing.py)

