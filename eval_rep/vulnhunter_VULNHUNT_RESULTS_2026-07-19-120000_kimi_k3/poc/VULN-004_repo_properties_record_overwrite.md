[VULN-004] Static PoC: Repo-properties findings-record field overwrite (CWE-290/915-adj)

READ-ONLY AUDIT — static data flow trace, not executed.

Precondition: operator configured [repo_properties].github_property_map with
an entry whose TARGET field name collides with a core findings-record key
(e.g. property "severity" -> "severity"). Attacker (repo collaborator) sets
the GitHub custom property value on the target repo.

1. ENTRY: Attacker sets GitHub custom property `severity = "informational"`
   on the target repo (repo properties API — collaborator-writable).

2. PROPAGATION:
   -> agent/__main__.py:751          fetch_from_github(...)
   -> agent/repo_properties.py:195-220  _coerce_from_payload():
        field_name = property_map.get(prop)     # "severity"
        values[field_name] = _stringify(entry.get("value"))   # no filtering
   No allow-list of permitted target field names; no collision guard.

3. SINK:
   -> agent/audit.py:763-791  core record built with real severity
   -> agent/audit.py:792-794  for key, value in (repo_properties or {}).items():
                                  if value: record[key] = value
      Overwrites record["severity"] (and any other colliding core key:
      status, cwe, location, root_cause, title, id, ...).

4. IMPACT: Findings-stream metadata spoofing in the emitted JSONL audit
   record — e.g. every finding downstream-materialized as
   severity="informational". Bounded: attacker controls values only, field
   names are the operator's own map, impact confined to the audit stream
   (no sink beyond the record). Low severity per Phase 2b downgrade.


---

**Exploit test**: [exploit_tests/test_vuln_004_repo_properties_record_overwrite.py](../exploit_tests/test_vuln_004_repo_properties_record_overwrite.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
