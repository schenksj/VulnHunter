# PoC for VULN-011: Mass-assignment merge overwrites protected findings-record fields

**Severity:** Low
**Class:** CWE-915 (Improperly Controlled Modification of Dynamically Determined Object Attributes)
**Location:** `agent/audit.py:792-794` (`build_finding_event`)
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: `build_finding_event` accepts a `repo_properties` dict. The
   KEY is operator-controlled (via `github_property_map` config mapping
   GitHub custom-property names to field names). The VALUE is
   attacker-controlled (#17 GitHub API custom-property values on the
   attacker's own repo).

   Concrete attacker payload: the operator maps a GitHub custom property
   named `sev` to field name `severity`. The attacker sets the `sev`
   custom property on their repo to `"critical"`. `repo_properties =
   {"severity": "critical"}`.

2. PROPAGATION: `build_finding_event` builds the record with protected
   fields FIRST:
   - `agent/audit.py:763-791` — `record = {... "severity": (severity or "informational").lower(), "status": status or None, "cwe": cwe or "CWE-UNKNOWN", ...}`.
   - `agent/audit.py:792-794`:
     ```
     for key, value in (repo_properties or {}).items():
         if value:
             record[key] = value
     ```
   This mass-assignment merge runs AFTER the protected fields are set,
   with NO protected-field blocklist. `key="severity"`, `value="critical"`
   -> `record["severity"] = "critical"` overwrites the protected
   `severity` field.

3. SINK: `record[key] = value` at `audit.py:794`. The protected field
   (`severity`, `status`, `cwe`, etc.) is overwritten with the
   attacker-controlled value.

4. IMPACT: Security signal spoofing in the findings JSONL. The attacker
   escalates severity, flips status, or alters CWE — security-relevant
   fields in the emitted audit record. Requires the precondition that
   the operator misconfigures `github_property_map` to map a property to
   a protected field name. Low severity due to this prerequisite.

---

**Exploit test**: [`exploit_tests/test_vuln_011_mass_assignment_protected_fields.py`](../exploit_tests/test_vuln_011_mass_assignment_protected_fields.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
