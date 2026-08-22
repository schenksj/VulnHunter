# SG-5 NAV trace results

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment, parameter
pollution.

## Dispositions

### A4 — CLI `--repo-property NAME=VALUE` (`__main__.py:704-724`)
**Disposition: SAFE (NO-MATCH for NAV sinks).**

Trace: `_cli_repo_properties` → `RepoProperties.values` → `resolve()`
(`repo_properties.py:61`) → `build_finding_events` (`audit_extract.py:60`) →
`audit.build_finding_event` (`audit.py:723`) → `record[key]=value`
(`audit.py:792`) → `AuditWriter._emit` → `_serialize`/`json.dumps`
(`audit.py:350-353`).

- Both NAME and VALUE are operator-supplied local input (Trust: local/operator,
  trusted). The operator writing their own audit metadata tags is Gate 0
  intended behavior; overwriting one's own findings record is a self-action, not
  a cross-boundary NAV effect.
- No NAV sink reached: no outbound identity/security-signal header, no authz
  boundary, no resource ID, no CSRF-relevant state change. Not attacker-controlled
  (Gate 2a fails).

### A18 — GitHub custom property `property_name`/`value` (`repo_properties.py:182-235`)
**Disposition: SAFE (NAV structural sinks neutralized); NO-MATCH for other NAV sinks.**

Trace: `fetch_from_github` → `_coerce_from_payload` (`repo_properties.py:195`) →
`values[field_name] = _stringify(value)` → `resolve()` →
`build_finding_event` → `record[key]=value` (`audit.py:792`) → `json.dumps`
compact JSONL write (`audit.py:350-353`, `_open_append` 0o600).

Second-order store analysis (findings JSONL): within the codebase the only
producer path is the JSON-encoded write above; downstream ingest is outside the
audited codebase (module "only writes locally"). Exhaustive grep confirms
`repo_properties`/`props.values` reaches ONLY `build_finding_event` in all three
callers (`audit_extract.py:143`, `issues.py:128`, `verify.py:428/725`) — it never
flows into a GitHub issue posted body, an LLM prompt, or a URL.

Why not a NAV finding:
- **Audit/security-signal forgery (CWE-290) — neutralized.** The value is the
  VALUE of one metadata field. `json.dumps` (`audit.py:353`) escapes newlines and
  quotes, so no fake JSONL line or record-boundary injection is possible.
- **Mass assignment / field overwrite (CWE-915) — not attacker-controlled key.**
  The record KEY comes from the operator's `github_property_map` field names
  (`config.py:274`, `repo_properties.py:216-217`); `_coerce_from_payload` drops
  any property not in that operator-defined map (`field_name is None: continue`).
  The repo owner controls only values of operator-approved fields — cannot choose
  the key, so cannot collide-overwrite `severity`/`status`/`id`/`cwe`.
- No outbound identity header, no authz/resource boundary, no CSRF/IDOR surface.

## Cross-class
None. A18 does not reach any INJ (markup/issue body), LOG (prompt), or URL sink —
verified it terminates at the JSON-encoded audit write only.

## Summary
| # | Disposition | Sink | Reason |
|---|---|---|---|
| A4 | SAFE / NO-MATCH | `audit.py:792` audit JSONL | operator-trusted input, self-action, no NAV boundary |
| A18 | SAFE / NO-MATCH | `audit.py:792` audit JSONL | json.dumps neutralizes forgery; attacker cannot control record key; no identity/authz/URL/markup/prompt sink reached |
