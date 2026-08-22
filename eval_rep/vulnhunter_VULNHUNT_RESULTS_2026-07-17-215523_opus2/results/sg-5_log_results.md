# SG-5 LOG class results

Partition: audit trail + repo custom properties. Class group: LOG (race, cache
isolation, credential scope, resource exhaustion, prototype pollution, crypto,
integer overflow, log/audit forgery, deserialization).

## Inputs traced

### A4 — `--repo-property NAME=VALUE` (CLI, local/operator)
**Disposition: SAFE (DESIGN-INTENT)**

- Entry: `__main__.py:704-724` `_cli_repo_properties`. Split on `=`; NAME→key,
  VALUE→value. → `RepoProperties.values`.
- Flow: `_resolve_repo_properties` → `resolve()` (`repo_properties.py:61-80`) →
  `build_finding_events`/`_emit_finding_opened` → `audit.build_finding_event`
  (`audit.py:792-794` `record[key]=value`) → `emit_finding` → `_serialize`
  (`audit.py:350-353`) `json.dumps(...)`.
- Only sink reached is the findings JSONL store. `json.dumps` escapes newlines/
  control chars → **no audit/log-line forgery**. Value also passes `_redact`.
- Origin is the local operator invoking the scan on their own audit stream
  (Gate 2a: trusted, not attacker-controlled). Key-overwrite of a record field
  is operator-configured, intended. No crypto/deser/race/cache/overflow sink.

### A18 — GitHub custom property `property_name`/`value` (untrusted, repo owner)
**Disposition: SAFE**

- Entry: `repo_properties.py:195-235` `_coerce_from_payload` / `_stringify`.
  Only `property_name`s present in operator-configured `github_property_map`
  are kept; emitted key = operator-chosen `field_name`, so the attacker controls
  the **value only**, never the record key.
- Flow: `RepoProperties.values` → `build_finding_event` (`audit.py:792-794`
  `record[key]=value`) → `emit_finding` → `_serialize` `json.dumps` → findings
  JSONL file. Same for `issues.py:128` and `__main__.py:1045/1142`.
- LOG sink = log/audit stream. `json.dumps(sort_keys, separators, default=str)`
  serializes the value as a JSON string, escaping `\n`/`\r`/control chars →
  **no JSONL line-injection / audit forgery**. Value also runs through `_redact`.
- Store boundary exhausted: the JSONL file's only reader is the out-of-codebase
  downstream ingest pipeline (audit.py module docstring) → exits codebase.
- Confirmed A18 does NOT reach any GitHub issue body, LLM prompt, or URL:
  `repo_properties.values` threads only into `build_finding_event` (verified via
  grep — `issues.py`/`audit_extract.py`/`__main__.py`). Issue bodies are built
  from `Finding` fields, not repo_properties. So no in-codebase INJ/NAV sink is
  reached; not cross-class.
- No crypto, deserialization, race, cache-isolation, prototype-pollution, or
  integer-overflow sink on the path. `_stringify` multi_select join is bounded
  by GitHub's property definition (no attacker-driven unbounded allocation).

## Summary
No CANDIDATE findings. A4 SAFE (operator-trusted, JSON-encoded). A18 SAFE
(untrusted value neutralized by JSON encoding at the only sink it reaches; never
reaches an INJ/NAV sink in-codebase). No CROSS-CLASS.
