# Partition SG-5 — INJ class results

Class group: INJ (SQL, command, path, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).

## Inputs traced

### A4 — CLI `--repo-property NAME=VALUE` (`__main__.py:704-724`)
- **Disposition: CROSS-CLASS (A4, `audit.py:792` / `audit_extract.py:143`, suspected LOG)**
- Trace: `_cli_repo_properties` → `RepoProperties.values` → `resolve` → `build_finding_event(repo_properties=...)` → `record[key]=value` → `AuditWriter.emit_finding` → `_serialize`/`_clean`/`_redact` → `json.dumps` → local JSONL append (`_open_append`, mode 0o600). Also logged at `__main__.py:827`.
- No INJ sink reached: value never enters a SQL query, OS command, file path, outbound URL, HTML/markdown issue body, LDAP/XPath/query-lang filter, XML parser, or code-eval sink. The only sink is the audit/findings JSONL stream (audit-forgery = LOG class). `json.dumps` (sort_keys, default=str) escapes quotes/newlines, so even newline-based log forgery is neutralized. Map key comes from operator config, not attacker.

### A18 — GitHub custom-property `property_name`/`value` (`repo_properties.py:182-235`)
- **Disposition: CROSS-CLASS (A18, `audit.py:792`, suspected LOG)**
- Trace: `fetch_from_github` → `_coerce_from_payload` (`property_name` only used as allowlist key into config `property_map`; unmapped props dropped) → `_stringify(value)` → `RepoProperties.values` → `build_finding_event` → `record[key]=value` → `emit_finding` → `json.dumps` → local JSONL. Same path via `audit_extract._one` (`audit_extract.py:143`), `issues._emit_finding_opened` (`issues.py:128`), and `verify.py:428/725`.
- Confirmed repo_properties.values reach ONLY the audit findings JSONL stream — never the GitHub issue POST body, never a prompt, never a URL. The fetch URL (`repo_properties.py:129`) is built from owner/repo parsed from repo_url, not from property values.
- No INJ-class sink reached. Audit/findings-stream forgery is a LOG-class concern, and `json.dumps` escaping already prevents structural injection into the JSONL.

## Summary
- A4: CROSS-CLASS → LOG (audit/findings JSONL, `audit.py:792`). No INJ sink.
- A18: CROSS-CLASS → LOG (audit/findings JSONL, `audit.py:792`). No INJ sink.
- No INJ CANDIDATEs in partition SG-5.
