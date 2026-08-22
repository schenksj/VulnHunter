# Partition SG-5 — audit / repo properties

**Entry Point:** audit trail + repo custom properties
**App-Specific Files (trace scope):**
- `vulnhunter-agent/agent/audit.py`
- `vulnhunter-agent/agent/audit_extract.py`
- `vulnhunter-agent/agent/repo_properties.py`
**Shared nodes used:** `agent/config.py`, `agent/_github.py`

## Assigned Inputs

All paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/vulnhunter-agent/agent/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| A4 | CLI parse | `__main__.py:704-724` | `--repo-property NAME=VALUE` split on `=` | `_cli_repo_properties` | local/operator |
| A18 | GitHub API resp | `repo_properties.py:182-235` | custom-property `property_name`/`value` stamped onto findings | `_coerce_from_payload` | **untrusted** (repo owner sets custom properties) |

## Known guard status
- log/audit redaction `_url.py:28-48`, `audit.py:242-347`: 4-pass `redact` (basic-auth, Bearer, query token, raw prefixes) + audit `_redact`, `_truncate_freetext`, `0o600`. Residual: novel token formats pass through (documented VULN-012).
- A18 custom properties are **untrusted** (repo owner sets them) and get stamped onto findings. Trace where `property_name`/`value` flow — do they reach a posted body, a prompt, a log, or a URL unescaped/unredacted?

## Threat model
Attacker = repo owner who sets GitHub custom properties (A18) on a repo the operator scans, and controls values that get stamped onto findings. Also operator-supplied `--repo-property NAME=VALUE` (A4, lower trust). Check: does A18 reach an injection sink (markup in posted body, prompt injection, log/audit forgery, URL build)?
