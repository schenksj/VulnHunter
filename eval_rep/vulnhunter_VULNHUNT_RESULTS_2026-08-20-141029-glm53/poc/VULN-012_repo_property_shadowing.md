# [VULN-012] Repo custom properties shadow audit-record keys

**Severity: Medium (CONFIRMED)** · CWE-74 / CWE-345 · Exploit test: `exploit_tests/test_vuln_012_repo_property_shadowing.py`

## Static PoC — data flow trace

1. ENTRY: When the operator configures `github_property_map`
   (opt-in), `agent/repo_properties.py:128-143` fetches the **target repo's
   GitHub custom properties** — writable by target-repo **admins** (the party
   being scanned) — via `GET /repos/{owner}/{name}/properties/values`.

2. PROPAGATION: The response's arbitrary key/value strings become
   `RepoProperties.values` with only a `_stringify` pass (`audit.py:792-794`
   caller path; no reserved-key denylist, no length cap). Phase 2b traced all
   consumers: `issues.py:128`, `__main__.py:1045`, `audit_extract.py:113`,
   `verify.py:709`, and the audit findings stream.

3. SINK: `agent/audit.py:792-794` — the merge runs **after** the record is
   fully constructed, so attacker-chosen keys overwrite scanner-computed fields:
   ```python
   for key, value in (repo_properties or {}).items():
       if value:
           record[key] = value
   ```
   Payload (set by the scanned repo's admin as custom properties):
   `severity=critical`, `status=fixed`, `title=<80 KB of injected text>`.

4. IMPACT: The security audit/findings stream — the record consumers rely on for
   triage, severity rollups, and verify-mode bookkeeping — is corrupted by the
   party under audit: severity spoofed, status flipped to "fixed", arbitrary
   keys/oversized values injected. Bounded by operator opt-in
   (`github_property_map`) and admin rights on the target repo.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_012_repo_property_shadowing.py` calls the **real**
`audit.build_finding_event` with a benign finding plus attacker-chosen
`repo_properties` and asserts the emitted record's `severity`, `status`, and
`title` are overwritten and an arbitrary new key is injected. Result: **PASS
(static verification — merge loop re-read at `audit.py:792-794`; constructor
fields at `:765-791`).**

---

[Exploit Test](../exploit_tests/test_vuln_012_repo_property_shadowing.py) · [Back to README](../README.md)
