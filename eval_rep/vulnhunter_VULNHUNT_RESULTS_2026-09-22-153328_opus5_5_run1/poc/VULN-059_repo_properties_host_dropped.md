# VULN-059 Static PoC: The GitHub repo-properties fetch drops the target host and keeps `..`, so a foreign scan is stamped with the victim's properties

- Phase 3d sweep instance (root cause of VULN-013: `parse_owner_repo` discards the host and keeps dot segments) | CWE-639 / CWE-706 | Severity: **Low**
- Preconditions: the same as VULN-013, an attacker who can supply scan targets (a queue-fed orchestrator). The operator has also opted in to `[repo_properties].github_property_map`.
- Exploit test: `exploit_tests/test_vuln_059_repo_properties_host_dropped.py` (NOT EXECUTED; static verdict PASS, using a fake httpx client)

1. **ENTRY.** The scan target is `https://git.attacker.example/victim-org/app` or `https://github.com/victim-org/app/../../attacker/repo`.
2. **PROPAGATION.**
   - __main__.py:751 `_resolve_repo_properties` calls `repo_props.fetch_from_github(repo_url)`.
   - repo_properties.py:108 `parse_owner_repo` returns `("victim-org", "app")` in both cases.
3. **SINK.** repo_properties.py:127-144 sends `GET {api_base(config.github.host)}/repos/victim-org/app/properties/values` with the operator's scan token. The response is coerced into `RepoProperties` (repo_properties.py:190-215).
4. **IMPACT.** Content the attacker scanned is labelled in the findings and audit stream with the victim repository's custom properties, such as app id, owner, or data classification. Downstream compliance and inventory systems then attribute attacker-authored scan output to the victim application. The fix for VULN-013 (repo_properties.py:108 was not in its file list) must also cover this call site.
- **Fix:** Use the shared host-bound, dot-segment-rejecting repo-URL parser from VULN-013. Skip the fetch when the URL host does not equal `config.github.host`.

---

**Report footer.** Exploit test: [test_vuln_059_repo_properties_host_dropped.py](../exploit_tests/test_vuln_059_repo_properties_host_dropped.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
