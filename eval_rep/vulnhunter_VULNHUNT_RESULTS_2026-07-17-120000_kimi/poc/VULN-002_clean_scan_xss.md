# VULN-002: XSS / markup injection in clean-scan issue body

## Static PoC

1. **ENTRY**: Attacker supplies the `--app-id` CLI flag (or the target repo
   URL used to derive `repo_slug`) with HTML/markdown payloads, e.g.:
   ```text
   --app-id '<img src=x onerror=alert(document.domain)>'
   ```

2. **PROPAGATION**: When a scan reports zero findings, `agent/issues.py:500`
   builds a `CleanScanContext` carrying `repo_slug` and `app_id` verbatim.
   -> `agent/issues_render.py:209` `render_clean_scan_body(ctx)`

3. **SINK**: `_render_clean_scan` reads `templates/clean_scan_body.md` and
   performs literal string replacement at `issues_render.py:254-256`:
   ```python
   body = template
   for key, value in fields.items():
       body = body.replace("{" + key + "}", value)
   ```
   `REPO_SLUG` and `APP_ID` are inserted into the markdown table without
   HTML or markdown escaping. Only the `report_url` value is percent-encoded
   character-by-character.

## Impact

The clean-scan issue body posted to GitHub under the operator's identity
contains attacker-controlled HTML/markdown. In GitHub's renderer this can
execute JavaScript or display a phishing link inside a repository the victim
trusts.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_002_clean_scan_xss.py)

