# VULN-011 — clean-scan issue body renders repo_slug/scan_id unescaped

- Severity: Low — CWE-79 (markup/link injection; GitHub strips active script)
- Sink: `issues_render.py:242-256 _render_clean_scan` (verbatim field substitution)
- Entry point: attacker-influenceable cloned repo path / results-dir name

## Static Data Flow Trace

```
1. ENTRY: repo is cloned from a path/slug the attacker influences, e.g.
   repo_slug = "acme/[click me](https://evil.tld)"  (or scan_id from results_dir.name).
   -> issues.py:501-502  scan_id = results_dir.name ; repo_slug = repo_slug
   -> CleanScanContext fields set VERBATIM (no _sanitize_for_issue_body).

2. SINK: issues_render.py:243-256
   fields = {"SCAN_ID": ctx.scan_id, "REPO_SLUG": ctx.repo_slug, ...}
   body = template.replace("{REPO_SLUG}", value)   # raw, unescaped
   Contrast: render_body() (finding path, :136-150) DOES call _sanitize_for_issue_body
   on every attacker field. The clean-scan path omits it -> asymmetry.
   Concrete rendered body contains: [click me](https://evil.tld) as a live markdown link
   / injected <img>/<a> markup and forged table rows.

3. IMPACT: spoofed markup / phishing links in an issue posted under the operator's
   identity. GitHub strips <script>, so no active XSS; impact = social-engineering /
   content spoofing.
```

## Fix
Route every attacker-influenceable clean-scan field (SCAN_ID, REPO_SLUG, COMMIT_SHA,
APP_ID, MODEL_VERSION, SKILL_VERSION) through `_sanitize_for_issue_body` in
`_render_clean_scan`, mirroring `render_body`.
