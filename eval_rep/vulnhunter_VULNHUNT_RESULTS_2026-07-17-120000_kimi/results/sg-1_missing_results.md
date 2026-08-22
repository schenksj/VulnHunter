# SG-1 Missing Inputs Trace Results (#8, #21, #22)

## Disposition Summary

| Input | Class Group | Disposition | Sink / Reason |
|---|---|---|---|
| #8 `--issues-target-repo` | INJ | SAFE | `__main__.py:1052-1054` → `issues.py:294`/`931`. The provided URL is parsed into `owner`/`name` by `parse_owner_repo()` and used only in GitHub REST API paths under `api_base(config.github.host)`. Path traversal segments are stripped during parsing; the request host is fixed by config, so the input cannot redirect the call to a different host or reach a shell/HTML/file sink. |
| #8 `--issues-target-repo` | NAV | DESIGN-INTENT | The target repo is an operator-supplied (or config-supplied) destination for issue posting; the attached `scan_token` scopes the operation and GitHub enforces repository-level authorization. No code-level ownership check is expected for a privileged CLI override. |
| #8 `--issues-target-repo` | LOG | NO-MATCH | No cryptographic, race-condition, resource-exhaustion, or cache-isolation sinks are reachable. |
| #21 `Finding.*` fields | INJ | SAFE | `issues_render.py:104-118` applies `_sanitize_for_issue_body()` to every `Finding.*` text field rendered into the issue body. HTML tags are escaped; markdown link/code metacharacters (`[`, `]`, `` ` ``, `\`) are backslash-escaped. Remaining characters such as `|`, `#`, and `*` can affect formatting but cannot introduce executable HTML or clickable markdown links. |
| #21 `Finding.*` fields | NAV | NO-MATCH | No resource identifier or authorization decision point is reached. |
| #21 `Finding.*` fields | LOG | NO-MATCH | No crypto/race/resource/cache sinks are involved; the findings list is bounded by the report extraction step and posted one issue per finding as intended. |
| #22 `CleanScanContext.*` | INJ | CANDIDATE (existing VULN-002) | `issues_render.py:244-256` inserts `CleanScanContext.repo_slug` and `CleanScanContext.app_id` into the clean-scan markdown template without HTML/markdown escaping — the same sink and root cause already tracked as VULN-002. `report_url` is trusted/operator-derived and only URL-parenthesis-encoded. |
| #22 `CleanScanContext.*` | NAV | NO-MATCH | No resource-ID or authorization-scope selection uses these metadata fields. |
| #22 `CleanScanContext.*` | LOG | NO-MATCH | No crypto/race/resource/cache sinks are reachable. |

## Candidate Details

No new VULN-NNN IDs are required. The only candidate surfaced during this gap-fill trace is already recorded.

### [VULN-002] Markup injection in clean-scan issue body via `CleanScanContext` fields

- **Input**: #22: clean-scan metadata fields (`CleanScanContext.*`)
- **Class**: CWE-79: Cross-Site Scripting (third-party markup injection in GitHub markdown)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues_render.py:244-256`
- **Gate 0 (intended behavior?)**: No. Displaying `repo_slug` and `app_id` is intended, but rendering them as raw markdown is not.
- **Gate 1 (reachable?)**: Yes. `render_clean_scan_body` / `render_clean_scan_comment` are called from `issues.py:645` / `issues.py:646` when a scan finds zero findings and `notify_clean_scan` is enabled.
- **Gate 2a (attacker-controlled?)**: Indirectly. `repo_slug` is derived from the scanned repo URL and `app_id` from operator-supplied `--app-id`; both are attacker-influenceable in the overall SG-1 input model.
- **Gate 2b (sanitization?)**: No. `_render_clean_scan` inserts `REPO_SLUG` and `APP_ID` verbatim into the markdown table; only the `REPORT_URL` parentheses are encoded.
- **Gate 3 (new capability?)**: Same as VULN-002 already tracked for SG-1 #1 and SG-1 #11: arbitrary markdown links/table-breakers can be injected into an auto-posted GitHub issue.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --issues` (clean-scan path)
- **Data Flow**:
  1. `issues.py:637-644` `_build_clean_scan_ctx(..., repo_slug=audit_repo_slug, ..., app_id=config.audit.app_id, ...)`
  2. `issues.py:645-646` `render_clean_scan_body(ctx)` / `render_clean_scan_comment(ctx)`
  3. `issues_render.py:242-253` fields dict sets `REPO_SLUG` / `APP_ID` from `ctx` and `report_line` uses `safe_url`
  4. `issues_render.py:254-256` `body.replace(...)` inserts those fields into `clean_scan_body.md` / `clean_scan_comment.md`
- **Root Cause**: `CleanScanContext` values used in the clean-scan markdown templates are not neutralized before interpolation.
- **Exploitability**: Practical on any scan that produces zero findings; the resulting receipt issue is posted under the scanner's GitHub identity.

## Cross-Class Findings

None. `#8` does not reach another class group's sinks; `#21` is sanitized in INJ and has no NAV/LOG relevance; `#22` is an INJ-only candidate already merged into VULN-002.

## Absent-Input Analysis

No conditional-validation-bypass findings identified for the missing SG-1 inputs. Omitting `--issues-target-repo` falls back to `config.issues.target_repo` or the scanned repo URL, both benign defaults. Omitting `Finding.*` fields is impossible because they are produced by the extractor; missing `CleanScanContext` fields render as `"—"` via the template fallback logic.
