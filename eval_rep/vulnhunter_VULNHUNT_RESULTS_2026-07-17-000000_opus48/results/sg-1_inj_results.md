# SG-1 INJ Results — App 1: vulnhunter-agent (scan/clone)

Scope: injection classes (SQL, command, path traversal, SSRF/URL, XSS, open
redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
Codebase root traced: `vulnhunter-agent/agent/`.

**Recon note:** No SQL, no XML/lxml/etree parser, no `eval`/`exec`/`Function`,
no template-engine compile, no file-upload receiver, no LDAP/XPath/ES-DSL client
anywhere in scope. All git invocation uses statically-constructed argv with a
`--` end-of-options separator, module-resolved absolute git path, and a leading-
dash (`-`) option-injection guard (`_reject_option_like`). Those injection
classes have no sink present.

## Per-input dispositions

| # | Input | Disposition | Notes |
|---|-------|-------------|-------|
| 1 | `repo_url` → git clone (clone.py) | DESIGN-INTENT / SAFE | Cloning an arbitrary URL is the app's core purpose (Gate 0). Static argv, `--` separator, `_reject_option_like` blocks CWE-88 option injection (clone.py:31-41,109,119). No command injection. |
| 3 | CLI flags (`args.*`, `--repo-property`) | SAFE | Operator-controlled (trust O). `--repo-property NAME=VALUE` flows to findings metadata/audit, not to any INJ sink. |
| 4 | URL→dirname derivation (`_derive_repo_name`) | SAFE | `re.sub(r"[^A-Za-z0-9._-]","_")` + last-path-segment only strips `/` and `..`; no path traversal (clone.py:44-53). |
| 5 | Cloned README → Haiku extractor prompt | CROSS-CLASS(LOG) | Attacker repo content into an LLM prompt = prompt injection, not an INJ sink (issues_extract.py:200-206). |
| 6 | poc/exploit_tests filenames | SAFE | Regex extracts only a VULN integer → `int()`; `str(f)` path stays inside the clone's own subdir via `iterdir` (issues_extract.py:134-146, audit_extract.py:38-57). No traversal. |
| 7 | `*_VULNHUNT_RESULTS_*` dir discovery | SAFE (see VULN-S1) | `_find_results_dir` uses substring match + mtime; the dir name is skill-generated server-side in scan mode (`PriorResultsError` guards pre-existing attacker dirs). Name reaches issue markers unescaped — see VULN-S1. |
| 8 | LLM Finding fields → issue body | SAFE | All attacker-influenced fields (title, cwe, location, root_cause, data_flow, exploit_*, fix_strategy) pass `_sanitize_for_issue_body`: `html.escape` + backslash-escape of ``\ ` [ ]`` (issues_render.py:104-118,134-152). Context-matched for the markdown/HTML issue-body sink. |
| 9 | Clone git metadata (`remote get-url`) → repo_slug | CANDIDATE VULN-S1 (Low) | `repo_slug`/`scan_id` rendered UNescaped into clean-scan issue body, unlike `render_body`. Attacker control bounded by a cloneable URL / real repo name → Low. |
| 18 | GitHub custom properties → findings metadata | CROSS-CLASS(LOG) | `_stringify` values (trust S) flow to audit/manifest records, not an INJ sink. Log/record injection is LOG class. |
| 19 | Open issues title/body → dedup LLM | CROSS-CLASS(LOG) | Issue thread text into a dedup LLM prompt = prompt injection (LOG), no INJ sink (issues_fetch/issues_dedup). |
| 20 | Config + env (`VULNHUNT_*`) | SAFE | Operator-controlled (trust O). `token_path_prefixes` parse block (config.py:775-783) governs token scoping = confused-deputy / CWE-441 → CROSS-CLASS(NAV), not INJ. |
| 21 | Broker token files | SAFE | Local operator files (trust L); no INJ sink. |
| 22 | `--commit` SHA → fetch/checkout | SAFE | `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` enforced before any git argv (clone.py:28,205-208). Cannot be option-like or carry metacharacters. |

## Candidate detail

#### [VULN-S1] Clean-scan issue body renders repo_slug / scan_id without HTML-markdown escaping
- **Input**: #9 (git origin → `repo_slug`) and #7 (`results_dir.name` → `scan_id`)
- **Class**: CWE-79 (markdown/HTML injection in a stored GitHub issue)
- **Severity**: Low
- **Location**: agent/issues_render.py:226-256 (`_render_clean_scan`); template agent/templates/clean_scan_body.md (`{REPO_SLUG}` in a bare table cell, `{SCAN_ID}` in a code span); context built at agent/issues.py:500-511
- **Gate 0**: Not intended — the finding-issue path (`render_body`) deliberately escapes these via `_sanitize_for_issue_body`; the clean-scan path omits that escaping (asymmetry, not a feature).
- **Gate 1**: Reachable — `render_clean_scan_body` called from issues.py:645 on the no-findings path.
- **Gate 2a**: Weakly attacker-influenced. `repo_slug = _repo_slug_from_url(git remote get-url origin)`; after clone+scrub the origin equals the operator-/attacker-supplied clone URL, so the value is bounded by a real cloneable repo path (limited charset). `scan_id` is skill-generated server-side. Neither is free-form attacker text — hence Low, not Medium.
- **Gate 2b**: No escaping on this path (only the `REPORT_URL` slot is `(`/`)`-encoded; `REPO_SLUG`/`SCAN_ID` are raw `str.replace` substitutions).
- **Gate 3**: New capability = inject markdown/HTML (image/link/table-break) into an auto-opened GitHub issue rendered under the operator's identity. GitHub's issue sanitizer strips active script (`onerror`, `<script>`), so no JS execution — impact limited to spoofed markup/links.
- **Root Cause**: Clean-scan render path does not reuse `_sanitize_for_issue_body`, diverging from the finding-issue path.
- **Exploitability**: Low — requires supplying a repo URL whose path segment carries markdown metacharacters while remaining cloneable; output is HTML-sanitized by GitHub.

## Cross-class handoffs
- CROSS-CLASS(LOG): #5 (README→LLM), #19 (issue text→dedup LLM), #18 (repo properties→audit/manifest records).
- CROSS-CLASS(NAV, CWE-441): config.py:775-783 `token_path_prefixes` parse block affects token scoping (confused deputy), out of INJ scope.
