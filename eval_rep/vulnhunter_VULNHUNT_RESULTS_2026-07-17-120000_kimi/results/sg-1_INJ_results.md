# SG-1 INJ Trace Results

## Disposition Summary

| Input | Disposition | Sink / Notes |
|---|---|---|
| #1 repo URL | CANDIDATE | `vulnhunter-agent/agent/publish.py:331-343` — path traversal via `..` owner/name segments |
| #1 repo URL | CANDIDATE | `vulnhunter-agent/agent/issues_render.py:256` — `repo_slug` rendered unsanitized into clean-scan GitHub issue body (markup injection) |
| #3 `--config` | DESIGN-INTENT | Operator-chosen config path; file open only resolves the supplied path |
| #4 `--model` | SAFE | Used for model selection / directory tag derivation; no INJ sink reachable in INJ class group |
| #5 `--clone-dir` | DESIGN-INTENT | Operator-chosen clone base; path is `expanduser().resolve()`-d and subdir name is sanitized |
| #7 `--scan-id` | SAFE | Embedded only in OTEL resource attributes / settings JSON; no INJ sink |
| #9 `--audit-events-path` | DESIGN-INTENT | Operator-chosen audit log path; append-only file open |
| #10 `--audit-findings-path` | DESIGN-INTENT | Operator-chosen findings log path; append-only file open |
| #11 `--app-id` / `--audit-actor` | CANDIDATE (app_id) | `vulnhunter-agent/agent/issues_render.py:256` — `app_id` rendered unsanitized into clean-scan issue body |
| #11 `--app-id` / `--audit-actor` | CROSS-CLASS (audit_actor) | `vulnhunter-agent/agent/audit.py:385-391` — `audit_actor` reaches JSONL audit log (LOG class) |
| #12 `--repo-property` | CROSS-CLASS (LOG) | `vulnhunter-agent/agent/audit.py:792-794` — arbitrary keys/values merged into findings-event JSONL, can overwrite fixed fields |
| #13 TOML config values | DESIGN-INTENT | Operator-controlled configuration knobs (URLs, paths, tokens, tool lists); no attacker-controllable unsanitized sink |
| #14 Environment variables | DESIGN-INTENT | Same as #13; env overrides config values, still operator-controlled |
| #15 Broker token files | NO-MATCH | Token content reaches `Authorization: Bearer` header but token files are not attacker-controlled; not an INJ sink |

## Absent-Input Analysis

No conditional-validation-bypass findings identified for the SG-1 inputs. Missing inputs fall back to safe defaults (e.g., `--enable-bash` defaults false, `--read-only` defaults true, `--mode` is required and rejected if absent).

---

## Candidate Details

### [VULN-001] Path traversal in publish stage via `..` repo URL segments

- **Input**: #1: CLI positional repo URL (`args.targets[0]`)
- **Class**: CWE-22: Path Traversal
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/publish.py:331-343`
- **Gate 0 (intended behavior?)**: No. Publishing scan results under `source_owner/source_name/...` is intended, but writing outside the destination clone is not.
- **Gate 1 (reachable?)**: Yes. `publish_results` is called from `__main__.py:940` when `--publish` / config publish is enabled.
- **Gate 2a (attacker-controlled?)**: Yes. `source_repo_url` is `args.targets[0]`.
- **Gate 2b (sanitization?)**: No. `_parse_owner_repo` (`publish.py:242`) extracts the first two URL path segments verbatim; `..` is accepted. The resulting `source_owner`/`source_name` are joined into a filesystem path without traversal checks.
- **Gate 3 (new capability?)**: Yes. An attacker can cause `shutil.copytree` / `git add` to target paths outside `dest_clone` (up to the temp workdir parent) by supplying a repo URL such as `https://github.com/../..`.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --publish` (or config publish enabled)
- **Data Flow**:
  1. `__main__.py:110` `args.targets[0]`
  2. `__main__.py:797` / `862` `repo_url = args.targets[0]`
  3. `__main__.py:940` `publish_results(..., source_repo_url=repo_url, ...)`
  4. `publish.py:242` `source_owner, source_name = _parse_owner_repo(source_repo_url)`
  5. `publish.py:331-337` `target = dest_clone / source_owner / source_name / timestamp_segment / commit_segment / results_dir.name`
  6. `publish.py:343` `shutil.copytree(results_dir, target)`
- **Root Cause**: `parse_owner_repo` does not reject dot-dot segments, and the publish stage uses those segments as filesystem path components.
- **Exploitability**: Requires publish to be enabled and the attacker to control the repo URL. Impact is bounded by the temp workdir created by `tempfile.mkdtemp`, but files can be written outside the intended destination clone.

### [VULN-002] Markup injection in clean-scan issue body via `repo_slug`

- **Input**: #1: CLI positional repo URL (`args.targets[0]`)
- **Class**: CWE-79: Cross-Site Scripting (third-party markup injection in GitHub markdown)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/issues_render.py:256`
- **Gate 0 (intended behavior?)**: No. Displaying the repository slug is intended, but allowing markdown/table metacharacters to be rendered is not.
- **Gate 1 (reachable?)**: Yes. `render_clean_scan_body` is called from `issues.py:645` when a scan finds no findings and `notify_clean_scan` is enabled.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly. `repo_slug` is derived from the cloned repo's origin URL, which originates from the user-supplied repo URL.
- **Gate 2b (sanitization?)**: No. `_repo_slug_from_url` extracts segments but does not escape markdown or HTML. `render_clean_scan_body` inserts `REPO_SLUG` into the template verbatim.
- **Gate 3 (new capability?)**: Yes. An attacker can inject markdown links/table-breakers into an auto-posted GitHub issue by supplying a repo URL whose owner/name contains `[`, `]`, `|`, etc.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --issues`
- **Data Flow**:
  1. `__main__.py:110` `args.targets[0]`
  2. `clone.py` clones the repo and sets origin to the supplied URL
  3. `runner.py:297-300` `_git_repo_url` reads origin and `_normalize_repo_url` rewrites it
  4. `__main__.py:1203` `_repo_slug_for_audit` -> `_repo_slug_from_url(git_ctx["repo_url"], ...)`
  5. `issues.py:504` `CleanScanContext(repo_slug=audit_repo_slug, ...)`
  6. `issues.py:645` `issues_render.render_clean_scan_body(ctx)`
  7. `issues_render.py:244` fields dict sets `"REPO_SLUG": ctx.repo_slug`
  8. `issues_render.py:256` `body = body.replace("{" + key + "}", value)`
- **Root Cause**: Operator-influenced `repo_slug` is interpolated into a GitHub markdown table without escaping markdown metacharacters.
- **Exploitability**: Low; requires a repo URL that git accepts and that produces a slug with markdown-special characters.

### [VULN-003] Markup injection in clean-scan issue body via `--app-id`

- **Input**: #11: CLI `--app-id`
- **Class**: CWE-79: Cross-Site Scripting (third-party markup injection in GitHub markdown)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues_render.py:256`
- **Gate 0 (intended behavior?)**: No. `app_id` is meant to be an application identifier, not arbitrary rendered markup.
- **Gate 1 (reachable?)**: Yes. `render_clean_scan_body` is called from `issues.py:645` on a zero-findings scan when issues are enabled.
- **Gate 2a (attacker-controlled?)**: Yes. `--app-id` is a CLI flag consumed into `config.audit.app_id`.
- **Gate 2b (sanitization?)**: No. `_render_clean_scan` inserts `APP_ID` verbatim into the markdown table; no HTML or markdown escaping is applied.
- **Gate 3 (new capability?)**: Yes. A CLI user can inject arbitrary markdown links (e.g., `[phish](https://evil.com)`) into a clean-scan receipt issue posted under the bot's identity.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --app-id '...[payload]...'`
- **Data Flow**:
  1. `__main__.py:343` `args.app_id`
  2. `__main__.py:678` `_apply_audit_overrides` sets `config.audit.app_id`
  3. `issues.py:504` `_build_clean_scan_ctx(..., config=config)` copies `app_id=config.audit.app_id`
  4. `issues.py:645` `issues_render.render_clean_scan_body(ctx)`
  5. `issues_render.py:246` fields dict sets `"APP_ID": ctx.app_id`
  6. `issues_render.py:256` `body = body.replace("{" + key + "}", value)`
- **Root Cause**: User-supplied `--app-id` is rendered into a GitHub markdown issue body without neutralizing markdown link/code metacharacters or HTML tags.
- **Exploitability**: Practical for any CLI user who can trigger a clean-scan notification; can be used to post clickable phishing links under the scanner's GitHub identity.

## Cross-Class Details

### #11 `--audit-actor` → LOG

- **Sink**: `vulnhunter-agent/agent/audit.py:385-391` (`_common_scan_fields`)
- **Suspected class**: LOG
- **Reason**: `audit_actor` is emitted into JSONL audit events. The value is serialized with `json.dumps` and redacted, so no INJ sink is reached, but it is a log-stream field.

### #12 `--repo-property` → LOG

- **Sink**: `vulnhunter-agent/agent/audit.py:792-794`
- **Suspected class**: LOG
- **Reason**: Arbitrary `NAME=VALUE` pairs are merged into the findings-event record under attacker-chosen keys, allowing overwrite of fixed fields (e.g., `severity`, `cwe`) in the JSONL findings stream. This affects log/findings integrity, not an INJ parser.
