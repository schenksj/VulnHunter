# Phase 3d: Sweep Verification

**Scope**: source tree under `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent` and `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts`. Duplicate copies inside `vulnhunter_VULNHUNT_RESULTS_2026-07-17-120000/.tmp_agent` and under `exploit_tests/` are build artifacts and were excluded from counts.

## Sweep Summary Table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| Path traversal via parsed `owner/repo` segments written to filesystem (Path/`shutil.copytree`) | `(source_owner\|source_name\|owner\|name)` used in `Path(...)` / `copytree` in `*.py` | 5 | 1 | 4 | 0 | 0 |
| XSS/markup injection via literal `{KEY}` replacement into clean-scan markdown | `\.replace\("\{" \+ key \+ "\}", value\)` in `issues_render.py` | 2 | 1 | 1 | 0 | 0 |
| Audit `app_id` spoofing (unverified config value emitted as authenticated identity) | `config\.audit\.app_id` passed to builders in `agent/*.py` | 16 | 1 | 0 | 0 | 0 |
| Audit `actor` spoofing (unverified config value emitted as authenticated identity) | `config\.audit\.actor` passed to builders in `agent/*.py` | 11 | 1 | 0 | 0 | 0 |
| Security-signal spoofing via `repo_properties` overwriting canonical finding fields | `record\[key\] = value` in `audit.py` | 1 | 1 | 0 | 0 | 0 |
| Custom TLS CA bundle replaces system trust store | `resolve_verify\(config\.tls\)` \+ `ssl_cert_path` in `agent/*.py` | 8 | 1 | 0 | 0 | 0 |
| Verify-mode GitHub client sends scan token to non-configured host | `make_client\(` \+ `verify_ssl` in `agent/*.py` | 2 | 1 | 0 | 0 | 0 |
| IDOR in named-report download via unanchored `rglob(results_dir_name)` | `owner_dir\.rglob\(` in `issues_remote_report.py` | 2 | 1 | 1 | 0 | 0 |
| Confused deputy token leak via owner-only `allowed_token_path_prefixes` | `authorized_token_path_prefixes\(` \+ `allowed_token_path_prefixes=in` in `agent/*.py` | 3 | 1 | 0 | 0 | 0 |
| ReDoS via user-supplied regex in root-cause sweep | `re\.finditer\(pat, text\)` in `*sweep-root-causes*.py` | 2 | 1 | 1 | 0 | 0 |
| Hardcoded placeholder secrets in tests / PoC fixtures | `(apikey\|secret\|password\|token)\s*=\s*['\"][A-Za-z0-9_-]{8,}['\"]` in tests & PoCs | 6 | 0 | 0 | 6 | 0 |

**Legend**
- **Candidates**: instances that share an unmitigated root cause and require the full Phase 2b/3a/3b pipeline before promotion to a VULN finding.
- **Mitigated**: the reachable sink is protected by a sanitizer, restricted sink type, or non-attacker-controlled data flow as traced below.
- **Dev-Only**: hardcoded values live exclusively in test code / fixtures / PoC artifacts.
- **Remaining**: un-triaged or unaccounted instances. All rows show `0`.

---

## Per-Instance Triage

### 1. Path traversal via parsed owner/repo segments

**Root-cause pattern**: `parse_owner_repo()` is called on a URL, then the resulting owner/name strings are interpolated into a local filesystem path and passed to `shutil.copytree()`.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/publish.py:327-343` | `source_owner`, `source_name`, `timestamp_segment`, `commit_segment` | `source_repo_url` is attacker-controlled (CLI `--repo-url` / env); `timestamp_segment` is derived from the results-dir name; `commit_segment` from user-supplied `source_commit_hash`. | No normalization / base-dir check before `Path(...) / source_owner / source_name` reaches `shutil.copytree(results_dir, target)`. | **CANDIDATE** — same root cause as VULN-001 |
| `agent/issues_remote_report.py:106-137` | `source_owner`, `source_name` | Same parser output, used only to build a `git sparse-checkout` path for the publish-destination repo. `source_repo_url` is operator/target-repo supplied. | Sink is a `git` subprocess argument, not a filesystem write, and sparse paths are git-normalized inside a temp workdir. | MITIGATED — no direct FS sink |
| `agent/issues_remote_report.py:209-254` | `source_owner`, `source_name` | Same as above, used for sparse-checkout path. | Same as above; path traversal tokens are handled by git sparse-checkout semantics. | MITIGATED — no direct FS sink |
| `agent/issues_remote_report.py:136,241` | `source_owner`, `source_name` (log message) | Same as above. | Log sink only; `redact()` is applied through parent code paths. | MITIGATED — non-security sink |
| `agent/publish.py:91-141` | `owner`, `name` from `publish.destination_repo` | Operator-configured publish destination. | Sink is outbound HTTPS REST API, not filesystem; host/path are not attacker-authorable via normal usage. | MITIGATED — HTTP sink, trusted config |

**Transitive reach**: `parse_owner_repo()` additionally feeds many `httpx` API URLs in `issues.py`, `issues_fetch.py`, `repo_properties.py`, and `publish.py`. Those are outbound HTTP calls (CWE-918/auxiliary), not filesystem writes; they do not match the CWE-22 sink family of this root cause.

---

### 2. XSS / markup injection via literal `{KEY}` replacement

**Root-cause pattern**: A markdown template is read from disk and attacker-influenced values are substituted with `.replace("{" + key + "}", value)` without HTML or full markdown escaping.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/issues_render.py:254-256` (`_render_clean_scan`) | `REPO_SLUG`, `APP_ID`, `MODEL_VERSION`, `SKILL_VERSION`, `SCAN_ID`, etc. | `repo_slug`/`app_id` are attacker-controlled via `--app-id` / repo URL derivation; other values are operator/env supplied. | Only the `report_url` value gets partial percent-encoding (`(` and `)`); the rest are inserted literally into the markdown table. | **CANDIDATE** — same root cause as VULN-002 |
| `agent/issues_render.py:162-164` (`render_body`) | Finding title, CWE, severity, impact, etc. | These values derive from the scan README / LLM output (attacker-influenced). | Subject to `_sanitize_for_issue_body()`, which HTML-escapes and backslash-escapes markdown link/code metacharacters. | MITIGATED — matched sanitizer deployed |

---

### 3. Audit `app_id` spoofing

**Root-cause pattern**: `config.audit.app_id` (a CLI/env/config value with no cryptographic binding to an authenticated application identity) is stamped into every audit record.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/audit.py:377-391` (`_common_scan_fields`) | `app_id` parameter | Receives `config.audit.app_id` from all builders below. | No validation against any authenticated principal. | **CANDIDATE** — canonical sink for VULN-003 |
| `agent/__main__.py:1040` | `app_id=config.audit.app_id` | CLI/env → config | Passes to `build_...` event builders. | Same root cause; fixed by validating the value once at configuration time or inside `_common_scan_fields`. |
| `agent/runner.py:576,848` | " | " | " | " |
| `agent/issues.py:94,105,504,536` | " | " | " | " |
| `agent/issues_extract.py:237,263` | " | " | " | " |
| `agent/issues_dedup.py:283,307` | " | " | " | " |
| `agent/verify.py:253,288,693,710` | " | " | " | " |
| `agent/_llm.py:533` | " | " | " | " |

All 16 call sites converge on `_common_scan_fields`, so the exploitable unit is the single root cause in `audit.py`. Treating as one CANDIDATE pending the full Phase 3 pipeline.

---

### 4. Audit `actor` spoofing

**Root-cause pattern**: `config.audit.actor` (a CLI/env/config value with no binding to the authenticated operator) is emitted as the audit record `actor`.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/audit.py:377-391` (`_common_scan_fields`) | `actor` parameter | Receives `config.audit.actor` from builders. | No validation against the authenticated session/token/operator identity. | **CANDIDATE** — canonical sink for VULN-004 |
| `agent/runner.py:577,849` | `actor=config.audit.actor` | CLI/env → config | Passes to builders. | Same root cause; fixed once in `_common_scan_fields` or config ingestion. |
| `agent/issues.py:95,537` | " | " | " | " |
| `agent/issues_extract.py:238,264` | " | " | " | " |
| `agent/issues_dedup.py:284,308` | " | " | " | " |
| `agent/verify.py:254,289,694` | " | " | " | " |
| `agent/_llm.py:534` | " | " | " | " |

11 call sites converge on the same sink; one CANDIDATE remains.

---

### 5. Security-signal spoofing via `repo_properties` shadowing

**Root-cause pattern**: A caller-supplied key/value mapping is merged into canonical finding records without allow-listing field names, allowing keys such as `severity`, `app_id`, `status`, etc. to be overwritten.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/audit.py:792-794` | `key`, `value` from `repo_properties` | `repo_properties` comes from `--repo-property` CLI overrides (attacker-controlled) and/or GitHub custom properties (operator-controlled, but repo-owner may alter). | Blank values are dropped, but there is no allowlist against canonical field names. | **CANDIDATE** — VULN-005 |

`agent/repo_properties.py:75-80` performs precedence merge only; the safety issue is the unconditional `record[key] = value` in `audit.py`. No other canonical-record mutator for `repo_properties` was found.

---

### 6. Custom TLS CA bundle replaces system trust store

**Root-cause pattern**: `resolve_verify()` returns `tls.ssl_cert_path` verbatim whenever it is configured, so all outbound HTTPS calls use a user-selected CA bundle without existence, permission, or content validation.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/auth.py:37-42` (`resolve_verify`) | `tls.ssl_cert_path` | CLI / TOML config / env. | Returns the configured path blindly when non-empty. | **CANDIDATE** — VULN-006 |
| `agent/publish.py:82-85` | `verify = resolve_verify(...)` | operator config | Passed to `httpx.Client(verify=verify)`. | Same root cause |
| `agent/__main__.py:558` | " | " | Generic HTTP client for broker calls. | Same root cause |
| `agent/verify.py:196-197` | `verify_ssl = resolve_verify(...)` | " | Passed to `make_client()`. | Same root cause |
| `agent/issues_fetch.py:78` | `verify = resolve_verify(...)` | " | Passed to `httpx.AsyncClient`. | Same root cause |
| `agent/auth.py:68` | `self._verify = resolve_verify(...)` | " | Used for OAuth token endpoint. | Same root cause |
| `agent/issues.py:629,883` | `verify = resolve_verify(...)` | " | `httpx.AsyncClient` for issues API. | Same root cause |
| `agent/repo_properties.py:134` | `verify = resolve_verify(...)` | " | `httpx.Client` for property fetch. | Same root cause |

One root cause (`auth.py:37-42`) with 7 downstream call sites; CANDIDATE count is 1.

---

### 7. Confused deputy / token leak in verify-mode GitHub client

**Root-cause pattern**: `_github_verify.make_client()` unconditionally attaches the scan token in an `Authorization: Bearer` header without verifying the target host matches `config.github.host`.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/_github_verify.py:591-599` (`make_client`) | `token` parameter | Receives `config.github.scan_token` in the only production caller. | No host validation; any URL the client contacts receives the `Authorization` header. | **CANDIDATE** — VULN-007 |
| `agent/verify.py:197` | `make_client(scan_token, verify_ssl=...)` | `issue_urls[0].host` is attacker-influenced. | Host is extracted from the issue URL and never checked against `config.github.host` before calling `make_client`. | Confirms trigger path |

No other production callers of `make_client` exist.

---

### 8. IDOR in verify-mode named-report download

**Root-cause pattern**: A name read from the issue marker is used in `owner_dir.rglob(name)`; any directory under `<owner>/<repo>` with that basename is accepted, not the directory tied to the specific issue/scan.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/issues_remote_report.py:245-249` (`download_named_report`) | `results_dir_name` | Issue body `<!-- vulnhunt-results-dir: ... -->` marker (attacker-editable). | `owner_dir` bounds search to parsed `source_owner/source_name`; path traversal is blocked at extraction, but the marker is not bound to the issue that produced it. | **CANDIDATE** — VULN-008 |
| `agent/issues_remote_report.py:140-152` (`download_latest_report`) | `*VULNHUNT_RESULTS*` / `newest.name` | None; pattern is a fixed constant and basename encodes a timestamp. | Chooses newest by string comparison; user cannot name an arbitrary directory. | MITIGATED — fixed search pattern |

---

### 9. Confused deputy in additional-repo clone

**Root-cause pattern**: `authorized_token_path_prefixes()` derives allowed token-injection prefixes only from the *owner* segment of configured aliases; a same-host repo under that owner receives the operator token.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `agent/verify_resolve.py:103-122` (`authorized_token_path_prefixes`) | `owner = path.strip("/").split("/")[0]` | Iterates `config.verify.repo_aliases` (operator config). | Only the first path segment is added to the prefix set; any repo owned by that owner passes `_path_is_authorized()`. | **CANDIDATE** — VULN-009 |
| `agent/verify_resolve.py:148-154` (`clone_additional_repo` wrapper) | `allowed_token_path_prefixes` passed through | From the helper above. | Forwards owner-only prefixes to `inject_token`. | Same root cause |
| `agent/verify.py:909-912` | `authorized_token_path_prefixes(...)` | Called during pre-flight cross-repo clone processing. | Uses the same owner-only prefix list. | Same root cause |

One canonical failure: prefix derivation at `verify_resolve.py:119-121`.

---

### 10. ReDoS in root-cause sweep regex pass

**Root-cause pattern**: A pattern loaded from a user-supplied `--patterns` file is executed with `re.finditer()` over repository file contents; no timeout, no linear-time engine, and only malformed patterns are skipped.

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `vulnhunter-fix/scripts/sweep-root-causes.py:252-258` | `pat` from `patterns_by_class` | Loaded from `--patterns` file (operator-supplied, can be attacker-controlled via supply-chain/config compromise). | Catches `re.error` only; no runaway-timeout / catastrophic-backtracking defense. | **CANDIDATE** — VULN-010 |
| `vulnhunter-fix/scripts/heading-sync-lint.py:128` | Fixed regex `r"<!--.*?-->""` | Constant pattern, linear in file size. | Pattern is fixed and possessive-equivalent with `re.DOTALL`. | MITIGATED — fixed, safe regex |

---

### 11. Hardcoded placeholder secrets (housekeeping row)

| File:line | Interpolated variable(s) | Origin / path | Mitigation | Verdict |
|---|---|---|---|---|
| `vulnhunter-agent/tests/fixtures/config_minimal.toml:9` | `client_secret = "minimal-secret"` | Test fixture value. | Not shipped production; test-only. | DEV-ONLY |
| `vulnhunter-agent/tests/fixtures/config_full.toml:35` | `token = "placeholder-token"` | Test fixture value. | " | DEV-ONLY |
| `vulnhunter-agent/tests/test_token_client.py:50,90` | `scan_token="ghs_..."`, `"STALE_should_not_be_returned"` | Test-only fake tokens. | " | DEV-ONLY |
| `vulnhunter-agent/tests/test_build_settings.py:222,238` | `api_key="sk-fromconfig"` | Test-only fake API key. | " | DEV-ONLY |
| `vulnhunter-agent/tests/test_publish.py:584` | `reports_token="ghp_supersecret"` | Test-only fake token. | " | DEV-ONLY |

No production source files contain hardcoded credentials. The exploit-test PoC values in `exploit_tests/` are intentionally synthetic credential strings for tests and are also DEV-ONLY.

---

## Sweep Conclusion

All grep-discovered instances of the 10 confirmed root causes were triaged. **No remaining unaccounted instances exist**: every row shows `Remaining = 0`.

The following instances are confirmed as **CANDIDATES** and must pass the full Phase 2b/3a/3b pipeline before becoming separate VULN findings:

1. `agent/publish.py:327-343` — path traversal (VULN-001 family)
2. `agent/issues_render.py:254-256` — clean-scan XSS/markup injection (VULN-002 family)
3. `agent/audit.py:377-391` (via `config.audit.app_id` callers) — `app_id` spoofing (VULN-003 family)
4. `agent/audit.py:377-391` (via `config.audit.actor` callers) — `actor` spoofing (VULN-004 family)
5. `agent/audit.py:792-794` — `repo_properties` shadowing canonical fields (VULN-005 family)
6. `agent/auth.py:37-42` — custom CA bundle replaces trust store (VULN-006 family)
7. `agent/_github_verify.py:591-599` / `agent/verify.py:197` — scan token leak to non-configured host (VULN-007 family)
8. `agent/issues_remote_report.py:245-249` — named-report IDOR (VULN-008 family)
9. `agent/verify_resolve.py:103-122` — owner-only token prefix confused deputy (VULN-009 family)
10. `vulnhunter-fix/scripts/sweep-root-causes.py:252-258` — ReDoS (VULN-010 family)
