# SG-1 INJ Results — clone / URL partition

Class group: INJ (SQL, command, path, SSRF/URL, XSS, redirect, XXE, LDAP, query-lang, code eval, upload)

## Dispositions

| # | Disposition | Sink | Notes |
|---|---|---|---|
| A1 | SAFE (command-inj) | `clone.py:118-119` git clone argv | static list argv, no `shell=True`, `--` end-of-options, `_reject_option_like` (`:109`). Path-target concern captured under A8. |
| A2 | SAFE (command-inj) | via A1 | `repo_url = args.targets[0]` → `shallow_clone`; same hardened argv. |
| A7 | SAFE | `clone.py:56-64` | `repo_url` → argv (A1). `github_token/host`, `clone_base_dir` internal (config). token host-allowlisted. |
| A8 | **CANDIDATE** | `clone.py:52,81-88` | Path traversal CWE-22. See VULN-501. |
| A9 | SAFE (command-inj) | `clone.py:250-282` | `commit` hex-validated `_COMMIT_SHA_RE` (`:205`); `repo_url` argv hardened; `--` before URL (`:248-258`). |
| A10 | SAFE (SSRF/URL) | `_url.py:80-126` | Token injected only when `scheme∈{http,https}` + `hostname==expected_host` (`:114`) + no existing userinfo. URL passed as single git argv positional (no arg-injection). Token never leaks off-host. |
| A19 | **CROSS-CLASS (LOG)** | `runner.py:211` prompt, `runner.py:571,578` audit `repo_slug` | Post-clone origin URL from attacker-controlled `.git/config` → `_normalize_repo_url` → interpolated into LLM prompt string and audit event. No INJ sink (no SQL/cmd/path/URL/HTML). Suspected class: LOG (prompt/audit injection). |

## CANDIDATE detail

#### [VULN-501] Path traversal via unsanitized `.`/`..` in derived clone dir name
- **Input**: A8 — `_derive_repo_name(repo_url)`, repo URL last path segment
- **Class**: CWE-22 Path Traversal
- **Severity**: Medium (Low–Medium; attacker already induces the scan)
- **Location**: `agent/clone.py:52` (sanitizer) → `:81` (`target = base / name`) → `:84-88` reuse/`shutil.rmtree`
- **Gate 0**: Not intended — `_derive_repo_name` exists to produce a filesystem-safe name; allowing traversal defeats its purpose.
- **Gate 1**: Reachable — `shallow_clone` called at `__main__.py:902`, `verify_resolve.py:148,188`.
- **Gate 2a**: Attacker-controlled — repo_url is the scanned repo (threat model).
- **Gate 2b**: Sanitizer `re.sub(r"[^A-Za-z0-9._-]", "_", last)` INCLUDES `.` in the allow-class, so a segment of `..` (or `.`) passes through unchanged. `urlparse` path last segment cannot contain `/`, so traversal is single-level: `target = base/".."` (base's parent) or `base/"."` (base). No `.resolve()` on `target`.
- **Gate 3**: New capability — clone target escapes `clone_base_dir`. Reuse path (`:85`) returns `base/".."` so the scanner operates on the parent directory (out-of-sandbox read scope); with `re_clone=True` (`__main__.py:906`) `shutil.rmtree(base/"..")` (`:88`) deletes the parent of the clone base.
- **Entry Point**: `--mode=scan <repo_url>` (`__main__.py:109`)
- **Data Flow**: `args.targets[0]` (`__main__.py:797`) → `shallow_clone(repo_url,…)` → `_derive_repo_name` (`clone.py:52`) → `target = base / ".."` (`:81`) → `target.exists()` reuse / `shutil.rmtree(target)` (`:84-88`)
- **Root Cause**: Repo-name sanitizer permits `.`/`..`; derived name is joined to base without resolving/validating containment.
- **Exploitability**: Straightforward (repo URL ending `/..`); impact bounded to one directory level up and gated on `re_clone` for the destructive variant.

## Fix hint (advisory)
Reject or replace bare `.`/`..` names, and assert `target.resolve()` is within `base.resolve()` before reuse/rmtree.
