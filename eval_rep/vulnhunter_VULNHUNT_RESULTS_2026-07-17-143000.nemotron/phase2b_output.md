# Phase 2b Verification Results

## Summary
Merged 19 result files (18 partition trace agents + 1 sink-driven audit). 
Total candidates before verification: **14 unique candidates** across 6 partitions.

## Verification Results

### CONFIRMED (Pass All Gates)

| VULN-ID | Title | Class | Severity | Partition | Input | Sink |
|---------|-------|-------|----------|-----------|-------|------|
| VULN-001 | TLS cert validation globally disabled | LOG | High+ | SG-5 / Sink | #10 | `build_settings.py:88` |
| VULN-002 | Confused Deputy: scan_token attached to attacker-chosen repo | NAV | High | SG-3 | #6, #1 | `clone.py:98-103` |
| VULN-003 | Issues target repo defaults to attacker-controlled repo_url | NAV | High | SG-4 | #1, #9 | `issues.py:620-650` |
| VULN-004 | Clone directory reuse without validation (TOCTOU) | NAV | Medium | SG-6 | #11 | `clone.py:83-88` |
| VULN-005 | Prior results detection bypass / fake results injection | NAV | Medium | SG-6 | #12 | `runner.py:228-244, 411-431` |
| VULN-006 | Path traversal via rglob in results discovery | INJ | Medium | SG-4 / SG-6 | #11 | `issues_extract.py:400-420` |
| VULN-006 | OAuth token refresh race condition (no locking) | LOG | Medium | SG-5 / Sink | #10 | `auth.py:70-113` |
| VULN-007 | Stalled continuations counter bypass via spurious subagents | LOG | Medium | SG-5 / Sink | #10 | `runner.py:1169-1180` |
| VULN-008 | OAuth token refresh no request-type branching | LOG | Medium | Sink | #6 | `auth.py:80-113` |

### ELIMINATED (Failed Gates)

| Candidate | Reason |
|-----------|--------|
| SG-1 INJ: Path traversal via repo name | Gate 2b FAIL — `_derive_repo_name()` sanitizes with `re.sub(r"[^A-Za-z0-9._-]", "_", last)`; `_reject_option_like()` blocks option-like args; git `--` separator used |
| SG-1 INJ: SSRF via clone URL | Gate 2b FAIL — `_url.py:_path_is_authorized()` enforces prefix match; token only injected when host matches; no user-controlled path traversal |
| SG-1 INJ: Argument injection in git | Gate 2b FAIL — `_GIT_EXECUTABLE` from `shutil.which()` at module load; `_reject_option_like()` at `clone.py:31-41`; `--` end-of-options separator |
| SG-2 INJ: GitHub API response injection | Gate 2b FAIL — JSON parsing only; no eval/exec; pagination bounds enforced (`max_comment_pages`, etc.) |
| SG-3 INJ: Token injection in clone URL | Gate 2b FAIL — Same protections as SG-1; host match required; path prefix allowlist |
| SG-5 INJ: SDK message stream injection | Gate 1 FAIL — No INJ-class sink reached; message stream only reaches safe sinks (logging, JSON parsing) |
| SG-6 INJ: Git rev-parse command injection | Gate 2b FAIL — Static argv; `_GIT_EXECUTABLE` from `shutil.which()` |
| SG-3 NAV: Conditional validation bypass (token presence) | Gate 3 FAIL — Token absence causes clone to fail (not bypass); not a security check skip |
| SG-4 NAV: Path traversal in rglob | CONFIRMED as VULN-006 (cross-class) |
| SG-5 LOG: TLS disabled | CONFIRMED as VULN-001 |
| SG-5 LOG: OAuth race condition | CONFIRMED as VULN-007 |
| SG-5 LOG: Stalled continuations bypass | CONFIRMED as VULN-007 |
| Sink NAV: GitHub token confused deputy | CONFIRMED as VULN-002 (same root cause) |
| Sink LOG: OAuth token over-permissioned | CONFIRMED as VULN-008 |

### INPUT DISPOSITION SUMMARY

| Input | Total Candidates | Confirmed | Eliminated | Cross-Class |
|-------|------------------|-----------|------------|-------------|
| #1 (repo URL) | 3 | 1 (VULN-002) | 2 | 0 |
| #2 (issue URLs) | 1 | 0 | 1 | 0 |
| #3 (config path) | 1 | 0 | 1 | 0 |
| #4 (model override) | 1 | 0 | 1 | 0 |
| #5 (clone dir) | 0 | 0 | 0 | 0 |
| #6 (GitHub tokens) | 4 | 2 (VULN-002, VULN-008) | 2 | 0 |
| #7 (config TOML) | 3 | 0 | 3 | 0 |
| #8 (effective_url) | 1 | 0 | 1 | 0 |
| #9 (issue API data) | 2 | 1 (VULN-003) | 1 | 0 |
| #10 (SDK stream) | 4 | 3 (VULN-001, VULN-006, VULN-007) | 1 | 0 |
| #11 (cloned repo) | 2 | 1 (VULN-004, VULN-006) | 1 | 0 |
| #12 (results dir) | 2 | 1 (VULN-005) | 1 | 0 |

## Gate 3 (New Capability) Analysis

All confirmed vulnerabilities pass Gate 3 — each demonstrates a new capability the attacker gains:
- **VULN-001**: MITM on ALL TLS connections (API creds, tokens, data)
- **VULN-002**: Attacker-chosen repo gets operator's GitHub token
- **VULN-003**: Attacker redirects issue posting to any repo
- **VULN-004**: Attacker plants malicious repo scanned instead of target
- **VULN-005**: Attacker injects fake results or DoS prior-results check
- **VULN-006**: Path traversal escapes clone boundary
- **VULN-007**: Unlimited scan continuations via spurious subagents
- **VULN-008**: Any operation gets full OAuth credentials (no least privilege)

## Authorization Delegation Rule Assessment

- **VULN-002, VULN-003, VULN-008**: Threat model has all-NONE auth fields. Authorization Delegation Rule (Phase 2b §8) does NOT apply — no upstream crypto binding to downgrade.
- **VULN-004, VULN-005**: Local FS attacks — no delegation possible.
- **VULN-001, VULN-006, VULN-007**: LOG class — Authorization Delegation Rule not applicable.

## Next Steps

Proceed to Phase 3 (Reproduce, Test, Fix) for 8 confirmed VULN-NNN findings.