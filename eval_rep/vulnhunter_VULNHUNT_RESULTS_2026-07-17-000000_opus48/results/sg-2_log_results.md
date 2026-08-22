# SG-2 — LOG class trace results (verify mode, App 1: vulnhunter-agent)

Partition: SG-2 (verify) — PRIORITY. Class group: Race/cache/credential-scope/
resource-exhaustion/prototype-pollution/crypto/integer-overflow.

Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent`

## Disposition summary

| # | Input | Disposition |
|---|-------|-------------|
| 2 | `issue_urls` (CLI positional) | CANDIDATE (feeds VULN-001/002 via host) |
| 3 | `args.*` (CLI flags) | SAFE — operator-controlled; `--commit` hex-SHA validated (`clone.py:205` `_COMMIT_SHA_RE`) |
| 10 | `parse_issue_url` / `issue_host` | **CANDIDATE** → VULN-001, VULN-002 (attacker host → Bearer/token leak) |
| 11 | `FetchedIssue` body/title/state | SAFE (LOG) — no crypto/race/exhaustion sink; body→regex markers + LLM-as-data. Prompt-injection = CROSS-CLASS(INJ), not my class |
| 12 | `userContentEdits` → reconstruct | SAFE — CWE-400 bounded (`_MAX_EDIT_DIFF_BYTES`, `_MAX_EDIT_TOTAL_BYTES`, `first:100`), `_github_verify.py:439-540` |
| 13 | markers (`results-dir`) | SAFE (traversal) — regex-constrained + `_RESULTS_DIR_FORBIDDEN` + `_contained_run_dir`. Authenticity gap = DESIGN-INTENT (see below) |
| 14 | comments → preflight LLM / comments.md | SAFE — CWE-400 bounded (`_MAX_COMMENT_PAGES`,`_MAX_TIMELINE_BYTES`); boundary-marker neutralized. LLM injection = CROSS-CLASS(INJ) |
| 15 | events (actor/commit_id) | SAFE — CWE-400 bounded (`_MAX_EVENT_PAGES`) |
| 16 | `repo_hint` → clone | SAFE (LOG) — SSRF/credential-scope guarded: `allowed_clone_hosts` allowlist + `authorized_token_path_prefixes` (empty→no token). `verify_resolve.py:63-100`, `_url.py:80-126` |
| 17 | `stage_report` published tree | DESIGN-INTENT (authenticity) — see VULN-003 note; path-constrained, content trusted |

---

## [VULN-001] Verify-mode scan Bearer token leaked to attacker-chosen host (REST/GraphQL)
- **Input**: #10 — issue-URL host from `issue_host(url)` (attacker-authored/attacker-influenced per threat model)
- **Class**: CWE-522 (Insufficiently Protected Credentials) / CWE-918 (SSRF)
- **Severity**: High+
- **Location**: `agent/_github_verify.py:591-599` (`make_client`), `agent/_github.py:24-32` (`api_base`), driven from `agent/verify.py:188-197`
- **Gate 0**: Not intended behavior — verify targets a GitHub host; there is no feature requiring the *scan credential* to be sent to an arbitrary attacker host. Not a proxy.
- **Gate 1**: Reachable — `run_verify` dispatched from `__main__.py:1132` on `--mode=verify` (production).
- **Gate 2a**: Attacker-controlled — `host = issue_host(url)` (verify.py:188-194) is the bare hostname of the supplied issue URL; no relation to `config.github.host`.
- **Gate 2b**: No sanitization — `make_client(scan_token)` puts `Authorization: Bearer <scan_token>` in the client headers unconditionally (`_headers`, line 115-120); every REST/GraphQL call uses `api_base(host)` → for any non-`*.github.com` host returns `https://<host>/api/v3`. **No host allowlist anywhere** (grep confirmed: `allowed_clone_hosts` guards only input #16, not this path).
- **Gate 3**: New capability — attacker who gets a verify issue URL pointed at their host (`https://evil.tld/o/r/issues/1`) receives the `scan`-role GitHub token (clone-target + issue-post scope) at `https://evil.tld/api/v3/repos/o/r/issues/1`. Full credential theft.
- **Data flow**: issue URL → `issue_host` (`_github_verify.py:185-191`) → `host` (verify.py:194) → `make_client(scan_token)` (verify.py:197) → `get_issue`/`list_comments`/`list_events`/`list_user_content_edits`/`post_comment` → `api_base(host)` (`_github.py:24-32`) → `Bearer scan_token` sent to attacker host.
- **Root cause**: Issue host is trusted verbatim to build the API base while a static Bearer credential rides on every request; no allowlist binds `host` to `config.github.host`.

## [VULN-002] Same scan token leaked to attacker host via target-repo git clone
- **Input**: #10 — issue-URL host → `_target_repo_url`
- **Class**: CWE-522
- **Severity**: High+
- **Location**: `agent/verify.py:306-314,643-647`; `agent/clone.py:98-103` (`inject_token`); `agent/_url.py:80-126`
- **Gate 0/1/2a**: as VULN-001 — reachable, attacker host.
- **Gate 2b**: `_target_repo_url` builds `https://{host}/{owner}/{repo}.git` (attacker host); `clone_target_repo` passes `github_token=scan_token, github_host=host` with `allowed_path_prefixes=None` (unrestricted). `inject_token` matches host (both attacker) → embeds `x-access-token:<scan_token>@evil.tld`. Token sent to attacker on `git clone`.
- **Gate 3**: Credential theft (same token, distinct sink: git subprocess vs httpx headers).
- **Root cause**: Shared with VULN-001 (no host allowlist). Distinct sink; a host-allowlist fix in `run_verify` closes both.

## [VULN-003 note] results-dir / marker authenticity — DESIGN-INTENT
Input #13/#17: `results-dir`, `vulnfix-key`, `finding-id` markers have no authenticity
binding to the finding (CWE-345). Self-documented accepted risk in
`verify_resolve.py:218-233` (VULN-005/006). Path traversal IS blocked
(`verify_extract._RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN` + `_contained_run_dir`).
Trust-boundary/authenticity is CROSS-CLASS(NAV, CWE-345), explicitly deferred to the
wrapping orchestrator by design. Not a LOG-class sink.

## Notes
- No crypto-primitive, race-condition, prototype-pollution, or integer-overflow issues
  found on the verify path. CWE-400 resource bounds are present and effective on all
  timeline fetches (comments/events/edits).
- VULN-001 and VULN-002 share one root cause (no host allowlist) and one fix, but hit
  two distinct sinks (httpx Authorization header vs git basic-auth URL).
