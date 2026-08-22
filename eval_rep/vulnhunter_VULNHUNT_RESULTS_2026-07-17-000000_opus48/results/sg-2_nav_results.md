# SG-2 — NAV class trace results (verify mode, App 1: vulnhunter-agent) — PRIORITY

Partition: SG-2 (verify) — PRIORITY. Class group: CSRF, IDOR, auth bypass,
conditional validation bypass, identity spoofing, confused deputy, security-signal
spoofing, mass assignment, parameter pollution.

Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent`

## Disposition summary

| # | Input | Disposition |
|---|-------|-------------|
| 2 | `issue_urls` (CLI positional) | CANDIDATE (origin of attacker host/owner/repo → VULN-101/102/103) |
| 3 | `args.*` (CLI flags) | DESIGN-INTENT — operator-supplied config; `--commit` hex-SHA validated (`clone.py:205`); no NAV sink |
| 10 | `parse_issue_url` / `issue_host` | **CANDIDATE** → VULN-101 (confused deputy: scan credential → attacker host), VULN-102 (attacker owner/repo drives report path) |
| 11 | `FetchedIssue` body/title/state | CANDIDATE (body) → VULN-102 via markers; title/state = SAFE. Body→LLM prompt-injection = CROSS-CLASS(INJ) |
| 12 | `userContentEdits` → `reconstruct_original` | CANDIDATE → VULN-102 — attacker-authored edit history chooses the "original" body / markers; no authenticity binding |
| 13 | markers `vulnfix-key`/`finding-id`/`results-dir` | **CANDIDATE** → VULN-102 (authenticity/IDOR). Path traversal SAFE (`_RE_RESULTS_DIR`+`_RESULTS_DIR_FORBIDDEN`+`_contained_run_dir`) |
| 14 | comments → narrative + preflight | CROSS-CLASS(INJ) — LLM prompt-injection (wrapped/neutralized). Repo-hint path = #16 |
| 15 | events (actor/commit_id) | SAFE — `actor` only labels neutralized narrative; `commit_id` stored but never a checkout target (checkout SHA is CLI `--commit`, verify.py:307) |
| 16 | `repo_hint` → clone | **CANDIDATE** (low) → VULN-103 — `allowed_hosts` includes the attacker issue `host` (verify.py:909), so a hint URL on the attacker host clones (SSRF; token withheld by path-prefix scope) |
| 17 | `stage_report` published tree | **CANDIDATE** → VULN-102 (attacker marker #13 selects which report tree is materialized). Content trusted, selector attacker-controlled |

---

## [VULN-101] Confused deputy — scan GitHub credential forwarded to attacker-controlled host
- **Input**: #10 — issue-URL host from `issue_host(url)` (attacker-authored/attacker-influenced per threat model, trust=A)
- **Class**: CWE-441 (Confused Deputy) / CWE-522 (Insufficiently Protected Credentials); SSRF dimension CWE-918 = CROSS-CLASS(INJ)
- **Severity**: High+ (leaks a privileged `scan`-role GitHub token → target-repo clone + issue-write scope → full account/repo compromise)
- **Location**: `agent/_github_verify.py:591-599` (`make_client` sets `Authorization: Bearer <scan_token>`), `agent/_github.py:24-32` (`api_base`), and `agent/verify.py:306-314` + `agent/clone.py:98-103`/`agent/_url.py:114` for the clone sink; driven from `agent/verify.py:188-197`
- **Gate 0 (intended?)**: No. Not a proxy; nothing about verify requires the *scan credential* to be delivered to an arbitrary host. GHE-host support is a feature, but binding the credential to an unvalidated attacker host is not. NAV Gate-0 exemption (confused deputy / outgoing credential) also applies.
- **Gate 1 (reachable?)**: Yes — `run_verify` dispatched from `__main__.py:1132-1143` on `--mode=verify` (production, no dev guard).
- **Gate 2a (attacker-controlled?)**: Yes — `host = issue_host(url)` (verify.py:188-194) is the bare hostname of the supplied issue URL; independent of `config.github.host`. Grep confirms the only host allowlist in the codebase (`allowed_clone_hosts`) guards input #16 only, not this path.
- **Gate 2b (sanitization?)**: None. `make_client(scan_token)` attaches the Bearer header unconditionally; every REST/GraphQL call targets `api_base(host)` → `https://<attacker-host>/api/v3`. On the clone path `_target_repo_url` builds `https://{host}/{owner}/{repo}.git` and `inject_token(url, scan_token, expected_host=host)` matches (both attacker host) → embeds `x-access-token:<scan_token>@<attacker-host>`. Two distinct sinks (httpx headers; git subprocess), one root cause.
- **Gate 3 (new capability?)**: Attacker who supplies/influences a verify issue URL on their host (`https://evil.tld/o/r/issues/1`) receives the scan token at `https://evil.tld/api/v3/...` (REST) and again on `git clone`. Concrete outcome: theft of a GitHub token the attacker did not previously hold. Gate-3 exempt regardless (credential exfiltration to attacker origin).
- **Entry Point**: `agent --mode=verify <issue-url>` → `run_verify`
- **Data Flow**: issue URL (#2) → `issue_host` (`_github_verify.py:185-191`) → `host` (verify.py:194) → `make_client(scan_token)` (verify.py:197) → `get_issue`/`list_comments`/`list_events`/`list_user_content_edits`/`post_comment` all via `api_base(host)`; **and** → `_target_repo_url` (verify.py:643-647) → `clone_target_repo(..., github_token=scan_token, github_host=host)` → `inject_token` (`_url.py:114`) → token on wire to attacker host.
- **Root Cause**: The issue host is trusted verbatim to build both the API base and the clone URL while a static high-privilege Bearer/basic-auth credential rides on every request; no allowlist binds `host` to a trusted set. A single host-allowlist check in `run_verify` closes both sinks.
- **Exploitability**: Single request; no victim interaction beyond the URL being fed to verify. Corroborated independently by SG-2 LOG (VULN-001/002).

## [VULN-102] IDOR / data-authenticity — attacker markers select an unrelated scan report (confused deputy)
- **Input**: #13 `vulnhunt-results-dir` (+ companion `vulnfix-key`/`finding-id`), sourced from attacker-authored issue body (#11) or attacker-crafted edit history (#12); materialized at #17
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-639 (IDOR) — Resource ID Gate
- **Severity**: High (state of the verdict) / min Medium — cross-principal read: attacker selects any published report under any `<owner>/<repo>` in the operator reports repo and skews the advisory verify verdict
- **Location**: `agent/verify_extract.py:109-145` (`extract_markers`), `agent/issues_remote_report.py:169-285` (`download_named_report`), `agent/verify_resolve.py:201-256` (`stage_report`)
- **Gate 0 (intended?)**: NAV-exempt. Class file forbids "passthrough by design" dismissal for orchestrator forwarding, and authenticity/Resource-ID-Gate findings are not cleared by DESIGN-INTENT. The in-code "accepted risk" note (`verify_resolve.py:218-233`, self-labeled VULN-005/006) is a documented gap, not a control.
- **Gate 1 (reachable?)**: Yes — `stage_report` called at verify.py:322-328 on every verify run.
- **Gate 2a (attacker-controlled?)**: Yes on both axes. `results_dir_name` = attacker marker; `source_owner/source_name` = `parse_owner_repo(target_repo_url)` where the URL is built from the attacker issue owner/repo. Reconstruction (#12) lets the attacker pick which historical body — hence which markers — is authoritative.
- **Gate 2b (sanitization?)**: Resource ID Gate (a) fails — there is **no** check binding the caller/finding to the selected report; the regex only validates the *shape* of `results_dir_name` (format validation ≠ authorization). Path traversal is separately blocked (not the issue here).
- **Gate 3 (new capability?)**: Attacker points verify at an unrelated (e.g., known-FIXED) report so the LLM issues a FIXED verdict for an unfixed finding, or reads a report scoped to a different owner/repo present in the operator reports repo. Report download itself uses `reports_token` against operator `publish.destination_repo` (host = `config.github.host`) — so no credential leak here, but the *selector* is unauthenticated.
- **Entry Point**: `agent --mode=verify <issue-url>`
- **Data Flow**: issue body/edit-history (#11/#12) → `reconstruct_original` (`_body_reconstruct.py:43-92`) → `extract_markers` (`verify_extract.py:109-145`) → `records[0].markers.results_dir` (verify.py:222) → `stage_report`/`download_named_report` → `shutil.copytree` into run scratch (#17) → consumed as ground-truth report by the verify skill.
- **Root Cause**: The three markers carry no cryptographic/authenticity binding to the finding under review; the code trusts an attacker-authored identifier to choose which scan is verified.
- **Exploitability**: Requires the attacker to author/edit the issue (the documented threat model). Impact bounded to advisory-verdict corruption + cross-report read unless the wrapping orchestrator constrains issue authorship — which is exactly the deferred control.

## [VULN-103] repo_hint clone allowlist trusts the attacker issue host (SSRF, low)
- **Input**: #16 `repo_hint` (from attacker comments via Haiku pre-flight)
- **Class**: CWE-918 (SSRF) — CROSS-CLASS(INJ) for the request-forgery core; NAV-relevant as an allowlist-scope defect
- **Severity**: Low (git clone to attacker host; operator token withheld — `authorized_token_path_prefixes` scopes token attachment to alias owners, empty→none)
- **Location**: `agent/verify.py:909` (`allowed_hosts=(host, *config.verify.allowed_clone_hosts)`), `agent/verify_resolve.py:63-100` (`resolve_repo_hint`)
- **Gate 0/1**: Reachable pre-flight; not intended (the allowlist is meant to *restrict* clone targets, but it folds the attacker-derived `host` into the allowed set).
- **Gate 2a/2b**: `host` is attacker-controlled (VULN-101). Because it is added to `allowed_hosts`, a hint URL like `https://<attacker-host>/o/r` passes the SSRF guard and is cloned. Token attachment is correctly denied for non-alias paths (`inject_token` path-prefix scope), so no credential leak — the residual is an outbound fetch to an attacker-chosen host.
- **Gate 3**: Attacker induces the agent to git-clone from a server they control (blind SSRF / request from the agent's network position). Same root cause as VULN-101 (attacker host trusted); fixing the host allowlist removes the auto-trust.
- **Root Cause**: The clone-host allowlist is seeded with the untrusted issue host rather than only operator config.

---

## Absent-input / CVB analysis
- Verify is a CLI batch tool, not a network endpoint; there is no per-request auth block to fail open. No CSRF surface (no browser-origin state change).
- Companion-input check: `results-dir`/`vulnfix-key`/`finding-id` are all *required* (`extract_markers` raises `MarkerExtractionError` on any missing) → fails closed on absence. The weakness is authenticity (VULN-102), not presence-gating.
- Homogeneity + `_verify_entry_count` enforce shape, not authorization.

## Authorization-helper coverage audit
- Verify handlers (`get_issue`/`post_comment`/`reopen_issue`) are GitHub REST wrappers; authorization is GitHub-side via the Bearer token. No sibling handler invokes an app-layer authz helper that another omits → no CWE-862 gap within this module. The real authz gaps are the credential-trust (VULN-101) and marker-authenticity (VULN-102) issues above.

## Notes
- No CSRF, mass-assignment (no request-body DTO with unfiltered field mapping on this
  path), parameter-pollution, or identity-spoofing-into-outbound-header findings on the
  verify path. Outbound audit identity uses `config.audit.actor` (trusted config), and
  `from_status`/verdict mapping is server-derived, not attacker-set.
- VULN-101 corroborated by SG-2 LOG (their VULN-001/002, CWE-522); classified here under
  NAV confused-deputy per the class-file "Outgoing Credential Analysis" sink. VULN-102 is
  the CROSS-CLASS(NAV, CWE-345) item the LOG agent deferred — owned here as a full CANDIDATE.
