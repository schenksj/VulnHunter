# Partition SG-2 (verify) — NAV Trace Results

> Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution
> Target: `/Users/schenksj/tmp/x/vulnhunter` (first-party Python under `vulnhunter-agent/`, import root `agent/`)
> Entry point: `python -m agent --mode=verify <issue-url>...`
> Mode: READ-ONLY / static only

---

## Input Dispositions

### #20 — CLI positional(s) `issue_urls` (`args.targets`)
**NO-MATCH** — Local CLI input supplied by the operator. Parsed via `parse_issue_url` (`_github_verify.py:123-182`) into `IssueRef(owner, repo, number, kind)`. The operator IS the caller; not attacker-controlled for NAV purposes. The parsed ref is used to construct GitHub API URLs (`_github_verify.py:246,285,348`) and the target clone URL (`verify.py:647`), but all downstream sinks are operator-steered by design.

### #21 — CLI `--commit`
**NO-MATCH** — Local CLI input. Validated as hex SHA 7-40 chars (`clone.py:28,205`). Flows only to git fetch/checkout argv (CWE-88, INJ class). Does not reach any NAV sink.

### #22 — CLI `--scratch-dir`
**NO-MATCH** — Local CLI input. Used as scratch base dir. Containment-checked at `verify.py:751-764` (`_contained_run_dir`). Does not reach any NAV sink.

### #23 — CLI `--no-post` / `--no-reopen`
**NO-MATCH** — Local CLI boolean flags. Control whether to post comments / reopen issues. These are operator decisions, not attacker inputs. No NAV sink.

### #24 — Issue URL → IssueRef (`ref.owner/repo/number`)
**NO-MATCH** — Parsed from operator-supplied CLI issue URL (`_github_verify.py:174`). Local trust. The ref identifies WHICH issue to fetch, but the operator chooses the URL. The ref fields flow to REST/GraphQL URL construction (`_github_verify.py:246,285,348,460,554,578`) and clone URL construction (`verify.py:647`). All sinks are operator-steered. Not attacker-controlled for NAV.

### #25 — GitHub issue body (`FetchedIssue.body`)
**DESIGN-INTENT** — The issue body is attacker-controllable (anyone who can create/edit an issue on a watched repo). It flows to:

1. **Marker extraction** (`verify.py:576-579` → `extract_markers`) — produces inputs #28-30, traced separately below.
2. **Body reconstruction** (`verify.py:556-562` → `reconstruct_original`) — picks the oldest edit snapshot as `original_body`.
3. **Archival comment** (`verify_post.py:167-170`): `archival_body = _ARCHIVAL_HEADER + original_body` → `post_comment(...)`. The agent posts the reconstructed original body as a GitHub comment under its own identity (scan token). The `_ARCHIVAL_HEADER` (`verify_post.py:44-52`) clearly labels the content as "the original body (reconstructed from GitHub's edit history)" reproduced "for reference and audit." This is the application's designed audit-trail feature — the agent intentionally archives the original body when tampering is detected. The content is labeled and demarcated, not vouchsafed as the agent's assertion. Gate 0: this is the designed function.
4. **Diagnostic logging** (`verify.py:542-544,568-572`) — body snippets logged to `agent.log`. CROSS-CLASS(LOG, CWE-532) if untrusted content reaches log sinks, but this is a LOG-class concern.

The body does NOT flow directly to the LLM prompt — only comments (#26) are rendered into `comments.md` via `build_narrative`. The issue body is used solely for marker extraction, body reconstruction, and the archival comment.

### #26 — GitHub issue comments (`IssueComment.body`)
**CROSS-CLASS (input #26, verify_extract.py:222-231 → verify_runner.py:118-153, suspected class: INJ)** — Attacker-controllable comment bodies flow through `build_narrative` (`verify_extract.py:194-237`) into `comments.md` (`verify_extract.py:329-340`), which is fed to the verify skill's LLM prompt (`verify_runner.py:118-153`, `build_kickoff_prompt`). The comments are wrapped in `BEGIN/END UNTRUSTED USER CONTENT` markers (`verify_extract.py:278,304`) and neutralized against marker forgery (`verify_extract.py:58-70`). However, the LLM verdict produced from this attacker-influenced prompt drives security-relevant actions (verdict comment posting at `verify_post.py:150-157`, issue reopen at `verify_post.py:190-193`). The code explicitly acknowledges this as residual risk (VULN-008, CWE-290) at `verify_post.py:69-72`: "an attacker can still steer the LLM verdict enum itself (and thus a reopen)." This is a prompt-injection / LLM-manipulation concern — INJ class, not a traditional NAV identity-spoofing or authz-bypass vector. The attacker does not directly control the verdict or the reopen; they influence the LLM through comments, and the LLM is supposed to verify evidence independently.

Comments also flow to the pre-flight cross-repo extractor (`verify.py:842-918` → `verify_refs.py:109-161`) which produces `repo_hint` strings (#31), traced separately.

### #27 — GitHub issue events / userContentEdits
**NO-MATCH** — Events (`IssueEvent`) are used only for close-timestamp filtering in `build_narrative` (`verify_extract.py:181-191,211`). The `event`, `actor`, and `commit_id` fields are not used for authorization, identity, or resource selection. Edit history (`UserContentEdit`) drives body reconstruction (`_body_reconstruct.py:43-92`), which produces `original_body` — the same flow as #25 (archival comment, DESIGN-INTENT). No independent NAV sink.

### #28 — Issue-body marker `vulnfix-key`
**NO-MATCH** — Extracted at `verify_extract.py:117,142` (16 hex chars, regex-constrained `[0-9a-f]{16}`). Stored in `ExtractedMarkers.vulnfix_key` but NOT consumed anywhere in the verify flow. Grep for `vulnfix_key` in `verify.py` returns no hits beyond the `ExtractedMarkers` dataclass. The key is used in the issues/dedup stages (`issues_dedup.py:106-114`, `issues_render.py:158`) but those are outside this partition's file scope. No NAV sink reached.

### #29 — Issue-body marker `vulnhunt-finding-id`
**CANDIDATE (CWE-290: Identity Spoofing)** — See [VULN-SG2-01] below.

### #30 — Issue-body marker `vulnhunt-results-dir`
**CANDIDATE (CWE-639: IDOR)** — See [VULN-SG2-02] below.

### #31 — Cross-repo references in comments (`repo_hint`)
**CANDIDATE (CWE-441: Confused Deputy)** — See [VULN-SG2-03] below.

### #32 — GitHub verify API responses (issue/comment/event JSON)
**NO-MATCH** — The parsed API response JSON flows into `FetchedIssue`, `IssueComment`, `IssueEvent`, and `UserContentEdit` dataclasses (`_github_verify.py:253-262,298-308,360-368,499-539`). These are the same data structures traced under #25-27. No independent NAV sink beyond what #25-27 cover. The `Link: rel="next"` pagination URL (`_github_verify.py:311,329,384-395`, `_next_link`) is generated by GitHub's API server over TLS — the attacker can influence pagination volume (more comments = more pages) but cannot directly control the URL in the Link header. No host re-validation is performed on the pagination URL, but since the URL is GitHub-generated (not attacker-controlled), there is no SSRF or confused-deputy vector here.

---

## Candidate Findings

### [VULN-SG2-01] Attacker-controlled finding-id marker posted in verdict comment under agent identity (CWE-290)

- **Input**: #29 — Issue-body marker `vulnhunt-finding-id` (regex `VULN-\d{3}`, attacker-sourced from issue body)
- **Class**: CWE-290: Authentication Bypass by Spoofing / Identity Spoofing
- **Severity**: Medium
- **Location**: `verify_post.py:150-157` (verdict comment posting); also `verify.py:340` (kickoff prompt), `verify.py:1104` (disposition matching)
- **Gate 0 (intended behavior?)**: Partially. The verify flow is designed to read markers from issue bodies and attribute verdicts to findings. However, the NAV-specific Gate 0 exemption states identity spoofing concerns are NOT dismissible as "passthrough by design" — the trust binding is broken regardless of the surrounding operation's intent. The marker is an identity claim that is trusted without authenticity verification.
- **Gate 1 (reachable?)**: Yes. Production-reachable via `python -m agent --mode=verify <url>`. No env gate. The `post_disposition` function is called from `_post_dispositions` (`verify.py:1144`), which is called from `run_verify` (`verify.py:404`), the main verify entry point.
- **Gate 2a (attacker-controlled?)**: Yes. The `finding_id` marker is extracted from the issue body (`verify_extract.py:118,143`), which is attacker-controllable — anyone who can create or edit an issue on a watched repo controls this value. The marker is regex-constrained to `VULN-\d{3}` format, so the attacker can choose any VULN-001 through VULN-999.
- **Gate 2b (sanitization?)**: The regex constraint (`VULN-\d{3}`) validates format only, not authorization. It does not verify the marker is authentic to the finding under review. No authenticity binding exists between the marker and the actual finding. The `extract_markers` function (`verify_extract.py:109-145`) validates shape, not ownership. Body reconstruction (`_body_reconstruct.py`) recovers the oldest edit snapshot to combat tampering, but if the attacker CREATED the issue (not just edited), the original body IS the attacker's content.
- **Gate 3 (new capability?)**: The attacker can claim an issue is about any VULN-NNN finding. The agent posts a verdict comment under its trusted GitHub identity, attributing the verification to the attacker-chosen finding ID. A reader (developer, auditor, downstream skill) who trusts the agent's identity sees a verdict for a finding the attacker named. The attacker can combine this with #30 (results_dir) to swap in a report that shows the chosen finding as fixed, producing a misleading FIXED verdict. Without this vulnerability, the attacker cannot post comments under the agent's identity or attribute verdicts to arbitrary findings. The code at `verify_resolve.py:218-232` explicitly documents this as "accepted risk" (VULN-005, VULN-006, CWE-345) — the markers are "consumed without an authenticity binding to the finding under review." This is an acknowledged vulnerability, not an unintended bug.
- **Entry Point**: `python -m agent --mode=verify <issue-url>`
- **Data Flow**:
  1. Attacker creates/edits GitHub issue with marker `<!-- vulnhunt-finding-id: VULN-001 -->` in the body
  2. `ghv.get_issue` (`_github_verify.py:240-262`) fetches the issue body (attacker-controlled)
  3. `extract_markers` (`verify_extract.py:109-145`) extracts `finding_id = "VULN-001"` from the body
  4. `build_narrative(..., r.markers.finding_id)` (`verify.py:337`) — finding_id in narrative header
  5. `fixed_ids = [r.markers.finding_id for r in records]` (`verify.py:340`) — LLM told to verify VULN-001
  6. `build_kickoff_prompt(fixed_ids=fixed_ids)` (`verify_runner.py:118-153`) — finding_id in skill prompt
  7. `by_finding = {r.markers.finding_id: r for r in records}` (`verify.py:1104`) — matches LLM disposition to issue
  8. `post_disposition(..., finding_id=finding_id, ...)` (`verify.py:1148`) → `_render_verdict_comment(finding_id=finding_id, ...)` (`verify_post.py:55-80`) → `post_comment(...)` (`verify_post.py:150-157`) — verdict comment posted under agent's GitHub identity attributing verification to attacker-chosen finding ID
- **Root Cause**: The verify flow trusts the `vulnhunt-finding-id` marker from the issue body without any authenticity binding to verify the issue was posted by `/vulnhunt` and the finding ID matches the actual finding under review. The code explicitly documents this as accepted risk (VULN-005/VULN-006), with the mitigation being external issue-authorship control.
- **Exploitability**: Requires the attacker to create or edit an issue that the operator feeds to `--mode=verify`. The attacker cannot directly invoke the agent — the operator must choose to verify the attacker-influenced issue. Combined with #30 (results_dir swap), the attacker can produce a misleading FIXED verdict for a finding that wasn't actually fixed.

---

### [VULN-SG2-02] Attacker-controlled results-dir marker selects which scan report to download (CWE-639)

- **Input**: #30 — Issue-body marker `vulnhunt-results-dir` (regex `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+`, attacker-sourced)
- **Class**: CWE-639: Authorization Bypass Through User-Controlled Key (IDOR)
- **Severity**: High
- **Location**: `verify_resolve.py:236` (`download_named_report`); `verify.py:323-328` (`stage_report`)
- **Gate 0 (intended behavior?)**: The verify flow is designed to read the `vulnhunt-results-dir` marker from the issue body and download the named report. However, the NAV-specific Gate 0 exemption states: "CWE-639 in BFF/orchestrator/gateway services: forwarding without verifying resource ownership is a missing authz check. Do not dismiss with 'passthrough by design.'" The agent acts as an orchestrator/deputy with service credentials.
- **Gate 1 (reachable?)**: Yes. `stage_report` is called from `run_verify` (`verify.py:323`), the main verify entry point. No env gate. Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes. The `results_dir` marker is extracted from the issue body (`verify_extract.py:119,133`), which is attacker-controllable. The marker is regex-constrained to the canonical `_VULNHUNT_RESULTS_` shape and checked for `..`, `/`, `\` tokens (`verify_extract.py:95,136-140`), but the attacker can choose any valid report directory name.
- **Gate 2b (sanitization?)**: Path traversal (CWE-22) is effectively blocked: the regex character class `[A-Za-z0-9._-]` excludes `/` and `\`, and the explicit `..` check catches double-dot traversal. However, the CWE-639 (IDOR) concern is NOT addressed — there is no ownership or authenticity check binding the `results_dir` marker to the finding under review. The `download_named_report` function (`issues_remote_report.py:169-284`) uses the `reports_token` (service-level credential) to access `publish.destination_repo`. Per the Resource ID Gate (b): the downstream receives only service credentials with NO user identity forwarded. The code at `verify_resolve.py:218-232` explicitly states: "consumed here without an authenticity binding to the finding under review, so an actor who controls the issue markers can point verify at an unrelated published report and skew the LLM verdict (CWE-345). This is deliberately NOT enforced in-process."
- **Gate 3 (new capability?)**: The attacker can point the agent at ANY published scan report (any `*VULNHUNT_RESULTS*` directory) by controlling the marker. The agent downloads it using its `reports_token` and feeds it to the LLM. The attacker can swap in a report from a different scan or a different commit state, causing the LLM to verify against the wrong report. Combined with #29 (finding_id), the attacker can: (1) claim the issue is about VULN-001, (2) point at a report that shows VULN-001 as fixed, (3) the agent produces a FIXED verdict and leaves the issue closed — even though the actual finding was never fixed. Without this vulnerability, the attacker cannot access the publish destination repo or select which report the agent uses. The CWE-306/639 Gate 3 exemption applies: the baseline derives from attacker-controlled markers, not missing auth fields — "missing auth cannot pre-authorize the operations it fails to protect."
- **Entry Point**: `python -m agent --mode=verify <issue-url>`
- **Data Flow**:
  1. Attacker creates/edits GitHub issue with marker `<!-- vulnhunt-results-dir: victim-repo_VULNHUNT_RESULTS_2026-01-01-000000 -->` in the body
  2. `ghv.get_issue` (`_github_verify.py:240-262`) fetches issue body (attacker-controlled)
  3. `extract_markers` (`verify_extract.py:109-145`) extracts `results_dir` from body, regex + `..` check pass
  4. `stage_report(target_repo_url, records[0].markers.results_dir, ...)` (`verify.py:323-328`)
  5. `download_named_report(source_repo_url, results_dir_name, config=config)` (`verify_resolve.py:236`) — uses `reports_token` (service credential, `issues_remote_report.py:198`) to clone `publish.destination_repo` and `rglob(results_dir_name)` (`issues_remote_report.py:245-249`) to find the named report directory
  6. `shutil.copytree(downloaded.path, destination_dir / results_dir_name)` (`verify_resolve.py:249-252`) — report staged for LLM consumption
  7. Report content → `build_kickoff_prompt(report=report)` (`verify_runner.py:118-153`) → LLM verifies against the (attacker-selected) report
  8. LLM produces verdict → `post_disposition` (`verify_post.py:107-221`) → verdict posted under agent identity
- **Root Cause**: The `vulnhunt-results-dir` marker from the attacker-controllable issue body is trusted as a resource identifier without any authenticity binding to verify it corresponds to the finding under review. The agent uses service credentials (`reports_token`) to download the report, with no user identity forwarded and no ownership check. The code explicitly documents this as accepted risk (VULN-005, VULN-006, CWE-345).
- **Exploitability**: Requires the attacker to create or edit an issue that the operator feeds to `--mode=verify`. The attacker must know or guess a valid `*VULNHUNT_RESULTS*` directory name in the publish destination repo. The regex constraint limits the attacker to valid report names. The attack is most effective when combined with #29 (finding_id swap) to produce a misleading FIXED verdict for a finding that wasn't actually fixed.

---

### [VULN-SG2-03] Over-broad token path prefix authorizes entire owner namespace for additional-repo clones (CWE-441)

- **Input**: #31 — Cross-repo references in comments (`repo_hint` strings, LLM-extracted from attacker comments)
- **Class**: CWE-441: Unintended Proxy / Confused Deputy
- **Severity**: Medium
- **Location**: `verify_resolve.py:103-122` (`authorized_token_path_prefixes` — over-broad prefix extraction); `clone.py:98-103` (`inject_token` with derived prefixes); `verify.py:901-1018` (`_process_clone_request`)
- **Gate 0 (intended behavior?)**: The pre-flight cross-repo extraction is designed to clone repos referenced in developer comments. The SSRF guard (`resolve_repo_hint`, `verify_resolve.py:63-100`) and confused-deputy guard (`inject_token`, `_url.py:80-126`) are intentional defenses. However, the over-broad prefix extraction (owner-level instead of repo-level) is NOT intentional — the operator who configures `repo_aliases = {"shared-libs": "https://github.com/myorg/shared-libs"}` likely intends to authorize token attachment only for `myorg/shared-libs`, not the entire `myorg/` namespace.
- **Gate 1 (reachable?)**: Yes. `_preflight_clone_requests` (`verify.py:842-918`) calls `_process_clone_request` (`verify.py:974-1033`) which calls `clone_additional_repo` (`verify_resolve.py:125-159`) which calls `shallow_clone` (`clone.py:56-167`). All production-reachable via `python -m agent --mode=verify`.
- **Gate 2a (attacker-controlled?)**: Yes. The `repo_hint` strings are extracted by an LLM from attacker-controllable GitHub comments (`verify_refs.py:109-161`). The attacker can include explicit git URLs in comments (e.g., `https://github.com/myorg/private-repo`) that the pre-flight LLM will extract. The SSRF guard (`resolve_repo_hint`) only checks the HOST is in `allowed_hosts` (the issue host + `config.verify.allowed_clone_hosts`), not the PATH. So any repo on an allowed host passes.
- **Gate 2b (sanitization?)**: Two guards exist but are insufficient:
  1. **SSRF guard** (`verify_resolve.py:89-99`): Only checks the URL host is in `allowed_hosts`. Does NOT restrict the path. An attacker can point at any repo on the allowed host (e.g., `github.com/myorg/any_repo`). This guard is effective against SSRF to external hosts, but not against same-host IDOR.
  2. **Token path prefix guard** (`inject_token`, `_url.py:80-126`): Checks if the URL path is under one of `allowed_token_path_prefixes`. The prefixes are derived by `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) which extracts ONLY THE OWNER SEGMENT from each alias URL. For `https://github.com/myorg/shared-libs`, the extracted prefix is `myorg` (not `myorg/shared-libs`). Then `_path_is_authorized` (`_url.py:63-77`) checks if the candidate path starts with `myorg/` — so `myorg/any_private_repo` passes. The token attaches for ANY repo under the authorized owner namespace, even repos the operator never intended to authorize.
  The operator CAN add more specific prefixes via `config.verify.token_path_prefixes`, but the alias-derived prefixes are always owner-level. The guard's intent (restrict token to authorized repos) is undermined by the implementation (authorize entire owner namespace).
- **Gate 3 (new capability?)**: The attacker can trick the agent into using its `scan_token` to clone a PRIVATE repo under an authorized owner namespace that the attacker cannot access directly. Flow: attacker comments with `https://github.com/myorg/secret-repo` → pre-flight LLM extracts it → `resolve_repo_hint` passes (github.com is allowed host) → `clone_additional_repo` → `shallow_clone` → `inject_token` attaches the scan token (path `myorg/secret-repo` starts with authorized prefix `myorg/`) → agent clones the private repo → content flows into `additional_repos` in the verify skill kickoff prompt (`verify_runner.py:148-151`) → LLM reads the private repo content → LLM may reference private repo content in its verdict narrative → verdict comment posted to the GitHub issue (`verify_post.py:150-157`) → attacker reads the issue and sees references to private repo content. Without this vulnerability, the attacker cannot access private repos under the authorized owner namespace — they don't have the scan token. The agent's token is used as a confused deputy to access resources the attacker selected.
- **Entry Point**: `python -m agent --mode=verify <issue-url>`
- **Data Flow**:
  1. Attacker comments on a GitHub issue with `https://github.com/myorg/private-repo` (where `myorg` is derived from an operator-configured alias)
  2. `_build_preflight_text` (`verify.py:921-952`) concatenates comments → `extract_cross_repo_references` (`verify_refs.py:109-161`) LLM extracts `repo_hint = "https://github.com/myorg/private-repo"`
  3. `_process_clone_request` (`verify.py:974-1033`) calls `resolve_repo_hint(hint, aliases, allowed_hosts=(host, ...))` (`verify_resolve.py:63-100`) — host `github.com` is in `allowed_hosts` → URL returned as-is
  4. `clone_additional_repo(url, ..., allowed_token_path_prefixes=authorized_token_path_prefixes(config.verify.repo_aliases, config.verify.token_path_prefixes))` (`verify.py:1012-1019`, `verify_resolve.py:125-159`)
  5. `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) extracts owner `myorg` from alias URLs → prefix = `myorg`
  6. `shallow_clone(url, ..., allowed_token_path_prefixes=("myorg", ...))` (`clone.py:56-167`)
  7. `inject_token(repo_url, github_token, github_host, allowed_path_prefixes=("myorg", ...))` (`clone.py:98-103`, `_url.py:80-126`) — path `/myorg/private-repo` normalized to `myorg/private-repo` → starts with `myorg/` → True → token attached as `x-access-token:<scan_token>@github.com`
  8. Agent clones private repo with scan token → content flows to verify skill as `additional_repos` → LLM reads it → verdict potentially references private content → posted to issue under agent identity
- **Root Cause**: `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) extracts only the OWNER segment (first path component) from each alias URL, implicitly authorizing token attachment for the entire owner namespace. An operator who configures `repo_aliases = {"shared-libs": "https://github.com/myorg/shared-libs"}` intends to authorize only `myorg/shared-libs`, but the implementation authorizes `myorg/*`. An attacker who can comment on verified issues can provide a URL pointing to any private repo under `myorg/` and the agent's scan token will be attached.
- **Exploitability**: Requires: (1) attacker can comment on an issue the operator feeds to `--mode=verify`, (2) the operator has configured at least one `repo_alias` under a GitHub org, (3) the target private repo exists under that org, (4) the pre-flight LLM extracts the URL. The SSRF guard restricts to allowed hosts (typically just `github.com`), so the attacker can only target repos on the same host. The token does not attach for repos outside the authorized owner namespace. Information disclosure is indirect — through the LLM's verdict narrative, not a direct file dump. The `config.verify.token_path_prefixes` config allows the operator to add more specific prefixes, but cannot narrow the alias-derived owner-level prefixes.

---

## Absent-Input Analysis (Conditional Validation Bypass)

Checked all inputs that gate security-critical code blocks:

- **`scan_token`** (`verify.py:174-180`): If absent → `_EXIT_AUTH_FAILURE`. Fails closed. No CVB.
- **`reports_token`** (`issues_remote_report.py:198-202`): If absent → `RemoteReportError`. Fails closed. No CVB.
- **`verify_ssl`** (`verify.py:196`, `auth.py:37-42`): If `ssl_cert_path` not set → returns `True` (system trust). If set but file missing → httpx TLS failure. No CVB.
- **`allowed_hosts`** (`verify.py:909`): Always includes the issue host. If `allowed_clone_hosts` empty (default) → only issue host allowed. `resolve_repo_hint` returns `None` for non-allow-listed hosts. Fails closed. No CVB.
- **`allowed_token_path_prefixes`** (`verify.py:910-912`): If empty → `inject_token` returns the URL unchanged (no token attached). Fails closed (safer). No CVB.
- **`commit`** (`verify.py:306-314`): If absent → `shallow_clone` uses default branch HEAD. Not a security gate. No CVB.
- **`--no-post` / `--no-reopen`** (`verify.py:1124-1142,1153`): If absent → defaults to `False` (posting and reopening enabled). Expected behavior. No CVB.
- **`body_tampered`** (`verify_post.py:167`): If `False` → archival comment skipped. This is expected — archival only fires when tampering is detected. No CVB.
- **`verdict`** (`verify_post.py:190`): If empty/unknown → `should_reopen` returns `False`, no reopen. The `_REOPEN_VERDICTS` set is checked. Fails closed. No CVB.

**No Conditional Validation Bypass findings.**

---

## Post-Trace Audit: Authorization Helper Coverage

This is a CLI tool, not a web service with routes/controllers. There are no auth decorators, role guards, or permission annotations. The authorization model is:

1. **`scan_token`** required for GitHub API calls and target-repo clone (`verify.py:174-180`).
2. **`reports_token`** required for report download (`issues_remote_report.py:198-202`).
3. **SSRF guard** in `resolve_repo_hint` (`verify_resolve.py:89-99`) — always applied.
4. **Token path prefix guard** in `inject_token` (`_url.py:116-119`) — applied for additional-repo clones.

State-changing operations:
- `post_comment` (`_github_verify.py:546-565`): Authorized by scan token. Designed function.
- `reopen_issue` (`_github_verify.py:568-585`): Authorized by scan token. Gated on verdict in `_REOPEN_VERDICTS`.
- `shallow_clone` for target repo (`verify.py:307-314`): Uses scan token with no path restriction (None default). Target repo URL from CLI (operator-controlled). No missing authz.
- `shallow_clone` for additional repos (`verify.py:1012-1019`): Uses token path prefix guard. See VULN-SG2-03.

No sibling handlers to compare — the verify flow is a single pipeline. No additional CWE-862 (missing authorization) findings beyond VULN-SG2-03.

---

## Summary

| Input # | Disposition | Detail |
|---------|-------------|--------|
| 20 | NO-MATCH | Local CLI, not attacker-controlled |
| 21 | NO-MATCH | Local CLI, CWE-88 (INJ class) |
| 22 | NO-MATCH | Local CLI, CWE-22 (INJ class) |
| 23 | NO-MATCH | Local CLI bools |
| 24 | NO-MATCH | Local CLI parsed from issue URL |
| 25 | DESIGN-INTENT | Archival comment is designed audit feature; body flows to markers #28-30 |
| 26 | CROSS-CLASS (INJ) | Comments → comments.md → LLM prompt; prompt injection (INJ) |
| 27 | NO-MATCH | Events for timestamp filtering; edits drive #25's body reconstruction |
| 28 | NO-MATCH | vulnfix_key extracted but not consumed in verify flow |
| 29 | CANDIDATE | CWE-290: finding_id marker posted in verdict comment without authenticity binding |
| 30 | CANDIDATE | CWE-639: results_dir marker selects report to download with service credentials, no ownership check |
| 31 | CANDIDATE | CWE-441: over-broad token path prefix (owner-level) from aliases authorizes entire owner namespace |
| 32 | NO-MATCH | API responses flow into same structures as #25-27; pagination URL is GitHub-generated |

**3 candidates** (VULN-SG2-01, VULN-SG2-02, VULN-SG2-03).
**0 CVB findings.**
**0 missing-authz findings** (beyond VULN-SG2-03).
