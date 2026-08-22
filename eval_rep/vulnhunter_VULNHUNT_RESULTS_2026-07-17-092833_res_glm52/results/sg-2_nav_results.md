# Partition SG-2 — NAV Trace Agent Results

**Partition ID**: SG-2 (agent verify)
**Class group**: NAV (CSRF, IDOR, auth bypass, conditional validation bypass,
identity spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution)
**Entry point**: `agent/__main__.py --mode=verify` (`_amain_verify` → `verify.run_verify`)
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter` (agent code under
`vulnhunter-agent/agent/`; all file:line references below are relative to that
agent dir unless prefixed with the repo root).
**Trust model (Phase 1)**: App-layer auth = NONE, caller-identity binding =
NONE, per-resource authorization = NONE. External-issue attacker = an
unauthenticated party who can post issues/comments on a target GitHub repo.
Operator CLI/env/config is local-trust.

All file:line citations are within `vulnhunter-agent/agent/`.

---

## Input Dispositions

### Input #2 — CLI positional (issue URLs) — `issue_urls` (local-trust)
**DESIGN-INTENT** — Operator supplies the issue URLs that determine the target
repo (`_github_verify.parse_issue_url` → `IssueRef.owner/repo/number`;
`verify.py:166`, `verify.py:643` `_target_repo_url`). The operator IS the
caller (local-trust); the resource ID selecting which repo/issues to verify is
the application's core input. No ownership check is required against an
external caller because there is none — the operator is directing their own
agent against their own repo.

### Input #3 — CLI flags (--config/--model/--clone-dir/--commit/--scan-id/…) (local-trust)
**NO-MATCH** — `--commit` → `clone_at_commit` (`verify_resolve.py:179`,
`clone.py:170`); commit is validated by `_COMMIT_SHA_RE` (`clone.py:28`) and
used to pin the target clone — an operator-authored SHA on the operator's own
repo. Other flags select model/paths/scratch dirs. None reach an authz, identity,
or resource-ownership sink for a NAV class. (`--enable-bash` is deliberately
CLI-only and stripped from TOML; verify mode is locked read-only —
`verify_runner.py:75-82`.)

### Input #4 — CLI flag `--repo-property NAME=VALUE` (local-trust)
**NO-MATCH** — Parsed into `RepoProperties` CLI overrides
(`repo_properties.py:61-80`), merged over GitHub-fetched values, and emitted
**only** to the audit/findings JSONL stream
(`verify.py:419-429` → `_emit_verify_dispositions` → `audit_writer.emit_finding`,
`repo_properties=repo_properties.values`). These are operator-supplied metadata
tags; they do not influence authz, identity, resource selection, or any outbound
security-signal header.

### Input #6 — env vars `VULNHUNT_*` + TOML (local-trust)
**NO-MATCH** — Trusted operator config: GitHub tokens, model, paths,
`repo_aliases`, `allowed_clone_hosts`, `token_path_prefixes`. Tokens are the
operator's own credentials attached to outbound GitHub calls by design
(`token_client.py`, `auth.py`). `repo_aliases` feed `resolve_repo_hint` and
`authorized_token_path_prefixes` (the confused-deputy guard, evaluated under
#15). All local-trust; not an external attack surface for NAV.

### Input #7 — env `ANTHROPIC_API_KEY` (local-trust)
**NO-MATCH** — Flows to `ApiKeyTokenManager.get_valid_token()`
(`auth.py:45-58`) used as the bearer for the Anthropic LLM API. This is the
operator's own LLM credential; not a GitHub authz/identity/IDOR/CSRF sink.

### Input #8 — broker token files `scan.json`/`reports.json` (local-trust)
**NO-MATCH** — `get_github_token(role, config)` (`token_client.py:55-64`)
resolves the operator's GitHub token per role; `BrokerTokenAuth`
(`token_client.py:67-93`) re-resolves it per outbound request and attaches
`Authorization: Bearer {token}`. These are the operator's own service
credentials used by design. Absent-input check: missing/empty `scan_token` →
`verify.py:174-180` returns `_EXIT_AUTH_FAILURE` (fail closed). Not
attacker-controlled; no NAV sink.

### Input #9 — GitHub issue body (REST) — `issue.body` (external-issue)
**CROSS-CLASS (LOG, input #9)** — `issue.body[:120]` and the reconstructed
`original_body[:200]` are emitted to the run log (`verify.py:534-572`).
Attacker-controlled prose into a log stream is CWE-532 (log injection) — a
LOG-class sink, not NAV.

**DESIGN-INTENT (archival)** — The reconstructed `original_body` is posted
back as an archival comment under a server-owned header
(`verify_post.py:44-52,167-170` `_ARCHIVAL_HEADER + original_body`). Archiving
the original body for audit readers is the intended function; the header is
server-owned and the comment is clearly demarcated.

The issue body also feeds marker extraction — see **#14** for the
resource-ID flow (the only NAV-relevant sink the body reaches).

### Input #10 — GitHub issue title/state/html_url (external-issue)
**NO-MATCH** — `state` gates the closed-issue filter (`verify.py:508`
`if issue.state != "closed"` → skip open issues); `closed_at` feeds
`_latest_close_timestamp` (`verify_extract.py:181-191`). These fields come
from GitHub's REST API (server-authoritative). `title`/`html_url` are stored on
`FetchedIssue` but not consumed by any verify-flow NAV sink (no authz decision,
no identity header, no resource ownership check). An external commenter cannot
spoof `state`/`closed_at` — GitHub controls those.

### Input #11 — GitHub comments (paginated) — `body` per comment (external-issue)
**CROSS-CLASS (INJ, input #11)** — Comment bodies flow into `comments.md`
inside `BEGIN/END UNTRUSTED USER CONTENT` markers
(`verify_extract.py:243-326`, `verify.py:808-812`) and into the Haiku
pre-flight text (`verify.py:921-971`, `verify_refs.py:132-139`), both consumed
by an LLM. External text interpolated into LLM prompts is prompt injection
(CWE-1287) — an INJ-class concern (Phase 1 lead C-14). The neutralization of
boundary/marker tokens (`_neutralize_markers`, `_neutralize_preflight_body`) is
an INJ-class defense to verify, not a NAV sink.

The comment `author` field (a GitHub login, server-authoritative) is rendered
into `comments.md` as `### Comment from @{author}` after marker neutralization
(`verify_extract.py:222-231`). GitHub returns the actual authenticated login —
the commenter cannot spoof it — so there is no identity-spoofing sink here.

Comment `repo_hint` extraction is traced under **#15**.

### Input #12 — GitHub issue events — `event`,`actor`,`commit_id` (external-issue)
**NO-MATCH** — In `build_narrative` (`verify_extract.py:194-237`) only
`ev.event == "closed"` and `ev.created_at` are used (to find the latest close
timestamp and filter post-close comments). `actor` (a GitHub login) and
`commit_id` (a GitHub-sourced SHA) are stored on `IssueEvent` but **not**
rendered to any sink in the verify flow. The clone pin uses `--commit` from the
CLI (#3), not `commit_id` from events. No NAV sink reached.

### Input #13 — GraphQL userContentEdits diff — `diff` (external-issue)
**CROSS-CLASS (LOG, input #13)** — Each edit `diff[:200]` is logged
(`verify.py:545-554`). Attacker-controlled diff text into a log stream is
CWE-532 (LOG-class).

The diff is applied via `reconstruct_original` (`verify.py:556-562`,
`_body_reconstruct.py`) to recover the pre-edit body, which then feeds marker
extraction — see **#14** for the resource-ID flow. The diff itself does not
reach a NAV sink directly.

### Input #14 — issue-body markers (vulnfix-key / finding-id / results-dir) (external-issue)
**CANDIDATE** — see [VULN-001] below. The `results_dir` marker is an
attacker-controlled resource identifier that selects which published scan report
is downloaded and used to verify the finding, with no authenticity binding. The
`finding_id` marker flows to the audit stream and the verdict-comment banner
(same root cause). `vulnfix_key` is extracted but **unused** in the verify flow
(`verify.py` references only `markers.results_dir` and `markers.finding_id`).

### Input #15 — developer comment `repo_hint` (via Haiku) — `hint` (external-issue)
**SAFE** — Confused-deputy guard is effective. Flow: comment body → Haiku
extractor → `repo_hint` (`verify_refs.py:182`) → `resolve_repo_hint`
(`verify_resolve.py:63-100`) → `clone_additional_repo`
(`verify_resolve.py:125-159`) → `shallow_clone`
(`clone.py:56-167`).

Two layered defenses, both verifiable in the audited code:
1. **SSRF host allow-list** — `resolve_repo_hint` returns a URL only when its
   host is in `allowed_hosts=(host, *config.verify.allowed_clone_hosts)`
   (`verify.py:909`, `verify_resolve.py:89-99`). Non-allow-listed hosts →
   `None` → recorded as ignored hint.
2. **Confused-deputy token-prefix guard** — `clone_additional_repo` passes
   `allowed_token_path_prefixes` (computed from trusted alias owners +
   `config.verify.token_path_prefixes`, `verify_resolve.py:103-122`) into
   `inject_token`. `_url.inject_token` (`_url.py:80-126`) attaches the operator
   token **only** when the host matches AND `_path_is_authorized`
   (`_url.py:63-77`) returns True; an empty prefix tuple → no token attached to
   any attacker-chosen path. The attacker cannot create a repo under an
   operator-owned org, so the prefix match cannot be satisfied for an
   attacker-owned repo.

Alias-resolved URLs are trusted config but still pass through `inject_token`'s
host + path-prefix checks. Token cannot leak to an attacker-chosen repo. SAFE
for confused deputy (CWE-441).

### Input #17 — GitHub custom-property values — `RepoProperties.values` (external-issue)
**NO-MATCH** — `fetch_from_github` (`repo_properties.py:83-192`) GETs
`/repos/{owner}/{name}/properties/values`, coerces values through the
operator's `github_property_map`, and returns `RepoProperties`. In verify mode
these flow **only** to the audit/findings JSONL emission
(`verify.py:419-429`, `repo_properties=repo_properties.values`). They are
metadata tags — they do not influence authz, identity, resource selection, or
outbound security-signal headers. (Custom properties are also repo-admin-set,
not controllable by an arbitrary issue commenter.)

### Input #19 — downloaded report dir name (`results_dir_name`) (external-issue)
**CANDIDATE** — Same data flow as **#14**. `results_dir_name` IS
`records[0].markers.results_dir` (`verify.py:325`), reaching the
`download_named_report` sink (`verify_resolve.py:236` →
`issues_remote_report.py:169-284`). See [VULN-001].

---

## Candidates

### [VULN-001] Attacker-controlled report selection via unauthenticated issue-body marker (IDOR / insufficient data authenticity)
- **Input**: #14 (issue-body markers: `results_dir`, `finding_id`) and #19
  (`results_dir_name` reaching `download_named_report`)
- **Class**: CWE-639 (Insecure Direct Object Reference) / CWE-345 (Insufficient
  Verification of Data Authenticity)
- **Severity**: High
- **Location**: `verify_extract.py:88-145` (marker extraction); sink at
  `verify_resolve.py:236` / `issues_remote_report.py:245-265`
  (`download_named_report`), and `verify.py:323-328` (`stage_report`)
- **Gate 0 (intended behavior?)**: NOT dismissed. The verify agent is an
  orchestrator/BFF; the NAV-specific Gate 0 exemption states CWE-639 in
  orchestrator services is NOT exempt from "passthrough by design." The code
  itself documents this as "accepted risk (VULN-005/VULN-006)" and
  "deliberately NOT enforced in-process" (`verify_resolve.py:217-232`) — a
  documented accepted risk is a missing authz check, not a feature working as
  intended. The `results_dir` marker is a resource ID forwarded to a
  download sink with no ownership binding.
- **Gate 1 (reachable?)**: `stage_report` is called from `verify.py:323`
  (the production `run_verify` flow). 1 production call site. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes. `results_dir` is extracted from
  the issue body (`verify_extract.py:133`), which an external party who can
  post issues on the target repo controls. The value is constrained by regex
  to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` with `..`/`/`/`\`
  rejection (`verify_extract.py:88-95`) — but format validation ≠
  authorization. The attacker picks any valid `*_VULNHUNT_RESULTS_*` name.
- **Gate 2b (sanitization?)**: No effective sanitization for the IDOR
  context. The regex blocks path traversal (CWE-22) but does NOT bind the
  marker to the finding under review. `download_named_report`
  (`issues_remote_report.py:245-248`) searches `owner_dir.rglob(results_dir_name)`
  and accepts the first exact-name match. `rglob` cannot be glob-injected
  (the regex excludes metacharacters), but any existing report directory under
  the target repo's `owner/name` path can be selected. There is no check that
  the named report corresponds to the finding under review.
- **Gate 3 (new capability?)**: Immune to Gate 3 elimination — CWE-639 with
  an all-NONE auth baseline (per the shared rules' Gate 3 exemption). The
  attacker gains the ability to **substitute the scan report** the verifier
  uses: by embedding a `vulnhunt-results-dir` marker naming a different
  (e.g., earlier, pre-fix, or differently-scoped) published scan for the same
  repo, the attacker skews the LLM verdict. The verdict drives real
  state-changing actions — posting a verdict comment and reopening/closing
  issues (`verify_post.py:107-221`, `_REOPEN_VERDICTS`) and audit records
  (`verify.py:661-727`). A false FIXED verdict masks an unfixed vulnerability
  and leaves the issue closed.
- **Entry Point**: `agent/__main__.py --mode=verify <issue-url>` →
  `verify.run_verify` (`verify.py:132`)
- **Data Flow**:
  1. Attacker posts a GitHub issue on the target repo with crafted markers in
     the body (or edits an existing issue body).
  2. `verify.py:199` `_fetch_all_issues` → `ghv.get_issue`
     (`_github_verify.py:240-262`) reads `body`.
  3. `verify.py:556-579` reconstructs the original body and calls
     `extract_markers` (`verify_extract.py:109-145`) → `results_dir` =
     attacker-chosen value.
  4. `verify.py:323-328` `stage_report(target_repo_url,
     records[0].markers.results_dir, …)`.
  5. `verify_resolve.py:236` `download_named_report(source_repo_url,
     results_dir_name, config=config)`.
  6. `issues_remote_report.py:211-248` — `inject_token(publish.destination_repo,
     reports_token, …)` (token goes to the trusted publish repo, not an
     attacker URL), sparse-checkout `{owner}/{name}`, then
     `owner_dir.rglob(results_dir_name)` selects the matching report dir.
  7. The selected report is staged (`verify_resolve.py:247-253`) and fed to
     the verify skill (`verify.py:360-372`, `verify_runner.build_kickoff_prompt`
     `report=report`), skewing the verdict.
- **Root Cause**: The three machine markers (`vulnfix-key`, `finding-id`,
  `results-dir`) originate from the issue body, which can be attacker-authored,
  and are consumed as resource identifiers **without any authenticity binding**
  to the finding under review. Path-traversal is blocked, but report-selection
  authorization is not enforced in-process.
- **Exploitability**: Requires the attacker to be able to post issues on the
  target repo (low barrier — the defined external-issue attacker). The attacker
  can substitute any `*_VULNHUNT_RESULTS_*` report that exists under the same
  `owner/name` in the publish repo — so an alternate scan for the same repo
  must exist (e.g., a pre-fix scan, or a scan where the finding was absent).
  Bounded to the same repo (the sparse-checkout path is derived from
  `target_repo_url` via `parse_owner_repo`, operator-controlled). The
  `reports_token` does not leak (it goes to the trusted publish repo). The
  verdict is documented as "advisory," but it triggers real GitHub mutations
  (comment post, issue reopen) and audit emission, so the impact is real:
  verdict manipulation, audit-trail poisoning (`finding_id`/`report_id` keyed
  on attacker values, `verify.py:686-727`), and masking of unfixed findings.

---

## Phase 1 Candidate Leads — Verification

### C-14 [external-issue → prompt-injection]
**CROSS-CLASS (INJ)** — External issue/comment text is interpolated into LLM
prompts (`verify_refs.py:132-139`, `verify_extract.py:243-326`,
`verify.py:921-971`). This is prompt injection (CWE-1287), an INJ-class
concern, not NAV. The marker/boundary neutralization
(`_neutralize_markers`, `_neutralize_preflight_body`,
`BEGIN/END UNTRUSTED` wrapping) is INJ-class defense verification. Flagged
under input #11 / #9 for the INJ agent.

### C-16 [external/MITM → CWE-345/287 preflight token validation]
**REFUTED** — `__main__.py:583,602` (`_is_pat_on_app_endpoint`): the preflight
treats a 401/403 as a pass when the response **body** contains the substring
`_PAT_ON_APP_ENDPOINT_MARKER` ("authenticate with an installation access
token"). This is a body-substring auth signal (weak), but:
- **Gate 2a fails**: the input reaching the decision is the GitHub API
  *response body*, which is GitHub-server-controlled, not attacker-controlled.
  The defined external-issue attacker (an issue commenter) cannot shape GitHub's
  `/installation/repositories` response body.
- A MITM who could shape the body would need to break TLS first. TLS is
  enforced in the audited code: `auth.resolve_verify` (`auth.py:37-42`)
  returns `ssl_cert_path` if configured, else `True` (system trust) — it
  **never** returns `False`. `ssl_cert_path` and proxy config are local-trust
  (input #6), not attacker-controllable in this threat model.
- The preflight is a fail-fast smoke-test, not a security boundary: the real
  operations (clone, post comment, reopen) authenticate independently with the
  same token under TLS and fail on 401. Preflight passing a rejected token
  yields no new capability (Gate 3 — the subsequent real calls still fail).
- **Disposition**: NO-MATCH (input not attacker-controlled; TLS-enforced). No
  NAV candidate.

### C-17 [local → CWE-88] `issues_remote_report._run` git argv
**CROSS-CLASS (INJ)** — `issues_remote_report.py:69,112-131,217-236`: `_run`
passes `authed_url` + `sparse_path` into a git argv without
`_reject_option_like` + `--`. CWE-88 (argv option injection) is an INJ-class
concern. Note: `authed_url` derives from `publish.destination_repo`
(operator-trusted config) and `sparse_path` from `parse_owner_repo` of the
operator-supplied target repo URL — neither is directly attacker-controlled in
the verify path, but the missing `--` separator is an INJ-class defense gap to
evaluate. Flagged for the INJ agent.

### C-18 [privilege] `_llm.py:275` `permission_mode="bypassPermissions"`
**SAFE** — `verify_refs`/`_llm._send_prompt` (`_llm.py:268-306`) hardcodes
`permission_mode="bypassPermissions"` but simultaneously sets `tools=[]`,
`allowed_tools=[]`, `skills=[]`, `setting_sources=[]`, and `cwd` to a fresh
`tempfile.TemporaryDirectory`. With an empty tool set there is nothing for the
permission system to bypass — the one-shot call can only return text. The
verify **skill** session (`verify_runner.py:266-280`) uses
`permission_mode=config.scan.permission_mode` (default `acceptEdits`,
`config.py:546-547`) with a **locked** tool allow-list
(`_VERIFY_ALLOWED_TOOLS` = Read/Write/Edit/Glob/Grep/Agent — no Bash,
`verify_runner.py:75-82`) that no CLI flag widens. Not attacker-controlled
(local-trust config). Not a NAV-class sink; no authz/identity/IDOR bypass.

---

## Absent-Input / Conditional Validation Bypass Analysis

Performed for every input that gates a security-critical block:

- **`scan_token` (#8)**: `verify.py:174-180` — `if not scan_token: return
  _EXIT_AUTH_FAILURE`. Fails **closed** (exit 3). No `else` skip path.
- **Preflight token check (C-16)**: `__main__.py:583` —
  `if resp.status_code in (401,403) and not _is_pat_on_app_endpoint(resp):
  raise`. The body-substring skip is not attacker-controllable (response is
  TLS-protected GitHub output). Network error → `PreflightError` (fail closed).
  No CVB.
- **Marker extraction (#14)**: `verify_extract.py:120-130` — missing markers →
  `MarkerExtractionError` (fail closed). No silent-skip path.
- **Homogeneity check**: `verify.py:622-640` — heterogeneous tuples →
  `ValueError` → exit 1 (fail closed).
- **`body_tampered` / archival**: archival comment only fires when
  `body_tampered` is True (`verify_post.py:167`); omitting edits is the normal
  no-archival path, not a skipped security check.
- **Companion-input pattern**: no credential-A-used-unconditionally while
  validation-of-A only runs when companion-B is present. `scan_token` is used
  for REST/GraphQL AND the target clone, and its presence is checked
  unconditionally before either.

**No Conditional Validation Bypass found.**

---

## Mandatory Post-Trace Audit: Authorization Helper Coverage

This is a CLI tool (`python -m agent --mode=verify`), not a web service with
inbound HTTP routes/controllers. There are no route handlers, no auth
decorators, no role guards to compare across sibling handlers. The trust model
is all-NONE (no app-layer auth) by design — the entry point is a local CLI
invocation, not a network-exposed endpoint.

Grep for authorization helpers (`Can*`, `Has*Permission`, `check*Access`,
`require*Role`, `authorize*`) found exactly one: `verify_resolve.py:103
authorized_token_path_prefixes` — the confused-deputy token-prefix guard
(evaluated under #15 and found effective). No sibling-handler coverage gap
exists because there are no inbound handlers.

No CWE-862 (missing authorization) structural-absence findings.

---

## Summary Table

| # | Input | Disposition |
|---|---|---|
| 2 | CLI issue URLs (local) | DESIGN-INTENT (operator is the caller) |
| 3 | CLI flags (local) | NO-MATCH |
| 4 | --repo-property (local) | NO-MATCH (audit metadata only) |
| 6 | env/TOML config (local) | NO-MATCH (trusted operator config) |
| 7 | ANTHROPIC_API_KEY (local) | NO-MATCH |
| 8 | broker tokens (local) | NO-MATCH (operator creds, fail closed) |
| 9 | issue body (external) | CROSS-CLASS (LOG); DESIGN-INTENT (archival); → #14 |
| 10 | title/state/html_url (external) | NO-MATCH |
| 11 | comments (external) | CROSS-CLASS (INJ, prompt injection); → #15 |
| 12 | events (external) | NO-MATCH |
| 13 | edit diffs (external) | CROSS-CLASS (LOG); → #14 |
| 14 | markers results_dir/finding_id (external) | CANDIDATE [VULN-001] |
| 15 | repo_hint (external) | SAFE (confused-deputy guard effective) |
| 17 | custom-property values (external) | NO-MATCH (audit metadata only) |
| 19 | results_dir_name (external) | CANDIDATE [VULN-001] (same flow) |

**Cross-class flags for other agents:**
- CROSS-CLASS (LOG, input #9, `verify.py:534-572`) — issue body/diffs into run log
- CROSS-CLASS (LOG, input #13, `verify.py:545-554`) — edit diffs into run log
- CROSS-CLASS (INJ, input #11, `verify_refs.py:132-139` + `verify_extract.py:243-326`) — comment text into LLM prompts (C-14)
- CROSS-CLASS (INJ, C-17, `issues_remote_report.py:69,112-131,217-236`) — git argv option injection

**Candidates produced: 1** — [VULN-001] (CWE-639/CWE-345, High)
