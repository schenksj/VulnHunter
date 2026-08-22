# Partition SG-2 — NAV Trace Agent Results

**Class group**: NAV (CSRF, IDOR, auth bypass, conditional validation bypass,
identity spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution)
**Entry point**: `--mode=verify` (`python -m agent ... <issue-urls>`) via
`vulnhunter-agent/agent/__main__.py:82`. PRODUCTION (no env gate).
**Threat model**: App-layer auth / caller identity binding / per-resource
authorization: all NONE for SG-2. Issue-body markers not cryptographically bound.

---

## Disposition Summary

| # | Input | Disposition |
|---|-------|-------------|
| 2  | CLI positional issue URLs | DESIGN-INTENT |
| 9  | CLI flag `--commit` SHA | NO-MATCH |
| 10 | CLI flag `--scratch-dir` | NO-MATCH |
| 20 | issue body markers (vulnfix_key / finding_id / results_dir) | CANDIDATE (results_dir only) + NO-MATCH (vulnfix_key, finding_id) |
| 21 | second-order comment bodies | DESIGN-INTENT (clone guard) + CROSS-CLASS (prompt injection) |
| 22 | second-order results_dir_name | CANDIDATE (same flow as #20 results_dir) |
| 24 | second-order issue number | DESIGN-INTENT |
| 25 | second-order owner/name from URL | DESIGN-INTENT + CROSS-CLASS (CWE-88/22 sparse-checkout argv) |

---

## CANDIDATES

### [VULN-001] Attacker-authored results-dir marker selects arbitrary published report

- **Input**: #20 (`vulnhunt-results-dir` marker from issue body) and #22
  (`results_dir_name` second-order)
- **Class**: CWE-639 (Insecure Direct Object Reference) / CWE-345 (Insufficient
  Verification of Data Authenticity)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/verify_resolve.py:249`
  (`target = destination_dir / results_dir_name`) and
  `vulnhunter-agent/agent/issues_remote_report.py:245-264`
  (`download_named_report` rglob match selection)
- **Gate 0 (intended behavior?)**: NOT eliminated. The NAV class file exempts
  CWE-639 in BFF/orchestrator/gateway services from Gate 0 dismissal —
  "forwarding without verifying resource ownership is a missing authz check."
  The verify agent is an orchestrator that downloads a report selected by an
  attacker-controllable marker.
- **Gate 1 (reachable?)**: Reachable. `stage_report` called from
  `vulnhunter-agent/agent/verify.py:323` in the production `run_verify` path.
  `download_named_report` called from `verify_resolve.py:236`. 1 production
  call site confirmed.
- **Gate 2a (attacker-controlled?)**: Yes. `results_dir_name` originates from
  the issue body's `vulnhunt-results-dir` marker, extracted at
  `vulnhunter-agent/agent/verify_extract.py:119,133`
  (`_RE_RESULTS_DIR.search` → `ExtractedMarkers.results_dir`). The threat model
  states the attacker controls issue-body markers. The marker is not
  cryptographically bound to the finding under review.
- **Gate 2b (sanitization?)**: The `_RE_RESULTS_DIR` regex
  (`verify_extract.py:88-92`) plus the `_RESULTS_DIR_FORBIDDEN` token check
  (`verify_extract.py:95-140`) validate FORMAT — they block `..`, `/`, `\`
  (defending the CWE-22 path sink). But format validation does NOT verify
  ownership or authorization (Resource ID Gate (a) not satisfied). The
  downstream `download_named_report` authenticates with `reports_token`
  (service-level credential, `issues_remote_report.py:198`) with NO user
  identity forwarded through any channel. Per Resource ID Gate (b), the
  downstream cannot enforce per-caller authorization. No effective
  authorization defense exists between source and sink.
- **Gate 3 (new capability?)**: New capability. An attacker who can author or
  influence issue-body content can point the verify agent at an UNRELATED
  published report (a different scan's results directory), causing the LLM to
  verify against the wrong code state / scan. This can produce a spurious FIXED
  verdict (issue left closed, vulnerability remains unaddressed) or a spurious
  NOT_FIXED / PARTIAL verdict (issue wrongly reopened). The operator's existing
  capabilities (choosing which issues to verify) do not include "select which
  report backs the verification" — that binding is supposed to be implicit via
  the marker. CWE-639 Gate 3 exemption applies (baseline derives from absent
  authenticity binding, not pre-authorization).
- **Entry Point**: `--mode=verify` CLI (`__main__.py:82` → `run_verify`)
- **Data Flow**:
  1. issue body (attacker-authored) → `verify_extract.extract_markers:119`
     (`_RE_RESULTS_DIR.search`)
  2. → `ExtractedMarkers.results_dir:133` (format-validated, no auth check)
  3. → `verify.py:325` (`records[0].markers.results_dir`)
  4. → `verify_resolve.stage_report:203` (`results_dir_name` param)
  5. → `issues_remote_report.download_named_report:169` → `reports_token`
     auth at `:198` (service-level, no user identity)
  6. → `owner_dir.rglob(results_dir_name):247` (selects matching report dir)
  7. → `verify_resolve.py:249` (`target = destination_dir / results_dir_name`)
     + `shutil.copytree:252` (stages report for LLM consumption)
- **Root Cause**: The `results-dir` marker from the (potentially
  attacker-authored) issue body selects which published scan report the verify
  agent downloads and reads, with no authenticity binding to the finding under
  review. The service-level `reports_token` authorizes the download; no
  per-finding ownership check exists. The code explicitly documents this as
  CWE-345 accepted risk (`verify_resolve.py:218-232`), deferring authenticity
  binding to the wrapping layer. Per the NAV class file's Resource ID Gate,
  orchestrator CWE-639 cannot be dismissed as "passthrough by design."
- **Exploitability**: Requires the attacker to author or influence issue-body
  content on the target repo (e.g., create an issue, or influence the issue
  queue if the operator runs unattended via a scheduler). The attacker must
  know or guess a valid results-dir name in the publish destination
  (format-constrained to `<prefix>_VULNHUNT_RESULTS_<timestamp>`, but the
  naming convention is deterministic and observable). The regex blocks path
  traversal but not report-selection skew. The reports_token must be configured
  (it is required for verify mode).

---

## CROSS-CLASS findings (input reaches a sink for a DIFFERENT class group)

- **CROSS-CLASS (#20 results_dir, `verify_resolve.py:249`)**: The
  `results_dir_name` reaches the path-construction sink
  `destination_dir / results_dir_name` + `shutil.copytree`. This is a CWE-22
  (path traversal) sink. DEFENDED: `_RE_RESULTS_DIR` regex
  (`verify_extract.py:88-92`) blocks `/`, `\`, and the `_RESULTS_DIR_FORBIDDEN`
  check (`:95-140`) rejects `..`. Suspected class: INJ/NAV-file (path
  traversal).

- **CROSS-CLASS (#21 comment bodies, `verify_runner.py:296`)**: Comment bodies
  flow into `comments.md` (within BEGIN/END UNTRUSTED markers) and the Haiku
  pre-flight prompt (`_build_preflight_text`), then into the verify skill's
  LLM prompt (`client.query(prompt)`). This is a prompt-injection sink
  (CWE-1485/284). Not NAV-class.

- **CROSS-CLASS (#25 owner/name, `issues_remote_report.py:128`)**: The
  `sparse_path = f"{source_owner}/{source_name}"` is interpolated into the git
  argv `["git", "sparse-checkout", "set", "--no-cone", f"/{sparse_path}/*"]`.
  If owner/name contain path/option metacharacters, this is a CWE-88 (argv
  injection) / CWE-22 (path traversal) sink. Suspected class: INJ/NAV-file.

- **CROSS-CLASS (#9 commit SHA, `clone.py:250,276`)**: The `commit` reaches
  git `fetch`/`checkout` subprocess argv. DEFENDED: `_COMMIT_SHA_RE`
  (`clone.py:28`) validates hex SHA 7-40 chars. Suspected class: INJ (CWE-88).

- **CROSS-CLASS (#10 scratch_dir, `verify.py:758-764`)**: The scratch_dir
  reaches `Path.resolve()` / `mkdir`. DEFENDED: `_contained_run_dir`
  containment check. Suspected class: NAV-file (CWE-22).

- **CROSS-CLASS (`issues_remote_report.py:69`)**: The `_run` subprocess helper
  uses the bare string `"git"` instead of the absolute `_GIT_EXECUTABLE`
  resolved elsewhere (`clone.py:23`). This is a Bandit B607 residual
  (CWE-78). Not triggered by an assigned input (argv is static). Suspected
  class: INJ (command execution).

---

## Per-Input Dispositions

### #2 — CLI positional `args.targets` (issue URLs)
**DESIGN-INTENT.** The operator supplies issue URLs on the CLI. They are parsed
by `parse_issue_url` (`_github_verify.py:123-182`) into `IssueRef(owner, repo,
number)` with URL-structure validation and integer parsing. These reach GitHub
API GET/POST/PATCH endpoints (`_github_verify.py:246,285,348,553,578`)
authenticated by the `scan_token` (operator's own credential,
`verify.py:174`). The operator IS the authenticated principal choosing which
issues to verify. No IDOR — the scan_token authorizes access to repos the
operator has access to; there is no per-user authorization boundary being
crossed (the user and the token-holder are the same party). No CSRF — the
GitHub API uses Bearer-token auth, not cookie-based session auth. No identity
spoofing — owner/repo/number are URL path segments used to construct API
paths, not identity assertions. Removing this input would remove the core
"verify these issues" feature.

### #9 — CLI flag `args.commit` (SHA)
**NO-MATCH.** Validated by `_COMMIT_SHA_RE` (`clone.py:28`, hex SHA 7-40 chars)
before reaching any sink. Used only in `clone_at_commit` (`clone.py:170`) for
git `fetch`/`checkout` subprocess argv (CWE-88, CROSS-CLASS INJ, defended by
the regex). No NAV-class sink: the commit SHA does not reach any authorization
decision, identity header, resource-ownership check, or CSRF token validation.

### #10 — CLI flag `args.scratch_dir`
**NO-MATCH.** Reaches `Path.expanduser().resolve()` and `mkdir(parents=True)`
(`verify.py:298,301`). Containment enforced by `_contained_run_dir`
(`verify.py:751-764`). This is a CWE-22 path sink (CROSS-CLASS NAV-file,
defended). No NAV-class sink: scratch_dir does not reach any authorization,
identity, or resource-ownership decision.

### #20 — second-order GitHub issue body markers
- **`vulnfix_key`**: **NO-MATCH.** Extracted at `verify_extract.py:117,142`
  (16 hex chars, regex-validated) but UNUSED in the verify flow. Stored on
  `ExtractedMarkers.vulnfix_key` but `verify.py` never reads it. It is used
  only in scan-mode dedup (`issues_dedup.py:106-114`), which is outside SG-2's
  verify scope. Does not reach any NAV sink.
- **`finding_id`**: **NO-MATCH.** Format-constrained to `VULN-\d{3}`
  (`verify_extract.py:80-82`). Used as a LABEL: rendered into `comments.md`
  headings within UNTRUSTED markers (`verify_extract.py:295`), passed to the
  LLM prompt as a `fixed:` parameter (`verify_runner.py:144`), matched against
  disposition entries (`verify.py:1076-1084`), and included in the verdict
  comment banner (`verify_post.py:74`). The banner explicitly marks the
  narrative as developer-supplied (`verify_post.py:55-80`). The `finding_id`
  is not used as an authorization identity — the `scan_token` is the
  credential. No IDOR (the finding_id does not select a resource to access;
  it labels a finding). No identity spoofing (it is not cross-referenced
  against a session, but it is not used to assert an identity FOR
  authorization either — it is a display label in a comment banner that
  explicitly disclaims authority).
- **`results_dir`**: **CANDIDATE [VULN-001]** (see above). Reaches a
  resource-selection sink (which published report to download) + a
  path-construction sink (CWE-22, CROSS-CLASS, defended by regex).

### #21 — second-order GitHub comment bodies
- **Clone flow (confused deputy)**: **DESIGN-INTENT.** Comment bodies flow to
  the Haiku pre-flight extractor (`verify.py:867` → `verify_refs.py`), which
  may extract `repo_hint` strings. These reach `resolve_repo_hint`
  (`verify_resolve.py:63-100`) → `clone_additional_repo` (`:125-159`) →
  `shallow_clone` (`clone.py:56`) with the `scan_token`. The confused-deputy
  guard is EFFECTIVE:
  1. `resolve_repo_hint` only resolves URL-shaped hints whose host is in
     `allowed_hosts` (`:89-99`) — operator config. Non-allow-listed hosts
     resolve to `None`.
  2. `inject_token` (`_url.py:80-126`) attaches the `scan_token` ONLY when the
     host matches `github_host` AND the path is under an
     `allowed_token_path_prefixes` entry (derived from operator `repo_aliases`,
     `verify_resolve.py:103-122`). An empty prefix tuple attaches no token.
  3. The token is sent to `github.com` (the configured host), not to an
     attacker-controlled server. For non-`github_host` URLs in
     `allowed_clone_hosts`, no token is attached — the clone is unauthenticated.
  4. `shallow_clone` scrubs the token from `.git/config` after clone
     (`clone.py:145-164`).
  The token is never forwarded to an attacker-controlled destination. The
  guard scopes token attachment to operator-authorized owner paths. This is
  the designed confused-deputy defense (CWE-441).
- **Prompt / comments.md**: **CROSS-CLASS** (prompt injection). Comment
  bodies are `_neutralize_markers`'d (`verify_extract.py:58-70`) and wrapped in
  BEGIN/END UNTRUSTED markers (`verify_extract.py:278-304`) before reaching
  `comments.md` and the LLM prompt (`verify_runner.py:296`). Not NAV-class.

### #22 — second-order published report dir name
**CANDIDATE [VULN-001]** (same flow as #20 `results_dir`). The
`results_dir_name` parameter to `stage_report` / `download_named_report` is the
same value as #20's `results_dir` marker. Reaches the resource-selection sink
(`issues_remote_report.py:245-264`, `rglob` match) and path sink
(`verify_resolve.py:249`, CROSS-CLASS CWE-22 defended by regex). See [VULN-001]
for full gate analysis.

### #24 — second-order GitHub issue number
**DESIGN-INTENT.** The issue `number` originates from the operator-supplied
issue URL, parsed by `parse_issue_url` (`_github_verify.py:174-182`) as a
positive integer. It reaches GitHub API POST/PATCH endpoints in the verify
flow (`_github_verify.py:553` post-comment, `:578` reopen) and in the scan flow
(`issues.py:381,423`). All calls authenticate with the `scan_token` (operator's
own credential). The operator IS the authenticated principal choosing which
issues to operate on. No IDOR — the number is a resource ID, but the operator
chose it and uses their own token; there is no separate user whose
authorization boundary is crossed. The number is integer-validated (blocks
injection). No CSRF (token-based API). The decision to post/reopen is driven by
the LLM verdict (prompt-injection-adjacent, CROSS-CLASS, not NAV), but the
issue number itself is fixed by the operator's URL choice and not spoofable by
the attacker.

### #25 — second-order owner/name from URL
**DESIGN-INTENT + CROSS-CLASS.** The owner/repo are extracted from the
operator-supplied issue URL by `parse_issue_url` (`_github_verify.py:174`) and
from the derived target-repo URL by `parse_owner_repo` (`_github.py:35-56`).
They reach GitHub API URL paths and the clone URL
(`verify.py:643-647` `_target_repo_url`). The `scan_token` authenticates. The
operator IS the authenticated principal choosing which repo to verify. No IDOR
— the operator uses their own token to access repos they have access to. No
identity spoofing — owner/repo are URL path segments, not identity assertions.
The owner/name reaching the sparse-checkout argv
(`issues_remote_report.py:128`, `f"/{sparse_path}/*"`) is CROSS-CLASS
(CWE-88/22, INJ/NAV-file) — not a NAV-class sink.

---

## Absent-Input Analysis (Conditional Validation Bypass)

Reviewed all security-critical code blocks gated on input presence:

- **`scan_token` check** (`verify.py:174-180`): if absent/empty, returns
  `_EXIT_AUTH_FAILURE`. **Fails closed.** No bypass.
- **`reports_token` check** (`issues_remote_report.py:198-202`): if absent,
  raises `RemoteReportError`. **Fails closed.** No bypass.
- **Marker extraction** (`verify_extract.py:120-140`): if any marker is
  missing, raises `MarkerExtractionError` → exit 1. **Fails closed.** No
  bypass.
- **`issue_comment_md` empty check** (`verify_post.py:139-142`): if the
  verdict comment is empty, raises `ValueError`. **Fails closed.** No bypass.
- **`body_tampered` / reconstruction** (`verify.py:526-572`): if
  reconstruction fails, `DiffApplyError` → exit 1. **Fails closed.**
- **`results_dir_name` empty check** (`issues_remote_report.py:203-207`): if
  empty, raises `RemoteReportError`. **Fails closed.**

No Conditional Validation Bypass (CVB) findings. All security-critical blocks
fail closed when their gating input is absent. No companion-input pattern
detected (no case where credential A is used unconditionally while validation
of A only runs when companion B is present).

---

## Authentication Branch Enumeration

The verify entry point uses a SINGLE authentication method: the `scan_token`
(Bearer token, `verify.py:174`, `make_client` at `_github_verify.py:591-599`).
No multi-auth branching exists. The `reports_token` is used for a distinct
downstream operation (report download), not as an alternative auth branch for
the same endpoint. No weaker-credential branches.

The CLI entry point itself (`__main__.py`) is a local command — there is no
HTTP route with multiple auth methods. The "all-NONE" threat model reflects
that there is no app-layer auth ON the entry point (it's a CLI), not that
multiple auth branches exist. The Missing Auth Assessment (CWE-306) for
HTTP-exposed endpoints does not apply to a CLI invocation. The attacker
profile ("any party that can supply issue URLs to the operator") is a
CWE-345 concern (untrusted input to an unattended operator), captured in
[VULN-001].

---

## Authorization Helper Coverage Audit

No authorization helper functions (`Can*`, `Has*Permission`, `check*Access`,
`require*Role`, `authorize*`) exist in the audited scope
(`vulnhunter-agent/agent/`). This is a CLI agent, not a web application with
route-level guards — the concept of per-handler auth-helper invocation does
not map to this architecture. The "auth" surface is the GitHub token
(`get_github_token`), which is invoked uniformly at every outbound GitHub
call site. No structural absence findings.

URL path conventions (`/protected/`, `/internal/`) are not present in this
codebase. No exemptions needed.
