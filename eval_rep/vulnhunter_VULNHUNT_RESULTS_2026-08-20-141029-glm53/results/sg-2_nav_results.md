# SG-2 NAV Trace Results (publish + download stage)

Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution)
Partition inputs: #9, #24, #35, #38. File scope: `vulnhunter-agent/agent/publish.py`,
`vulnhunter-agent/agent/issues_remote_report.py` (shared nodes: `_url.py`, `_github.py`,
`config.py`, `token_client.py`).

Threat model recap (from partition): no network listeners; attacker profiles are
(a) local CLI user (full trust), (b) remote-content — destination-repo writers (#38) and
anyone who can influence the GitHub API existence/owner responses (#35).

---

## Input #9 — CLI flag `--publish/--no-publish` (agent/__main__.py:164-178)

**Disposition: SAFE** (reason: local operator toggle; no NAV sink; all credential checks
run regardless of how the stage is enabled)

- Forward trace: `args.publish` → `_resolve_modes` (__main__.py:443-451; falls back to
  `config.publish.enabled` when the flag is absent) → gates the `if scan and publish:`
  block (__main__.py:938) → `publish_results` (__main__.py:940).
- The flag only selects whether the stage runs. It never feeds an authorization decision,
  identity field, or security signal. Gate 2a: the local CLI user is full-trust per the
  threat model — not an attacker.
- Absent-input check (CVB): omitting both flags → `config.publish.enabled` (default
  `False`, config.py:620-622) → publish simply does not run. No security check is skipped;
  the operation itself is skipped (fail closed). Enabling publish does NOT bypass token
  requirements: `_validate_modes` (__main__.py:488-492), `_validate_token_compatibility`
  (publish.py:241) and the token check in `ensure_destination_repo` (publish.py:72-75) all
  still execute.
- CSRF: N/A — CLI entry point, no ambient browser credentials or sessions anywhere in the
  publish/download path.

## Input #24 — TOML config / env → AgentConfig (agent/config.py:412-530)

**Disposition: SAFE** (reason: config-trust origin; no attacker-controlled identity or
authorization value reaches a NAV sink in the publish/download scope)

NAV-relevant fields consumed by my file scope, each traced:

- `publish.destination_repo` (config.py:623-625) — the push-target resource ID. Operator
  config (Gate 0: choosing the destination is the feature). It is bound to the token
  identity before use: `_validate_token_compatibility` enforces http(s) scheme + host
  equality with `github.host` + token presence (publish.py:192-211), and `inject_token`
  only attaches the reports token to host-matching URLs (_url.py:107-126) — the
  confused-deputy guard (CWE-441) is present and verified.
- `publish.commit_author_name` / `commit_author_email` (config.py:627-642) →
  `GIT_AUTHOR_*` / `GIT_COMMITTER_*` env (publish.py:261-264) → commit identity. These are
  identity fields, but the origin is operator config (defaults "VulnHunter Agent"), not an
  attacker-controlled request; git commit authorship is unsigned by design here and no
  downstream code treats it as a verified identity. Gate 2a fails → not a finding.
- `github.host` (config.py:610) → `api_base` (_github.py:24-32) and `inject_token`
  expected-host matching; `tls.ssl_cert_path` (config.py:498-502) → `resolve_verify`
  (auth.py:53-58). Both operator-trust. `resolve_verify` fails closed: empty path →
  `verify=True` (system trust), never `False`.
- `issues.request_timeout_seconds` (config.py:687-695) → download timeout
  (issues_remote_report.py:124). Not security-relevant.
- Broker mode (`broker_token_dir`, config.py:613-616): tokens read from
  `{role}.json` files in an operator-configured directory (token_client.py:96-112). File
  writes to that dir are the external broker's job; nothing attacker-reachable in the
  codebase writes there. Not attacker-controlled per threat model.

Request Body Gate (CWE-915): N/A — no request body / DTO deserialization exists in this
scope. The only outbound JSON body (repo creation, publish.py:110-117) is fully hardcoded
(`name`, `private: True`, `auto_init`, `description`); no caller-supplied fields are copied
into it, so no mass-assignment surface.

Absent-input check (CVB): `publish.enabled=true` with empty `destination_repo` → ValueError
(config.py:644-647); `--no-scan --issues` without `destination_repo` → ValueError
(__main__.py:469-474); per-stage token presence enforced (__main__.py:483-497, deferred to
preflight in broker mode which itself raises, __main__.py:560-584); `publish_results` with
an unparseable/empty destination fails closed in `_validate_token_compatibility`
(publish.py:193-196). All fail closed — no CVB finding.

Note for other partitions: Phase 1's "no schema on host/URL values" observation (host,
destination_repo flow into `f"{api}/repos/{owner}/{name}"` at publish.py:91/102/119/128)
is an INJ-class concern, but it fails Gate 2a for the same reason — config-trust origin,
not attacker control.

## Input #35 — GitHub API responses (agent/publish.py:91-135)

**Disposition: CROSS-CLASS** (input #35, sink publish.py:96-99 / 104-107 / 136-140 via
`logging.error` at __main__.py:948, suspected class: **LOG**) — and no NAV sink reached.

CROSS-CLASS detail: `resp.text[:200]` / `[:300]` from the remote server flows into
`PublishError` messages, which are logged (`logging.error("Publish stage failed: %s")`,
__main__.py:948) and printed to stdout. Remote-controlled text into log/terminal output —
LOG class (log/error-message injection). No content validation on response bodies per the
Phase 1 boundary table.

NAV analysis (why no NAV candidate):

- Values in play: `resp.status_code` (repo existence), `owner_resp.json().get("type")`
  (publish.py:108), `me.json().get("login")` (publish.py:123).
- The only authorization-adjacent check is the User-namespace ownership check
  (publish.py:122-127): `me.json().get("login") != owner` → refuses to create a repo in a
  user namespace the token does not authenticate as. Under the stated attacker model
  (control of API responses, i.e. TLS MITM or a hostile GHES host), the `login` value is
  spoofable and the check bypassable — but the bypass only selects `POST /user/repos`
  (publish.py:128), which creates the repo in the *token's own* namespace. The subsequent
  clone/fetch/push goes to the real configured `destination_repo` URL over its own TLS
  connection with the token-injected authed URL (publish.py:253-257) and fails closed if
  the token lacks rights there. No cross-principal effect; no capability gained.
- The Organization branch (publish.py:118-119) delegates authorization to GitHub:
  `POST /orgs/{owner}/repos` with the cryptographically authenticated reports token
  returns 403 without org membership. Downstream authz is real (verified credential), and
  this is a single-principal CLI with no end-user identity that should be forwarded — the
  confused-deputy pattern (service token + no user identity) does not apply because there
  is no user-on-behalf-of.
- No identity or security-signal header is ever set from response values; the create-body
  fields are hardcoded (see #24).
- Absent/malformed-response check (CVB): non-200/404 → raise (publish.py:95-99); owner
  lookup non-200 → raise (103-107); `type` missing → `None` → "unknown owner type" raise
  (129-133); `login` missing → `None != owner` → raise (123-127); create non-201 → raise
  (136-140). Everything fails closed. No conditional-validation bypass.

## Input #38 — Downloaded report from the publish destination repo (agent/issues_remote_report.py)

**Disposition: CANDIDATE (VULN-SG2-001)** plus **CROSS-CLASS** entries below.

### [VULN-SG2-001] Unverified report provenance: destination-repo writers can fabricate/suppress findings posted to the target repo under the agent's scan identity

- **Input**: #38 — report archive cloned from the publish destination repo
  (`--no-scan --issues` path)
- **Class**: CWE-290 (Authentication Bypass by Spoofing / identity-trust binding;
  confused-deputy pattern, CWE-441) — attribution of posted issues to "VulnHunter scan"
  is derived from unverified store content
- **Severity**: Medium
- **Location**: agent/issues_remote_report.py:140-163 (selection without provenance
  check); consumer chain below
- **Gate 0 (intended behavior?)**: Filing issues from a downloaded report is the designed
  function, but the design assumes the report is the agent's own prior scan output (pushed
  exclusively by the reports identity). Trusting any destination-repo content as
  agent-authored attribution is the broken trust binding, not the designed feature. Per
  the NAV class file, identity/trust-binding breaks are exempt from Gate 0 dismissal.
- **Gate 1 (reachable?)**: Yes — production call site `download_latest_report` at
  agent/__main__.py:988 (`--no-scan --issues` flow).
- **Gate 2a (attacker-controlled?)**: Yes — threat model explicitly names "anyone who can
  write to the publish-destination repo (#38)" as the attacker. Verified: report content
  is read from the cloned destination repo (issues_remote_report.py:142-152) with no check
  that the content was authored/pushed by the reports identity (commit authorship is never
  inspected).
- **Gate 2b (sanitization?)**: None for authenticity. `issues_render._sanitize_for_issue_body`
  (issues_render.py:104-118) neutralizes markdown/HTML metacharacters for *rendering*
  (CWE-79) — it does not and cannot verify the content is genuine scan output. The LLM
  extraction (issues_extract.py:209-219) is a format converter, not an authenticity
  control. The codebase itself concedes the fields are "attacker-influenceable … posted
  under the operator's identity" (issues_render.py:108-109).
- **Gate 3 (new capability?)**: The attacker's baseline is write access to the
  (private) destination repo only. Via this flow they gain: (a) arbitrary fabricated
  vulnerability findings posted as GitHub issues on the *target* repo under the agent's
  scan-token identity, with `security`/`vulnhunter` labels and "Detected by VulnHunter
  scan" attribution (issues.py:936-976, templates/issue_body.md:21) — social engineering
  against maintainers (fake findings steering remediation effort, or a fabricated
  "clean-scan" receipt suppressing concern when the report contains zero findings,
  issues.py:890-908); (b) control over which report is selected (a lexically later
  directory name wins `max(candidates, key=lambda p: p.name)`, issues_remote_report.py:152)
  and over the report URL embedded in the issue body. None of this is reachable from
  destination-repo write access alone.
- **Entry Point**: `python -m agent --mode=scan <target-repo-url> --no-scan --issues`
- **Data Flow**: attacker (destination-repo writer) plants
  `{owner}/{repo}/…/<name>*VULNHUNT_RESULTS*</name>` dir with a README.md (any write
  access; later timestamp name wins) → `download_latest_report` clones with the reports
  token and selects it with no provenance check (issues_remote_report.py:112-152) →
  `results_dir = download.path` (__main__.py:997) → `extract_findings` parses README via
  LLM (issues_extract.py:195-288) → `post_issues` POSTs per-finding issues to the target
  repo authenticated as `BrokerTokenAuth("scan", config)` (issues.py:936-976) or posts a
  clean-scan receipt when the fabricated report has no findings (issues.py:890-908).
- **Root Cause**: `download_latest_report` treats every `*VULNHUNT_RESULTS*` directory in
  the destination repo as trusted agent-authored scan output (only directory-shape checks:
  name pattern + README.md presence, issues_remote_report.py:140-144). No provenance
  verification (e.g. commit author/committer = reports identity) is performed before the
  content is re-published under the agent's own identity on a different repo.
- **Exploitability**: Requires a prerequisite (write access to the private destination
  repo — e.g. broader org write access than intended, or a leaked reports token) plus an
  operator/CI run of `--no-scan --issues` for the target repo. Once armed, a single agent
  run executes the attack; no user interaction beyond the issue being read.

### CROSS-CLASS flows from #38 (for the INJ / LOG agents)

1. **CROSS-CLASS (INJ)** — input #38, sink agent/issues_extract.py:198-219: the downloaded
   README.md content is interpolated verbatim into the LLM extraction prompt
   (`user_msg`, issues_extract.py:200-206). Destination-repo writers control the full
   "report" text → prompt-injection against the findings extractor (steer which
   findings/severities are extracted).
2. **CROSS-CLASS (INJ)** — input #38, sink agent/issues.py:1085-1088 →
   agent/issues_render.py:133,156 + templates/issue_body.md:36: `rel_path_in_dest`
   (attacker-controlled directory names from the destination repo,
   issues_remote_report.py:152-153) is interpolated raw into the report URL
   (`f"{dest}/blob/{publish_branch}/{rel_path_in_dest}/README.md"`) and rendered as
   `{REPORT_URL}` without sanitization (the paren-encoding at issues_render.py:238 exists
   only on the clean-scan template path, not this one). Directory names containing spaces,
   `)`, or markdown metacharacters inject into the posted issue body.
3. **CROSS-CLASS (INJ)** — input #38, sink agent/issues.py:960-964 →
   agent/issues_render.py:136-160: extracted Finding fields (title, severity, data_flow,
   …) flow into issue title/body; `_sanitize_for_issue_body` (html.escape + markdown
   backslash-escaping, issues_render.py:104-118) is applied — INJ agent should verify
   coverage completeness; note `{VULN_ID}`, `{IDEMPOTENCY_KEY}`, `{RESULTS_DIR_NAME}` are
   deliberately NOT sanitized (issues_render.py:153-160), and `{RESULTS_DIR_NAME}`
   (`templates/issue_body.md:42`, the `vulnhunt-results-dir` marker) is attacker-chosen on
   this path since it is the downloaded report's own directory name.
4. **CROSS-CLASS (LOG)** — input #38, sink agent/audit_extract.py (via
   `build_finding_events`, __main__.py:1037-1048): report-derived fields flow into the
   audit findings JSONL stream — attacker-influenced audit content.

### In-scope-file note: `download_named_report` (issues_remote_report.py:169-284, verify mode)

Driven by the `vulnhunt-results-dir` marker from GitHub issue bodies (a verify-mode input
NOT in my assigned inventory — belongs to the verify partition). Reviewed anyway since the
file is in scope: the `p.name == results_dir_name` equality filter
(issues_remote_report.py:247-249) nullifies glob-expansion and `..` traversal via the
rglob pattern, the README.md presence check (266-270) and the multi-match ambiguity error
(256-263) fail closed. The selected report feeds the fix-verify verdicts with the same
unverified-provenance property as VULN-SG2-001 (an attacker who can edit issue bodies AND
write to the destination repo can point the verifier at a chosen report) — same root cause,
same attacker prerequisite, folded into VULN-SG2-001 rather than emitted separately.

---

## Mandatory post-trace audit: authorization helper coverage (file scope)

Stage functions in scope and their credential checks — no gaps found:

| Handler | Auth check | Outbound credential |
|---|---|---|
| `ensure_destination_repo` (publish.py:60) | reports token required (72-75) | `BrokerTokenAuth("reports")` on all 4 API calls (88) |
| `publish_results` (publish.py:214) | `_validate_token_compatibility`: scheme + host-match + token (241, 192-211) | token-injected authed URL for fetch/push (253-257) |
| `download_latest_report` (issues_remote_report.py:81) | destination_repo + reports token required (95-104) | token-injected clone URL (108) |
| `download_named_report` (issues_remote_report.py:169) | destination_repo + reports token required (191-207) | token-injected clone URL (211-213) |

Role separation is correct everywhere: the reports identity is used for the destination
repo (push and download), the scan identity for target-repo issue posting
(issues.py:940). No handler skips a credential check its siblings perform; no route/path
conventions are relied on for auth. (CLI app — CORS/login/health exemptions not
applicable.)

## Completeness check

| Input | Disposition |
|---|---|
| #9 | SAFE — operator stage toggle; no NAV sink; fail-closed when absent |
| #24 | SAFE — config-trust origin; confused-deputy guard verified (publish.py:192-211, _url.py:107-126); all absent-config paths fail closed |
| #35 | CROSS-CLASS (LOG) for resp.text → error/log messages; no NAV sink (ownership check spoof gains no cross-principal effect; all paths fail closed) |
| #38 | CANDIDATE VULN-SG2-001 (CWE-290/CWE-441, Medium, issues_remote_report.py:140-163) + CROSS-CLASS INJ ×3 (prompt, report URL, finding fields) + CROSS-CLASS LOG ×1 (audit stream) |

All four assigned inputs have dispositions; absent-input (CVB) analysis performed for all
four with no conditional-validation bypass found (every security-relevant branch fails
closed: see per-input notes).
