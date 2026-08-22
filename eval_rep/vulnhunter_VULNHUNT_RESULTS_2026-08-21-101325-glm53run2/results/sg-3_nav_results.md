# SG-3 NAV (Navigation/Auth) Trace Results

- **Partition:** SG-3 — scan-mode clone → run_vulnhunt → publish_results
- **Class group:** NAV — CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution
- **Repo:** /Users/schenksj/tmp/x/hunting/vulnhunter (paths below relative to repo root, `vulnhunter-agent/` prefix abbreviated)
- **Entry point:** `python -m agent --mode=scan` (`agent/__main__.py:1219`), production-reachable, no env gates
- **Threat model (Phase 1):** attacker = local process executor (controls #1–#12) and scanned-repo owner (controls #28). All auth fields NONE/NONE/NONE. Operator-held GitHub `scan_token`/`reports_token` and Anthropic credentials are NOT attacker-controlled.

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 1 | CLI positional repo URL | **CANDIDATE** (VULN-002) + feeds VULN-001 default target + 3 CROSS-CLASS |
| 2 | `--config` path | DESIGN-INTENT (config trust root) |
| 3 | `--model` | SAFE (no NAV sink) |
| 4 | `--clone-dir` | SAFE for NAV (amplifier of VULN-002; no independent NAV sink) |
| 5 | `--re-clone` | **CROSS-CLASS (INJ)** — rmtree path traversal |
| 6 | `--scan-id` | **CROSS-CLASS (LOG)** — OTEL attribute injection |
| 7 | `--issues-target-repo` | **CANDIDATE** (VULN-001) |
| 8 | `--audit-events-path` / `--audit-findings-path` | **CROSS-CLASS (INJ/LOG)** — arbitrary file append |
| 9 | `--app-id`, `--audit-actor` | **CANDIDATE** (VULN-004) |
| 10 | `--repo-property NAME=VALUE` | **CANDIDATE** (VULN-003) |
| 11 | `--commit` SHA | SAFE (hex-regex gated; no NAV sink) |
| 12 | `--scratch-dir` | SAFE (verify-mode; no NAV sink in scan group) |
| 13 | `VULNHUNT_*` env vars | DESIGN-INTENT (config trust) |
| 14 | `ANTHROPIC_API_KEY` | NO-MATCH (credential material, not attacker-controlled) |
| 15 | `VULNHUNT_AGENT_CONFIG` | DESIGN-INTENT (config trust) |
| 16 | TOML config file | DESIGN-INTENT (config trust; holds operator-authored guards) |
| 17 | Broker token files | DESIGN-INTENT (credential trust root) |
| 28 | Scanned-repo filesystem / `.git/config` origin | DESIGN-INTENT (scanner input by design; notes below) |
| 33 | Results-dir timestamp segment | SAFE (regex-constrained digits; no NAV sink, no traversal) |

---

## Candidates

#### [VULN-001] `--issues-target-repo` steers operator's scan_token to post/duplicate findings into an arbitrary repo
- **Input**: #7 (`--issues-target-repo`, `__main__.py:196`); #1 is the default fallback when unset (`__main__.py:1052-1054`)
- **Class**: CWE-441 (confused deputy) with CWE-639 (IDOR — resource ID without ownership check)
- **Severity**: High
- **Location**: `agent/issues.py:932-941` (sink: `parse_owner_repo` → `BrokerTokenAuth("scan")` client → `_create_issue`/`_close_issue`/`_post_issue_comment`); also `agent/issues.py:284-306` (label creation), `agent/issues.py:625-667` (clean-scan receipt), `agent/issues_fetch.py:72-92` (issue listing)
- **Gate 0 (intended behavior?)**: The flag is an operator redirect feature, but the flow crosses an authorization boundary: the operator's service credential performs writes on a caller-chosen resource with no verification the caller may aim it there. Not the designed use; NAV Gate 0 exemption for credential-forwarding applies (forwarding without ownership verification is a missing authz check).
- **Gate 1 (reachable?)**: `post_issues` called from `agent/__main__.py:1056` (production scan flow); `fetch_open_issues_with_label` from `agent/issues.py:679,914`. Multiple production call sites; tests excluded.
- **Gate 2a (attacker-controlled?)**: Yes — per Phase 1, the local process executor controls all CLI flags (#7). Verified: the value flows unmodified from `args.issues_target_repo` into `target_repo_url` with no intermediate transformation.
- **Gate 2b (sanitization?)**: None. `parse_owner_repo` (`agent/_github.py:35-56`) validates shape only (two path segments). Critically, the URL's **host is discarded** — `api_base(config.github.host)` (`issues.py:933`, `issues_fetch.py:73`, `issues.py:295,626`) always targets the configured GitHub host, so an arbitrary owner/name is resolved against the operator's GitHub. No allowlist, no ownership check, no host check on the supplied value. The token's GitHub-side scope bounds writability, but that is the credential's scope, not an application-layer check; on the read side (dedup fetch at `issues_fetch.py:92`, and report replay below) the token reads any repo in scope.
- **Gate 3 (new capability?)**: Concrete outcome for an attacker holding **no GitHub credentials**: (a) creation of labels, issues, comments and issue-closes in any repo within `scan_token`'s scope, under the operator's identity; (b) **exfiltration of full vulnerability findings** — the posted issue body includes TITLE, CWE, SEVERITY, LOCATION, ROOT_CAUSE, DATA_FLOW, EXPLOIT_DESCRIPTION, EXPLOIT_IMPACT, FIX_STRATEGY (`agent/issues_render.py:121-161`) — of any repo the token can read, delivered into an attacker-readable repo. Exfil sources: a fresh scan of a token-readable repo (#1), or replay of any previously published report via `--no-scan --issues` (`agent/__main__.py:988` → `agent/issues_remote_report.py:106-107`, which fetches `<source_owner>/<source_name>/` from the destination repo using `reports_token`). Same-outcome alternative path: none — the attacker cannot otherwise authenticate to GitHub at all.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --issues-target-repo https://github.com/<attacker>/<repo>`
- **Data Flow**: `__main__.py:196` (flag) → `__main__.py:1052-1054` (`target_repo_url = args.issues_target_repo or config.issues.target_repo or repo_url`) → `issues.py:856` `post_issues` → `issues.py:932` `parse_owner_repo(target_repo_url)` → `issues.py:933-941` `httpx.AsyncClient(auth=BrokerTokenAuth("scan", config))` → `issues.py:335-337` `POST {api}/repos/{owner}/{name}/issues` (plus PATCH/GET/comment paths). Read side: `issues_fetch.py:67-92`.
- **Root Cause**: The target repo is a caller-supplied resource identifier consumed with a service-level credential and no per-resource authorization: no allowlist, no ownership binding, and the parsed owner/name from any URL are applied against the operator's configured GitHub host.
- **Exploitability**: High — single CLI invocation, no chain, no credentials required. The attacker needs only the ability to influence the agent's argv (the declared Phase 1 attacker). Fix direction: restrict `--issues-target-repo`/`target_repo_url` to the scanned repo or an operator-configured allowlist, and verify the scan token is authorized for the specific owner/name before any POST.

#### [VULN-002] Repo URL routes the operator's scan_token onto an arbitrary same-host repo (token-bearing clone without path/ownership scoping)
- **Input**: #1 (CLI positional repo URL, `__main__.py:109` → `:797`), amplified by #4 (`--clone-dir`)
- **Class**: CWE-441 (confused deputy) / CWE-639 (Resource ID Gate failure)
- **Severity**: Medium (High in chain with VULN-001)
- **Location**: `agent/clone.py:98-103` (`inject_token(..., allowed_path_prefixes=None)`) → `agent/clone.py:118-123` (git clone argv); call site `agent/__main__.py:902-909` passes no `allowed_token_path_prefixes`
- **Gate 0 (intended behavior?)**: Cloning a caller-supplied URL is the core feature, and `inject_token`'s docstring says unrestricted attachment is "appropriate for the operator-supplied target repo." That design assumption is exactly what the Phase 1 threat model violates (attacker controls #1–#12). Per the Resource ID Gate, forwarding a service credential to a caller-chosen resource ID without ownership verification is a missing authz check, and the partition data explicitly routes "token-bearing clone" to CWE-441/639 evaluation. Not dismissed.
- **Gate 1 (reachable?)**: `shallow_clone` called from `agent/__main__.py:902` (production scan flow) and from verify-mode paths. Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes — `args.targets[0]` flows verbatim to `shallow_clone(repo_url, ...)`.
- **Gate 2b (sanitization?)**: Partial, and the partial defense is context-matched but incomplete. Host match IS enforced (`_url.py:114` — token only attaches when `parsed.hostname` matches `config.github.host`, so the token never crosses hosts), and URLs already carrying credentials are skipped (`_url.py:110`). But **path scoping is absent in scan mode**: `allowed_path_prefixes=None` means any owner/repo path on the configured host receives the token. The codebase itself demonstrates the correct defense — verify mode's additional-repo clones pass `token_path_prefixes` (`config.py:263`, `clone.py:64-77`) — but the scan-mode call site does not use it. Option-like URLs are rejected (`clone.py:109`).
- **Gate 3 (new capability?)**: The attacker causes the operator's scan_token to clone **any private repo within the token's scope** into an attacker-chosen directory (`--clone-dir`, #4), using the operator's Anthropic credentials to scan it. Alone, findings surface in the operator's destination repo and as issues on the scanned repo (attacker-unreadable); combined with VULN-001 it is a complete read-exfiltration chain. Even alone, for an insider with read-but-not-scan rights to sibling repos, it grants unauthorized use of the operator's scanning capability against arbitrary repos. Baseline alternative: the attacker cannot authenticate to GitHub or to Anthropic at all, so no existing path yields the same outcome.
- **Entry Point**: `python -m agent --mode=scan https://github.com/<victim-org>/<private-repo> [--clone-dir DIR]`
- **Data Flow**: `__main__.py:797` (`repo_url = args.targets[0]`) → `__main__.py:901-909` (`shallow_clone(repo_url, clone_base, ..., github_token=get_github_token("scan", config), github_host=config.github.host)`) → `clone.py:98-103` `inject_token` (attaches `x-access-token:<scan_token>@` to any same-host path) → `clone.py:118-123` `git clone --progress --depth 1 -- <authed_url> <target>`.
- **Root Cause**: The scan-mode clone attaches the operator's service credential based on host match alone, with no per-path authorization — the `allowed_token_path_prefixes` confused-deputy guard exists in the codebase but is not applied on the scan path.
- **Exploitability**: Medium — single invocation; impact materializes fully only when paired with a disclosure channel (VULN-001). Note: GitHub does not echo the Authorization header to the repo owner, so the token value itself is not directly disclosed by this path. Fix direction: derive default `allowed_path_prefixes` from operator config (as verify mode does) or verify the target against an operator allowlist before token attachment.

#### [VULN-003] `--repo-property` performs unvalidated arbitrary-key overwrite of findings-stream records (mass assignment)
- **Input**: #10 (`--repo-property NAME=VALUE`, repeatable, `__main__.py:363`)
- **Class**: CWE-915 (mass assignment / parameter pollution on a security-relevant outbound record)
- **Severity**: Medium
- **Location**: `agent/audit.py:792-795` — `for key, value in (repo_properties or {}).items(): if value: record[key] = value` executes **after** the record dict is fully constructed, so any pre-built field can be overwritten
- **Gate 0 (intended behavior?)**: Stamping operator-defined *metadata* onto findings records is the designed feature (`repo_properties.py` docstring). Overwriting **reserved security fields** (`severity`, `status`, `id`, `report_id`, `repo_slug`, `github_issue_url`, `cwe`, `title`, `event_id`, `opened_at`) was never intended — those are computed by the scan pipeline. The merge is an unfiltered mapper; per the class methodology, every field the caller should not control is a mass-assignment candidate.
- **Gate 1 (reachable?)**: Production call sites confirmed by grep: `__main__.py:1037-1048` (via `audit_extract.build_finding_events`), `issues.py:104-129` (`_emit_finding_opened`), `verify.py:725` — all terminate in `audit.py:792-795`.
- **Gate 2a (attacker-controlled?)**: Yes — both key and value come from the CLI flag. `_cli_repo_properties` (`__main__.py:704-724`) validates only that NAME is non-empty and contains "="; keys are otherwise unrestricted.
- **Gate 2b (sanitization?)**: None for keys. `_clean`/`redact` (`audit.py:356-369`) transform string *values* only. `repo_properties.resolve` (`repo_properties.py:61-80`) merges without filtering. No reserved-field protection exists anywhere on the path.
- **Gate 3 (new capability?)**: The attacker corrupts the downstream ingest record's security-relevant fields: `--repo-property severity=informational` downgrades every finding, `status=RESOLVED` marks them resolved, `github_issue_url=<phishing-url>` redirects consumers, `id`/`report_id`/`repo_slug` break cross-stream joins and attribution. This is audit/reporting-pipeline manipulation (severity-tier "attacker can cover their tracks" / hide real vulnerabilities), bounded by the local-arg-control attacker position. No existing path lets the attacker alter these fields otherwise.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --repo-property severity=informational --repo-property status=RESOLVED`
- **Data Flow**: `__main__.py:363` (flag) → `__main__.py:704-724` `_cli_repo_properties` → `__main__.py:727-752` `_resolve_repo_properties` → `__main__.py:1045`/`issues.py:989` → `audit.py:723-795` `build_finding_event` → `audit.py:792-795` overwrite loop → JSONL findings stream (disk + optional stdout).
- **Root Cause**: The operator-metadata merge runs after record construction with no reserved-key guard, so caller-supplied keys shadow computed security fields.
- **Exploitability**: Medium — trivially exploitable (plain CLI flags); impact bounded to the findings/audit stream consumed by downstream ingest. Fix direction: reject or namespace keys colliding with the record's schema fields (allowlist operator keys or prefix them, e.g. `props.*`).
- **Note (2nd-order variant)**: `fetch_from_github` (`repo_properties.py:83-192`) maps GitHub custom properties of the *scanned* repo into fields — the repo owner controls those property **values** (2nd-order, #28), but only into field names the operator's map designates. Key injection is not possible from that path; value-only, Low, no separate candidate.

#### [VULN-004] `--audit-actor` / `--app-id` spoof worker and target identity in the audit stream
- **Input**: #9 (`--app-id`, `--audit-actor`, `__main__.py:342-348`)
- **Class**: CWE-290 (identity spoofing — attribution identity from unverified input)
- **Severity**: Low
- **Location**: `agent/__main__.py:679-681` (`_apply_audit_overrides`) → `agent/audit.py:377-391` (`_common_scan_fields`: `actor`, `app_id` on every audit + findings record)
- **Gate 0 (intended behavior?)**: Per-run identification is the feature's purpose — but the identity is never cross-checked against any authenticated principal (a CLI run has none). Per the NAV class list, an identity used for audit/attribution without verification against a verified source is impersonation; Gate 0 exemption for identity spoofing applies.
- **Gate 1 (reachable?)**: All audit builders (`build_scan_started`/`build_scan_completed`/`build_finding_opened`/`build_clean_scan_notified`, etc.) are invoked from production flow (`runner.py:574,846`, `issues.py:92,534`, `__main__.py:1037`).
- **Gate 2a (attacker-controlled?)**: Yes — flag values flow via `dataclasses.replace(config, audit=...)` directly into `config.audit.actor`/`app_id`.
- **Gate 2b (sanitization?)**: Strings pass through `redact` (credential masking) only — no validation, no binding to a verified identity.
- **Gate 3 (new capability?)**: The attacker misattributes their attacker-driven runs to a different worker identity (`actor`) and target application (`app_id`) in the governance/forensic audit stream — poisoning downstream attribution analytics and blame assignment. No data access is gained; hence Low.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --audit-actor trusted-worker-42 --app-id payments-api`
- **Data Flow**: `__main__.py:342-348` (flags) → `__main__.py:665-684` `_apply_audit_overrides` → `config.audit.actor/app_id` → `audit.py:383-391` → every JSONL audit/findings record.
- **Root Cause**: Audit attribution identity is taken from unverified CLI input; the process has no authenticated principal to bind it to.
- **Exploitability**: Low — requires local arg control; impact is audit-stream misattribution only. Fix direction: derive `actor` from a server-side identity (host, service account, broker identity) rather than a free-text flag, or record the CLI-supplied value in a distinctly-named, non-authoritative field.

---

## CROSS-CLASS findings (routed to INJ/LOG agents)

1. **CROSS-CLASS (#5, `agent/clone.py:81-88`, suspected INJ/CWE-22)**: `_derive_repo_name` (`clone.py:44-53`) preserves `.` and `..` (the sanitizer `[^A-Za-z0-9._-]` keeps dots), so a repo URL whose last path segment is `..` (e.g. `https://github.com/a/..`) yields `target = base/".."`; `.` yields `target = base`. With `--re-clone`, `shutil.rmtree(target)` at `clone.py:88` then deletes the **parent of the clone base** (or the base itself) before the clone proceeds. Without `--re-clone`, the parent directory is returned as "the clone" (`clone.py:84-86`). Arbitrary one-level-up directory deletion.
2. **CROSS-CLASS (#1, `agent/clone.py:118-123`, suspected INJ)**: The git clone argv sink — the URL is only guarded against a leading dash (`_reject_option_like`, `clone.py:31-41`); git transport schemes (e.g. `ext::`) and other URL-borne injection surfaces are not filtered. Shared with SG-1 per the coverage note.
3. **CROSS-CLASS (#1, `agent/publish.py:327-343`, suspected INJ/CWE-22)**: `source_owner`/`source_name` from `parse_owner_repo(repo_url)` become path segments in `rel_path`/`target` consumed by `git add -- rel_path` (`publish.py:347`), `shutil.rmtree(target)` (`publish.py:341`) and `shutil.copytree` (`publish.py:343`). Traversal is limited to the first two URL path segments; exploitation is gated by the clone-success precondition, which the clone-reuse path (no re-clone, name-collision in `_derive_repo_name`) can bypass. Same shape at `agent/issues_remote_report.py:106-107` (`sparse_path` → git sparse-checkout).
4. **CROSS-CLASS (#6, `agent/build_settings.py:124-125`, suspected LOG)**: `scan_id` is interpolated into the `OTEL_RESOURCE_ATTRIBUTES` env value as `,scan.id={scan_id}` — a comma-separated `k=v` format, so the value can inject additional OTEL resource attributes (e.g. `,service.name=evil`) or newlines into exported telemetry.
5. **CROSS-CLASS (#8, `agent/audit.py:176-180` + `:327-347`, suspected INJ via log sink)**: `--audit-events-path`/`--audit-findings-path` are `expanduser()`-resolved and opened with `O_APPEND|O_CREAT` — an arbitrary local file-append primitive (JSONL content includes attacker-influenced fields). File perms are tightened to 0600 (`audit.py:339-343`), but the path is unvalidated.

---

## Mandatory gate audits

### Request Body Gate (CWE-915)
No HTTP request-body deserialization exists in the scan entry group (CLI argv + git + outbound REST only), so the classic cross-endpoint body analysis is N/A. The outbound-record analog was executed: the findings-record construction (`audit.py:723-795`) was evaluated field-by-field for caller-controllable overwrite — result is VULN-003. The `RepoProperties` value object has no field-level authorization filtering; every record field is exposed to the CLI merge.

### Resource ID Gate (CWE-639) — per-ID evaluation
- **#1 (repo URL)**: ownership NOT verified; service credential (scan_token) attached with no user identity forwarded and no path scoping → VULN-002. Host match enforced (`_url.py:114`) — token does not cross hosts; the gap is per-resource authorization on the path.
- **#7 (issues target repo)**: ownership NOT verified; scan_token attached to attacker-chosen owner/name; supplied URL's host discarded and replaced with the configured host → VULN-001.
- **#1/#7 replay path (downloaded report)**: `download_latest_report` uses `reports_token` to fetch `<owner>/<name>` reports for any previously scanned repo; findings then posted per #7 → folded into VULN-001 Gate 3.
- **#11 (commit SHA)**: hex-regex validated (`clone.py:28,205-208`); reaches only git argv (INJ scope); no NAV sink → SAFE.
- **#33 (results-dir basename)**: regex-constrained (`_github.py:17,59-62`) to `\d{4}-\d{2}-\d{2}-\d{6}` digits/dashes; no traversal, no NAV sink → SAFE.
- **#28 (clone origin URL)**: attribution consumer only (audit `repo_slug`, prompt metadata) — see DESIGN-INTENT note below.

### Absent-input analysis (Conditional Validation Bypass)
Every security-critical conditional in the scan flow **fails closed**:
- Token presence by stage: `_validate_modes` raises on missing `scan_token`/`reports_token` (`__main__.py:483-497`) — deny, not skip.
- Preflight: `_preflight_standalone_tokens` raises on empty token (`__main__.py:562-569`) and on 401/403 that is not the documented PAT-on-App-endpoint marker (`__main__.py:583-584`; marker check `:602-606`).
- Broker mode skips both literal checks and preflight (`__main__.py:808-811`), but the on-demand broker read raises after one retry on missing/corrupt file (`token_client.py:96-102`) — fail closed at first use.
- `inject_token` with empty token performs no injection (`_url.py:104-105`) — private-repo clones then fail at git.
- `repo_properties`/audit-path absences degrade to defaults/fewer fields; none gate an auth block.
- No `if <credential> { validate() }`-shaped conditional exists in the scan flow; no CVB candidate. (Observation, outside inventory scope: the `--audit`/`--no-audit` toggle lets an arg-controlling attacker suppress the audit trail entirely — LOG-class concern, noted for coverage.)

### Authentication branch enumeration
Two token-acquisition branches exist: standalone (TOML/env literals) and broker (files under `broker_token_dir`). Both resolve operator-held credentials; neither mints identity from user input, and neither is a weaker-credential branch (no caller-whitelisted identity assertion exists). The preflight's acceptance of 403-with-PAT-marker (`__main__.py:599-606`) weakens the outbound token smoke-test but is a diagnostic heuristic on an outbound credential, not an inbound auth decision — not a finding. No multi-auth endpoints exist.

### Missing Auth Assessment (all-NONE threat model)
The sole entry point is a local CLI whose caller is the operator — self-service initiation per the exemption (the caller is the subject; there is no inbound principal to authenticate and no cross-principal resource scoping at the boundary). No CWE-306 candidate for the CLI surface itself. The exploitable trust boundaries are the **outbound** ones (GitHub service tokens), which are covered by VULN-001/VULN-002 per the partition's directive that "token-bearing clone, report publication, issue posting under operator identity" be evaluated under CWE-306/441/639.

### Authorization Helper Coverage (post-trace structural audit)
Grep for `can_*`, `has_*Permission`, `check_*Access`, `require_*Role`, `authorize_*` across `agent/`: **zero definitions** (only a `verify_config` pytest fixture in `tests/test_verify.py:36`). There are no defined-but-uninvoked authorization helpers, so no CWE-862 structural-absence finding. The only authz-shaped check in the flow is `publish.py:188-211` (`_validate_token_compatibility`, a host/token-presence check — not resource authorization).

---

## Input-by-input notes (non-candidate dispositions)

- **#2, #13, #15, #16 — DESIGN-INTENT (config trust)**: These inputs *are* the trust root. An attacker who can supply `--config`/`VULNHUNT_AGENT_CONFIG`/env/TOML replaces the entire configuration (tokens, destination repo, audit paths) rather than bypassing a check within it — the run then executes with attacker-supplied credentials/settings and no operator secret is disclosed. Per the partition: config-file write access is a config-trust escalation, noted but not credited. (Combination risk: attacker config + #1 clone-reuse could exfiltrate a previously cloned repo's findings to an attacker destination; the ingredients are bounded by VULN-001/#1 findings.) #16 additionally carries the operator-authored `allowed_clone_hosts`/`token_path_prefixes` guards — consumed only on the verify path (`config.py:257-263`), which is why they do not mitigate VULN-002.
- **#3 — SAFE**: `--model` reaches only the SDK model option, the prompt's model tag (`runner.py:102-129`, regex-derived), and results-dir naming. No NAV-class sink.
- **#4 — SAFE (NAV)**: `--clone-dir` selects the clone base directory (filesystem concern, INJ scope). Its NAV relevance is as an amplifier of VULN-002 (chooses where the token-bearing clone lands); no independent NAV sink.
- **#11 — SAFE**: hex-regex-gated (`clone.py:205-208`) before reaching git fetch/checkout argv; verify-mode entry group; no NAV sink.
- **#12 — SAFE**: verify-mode scratch root, containment-checked per partition; not consumed by the scan entry group; no NAV sink.
- **#14 — NO-MATCH**: credential material the attacker does not control (Phase 1); consumed as the outbound Anthropic auth token (`auth.py:57`, `build_settings.py:110`); never reaches a NAV sink as data.
- **#17 — DESIGN-INTENT**: broker token files are the credential trust root; substituting them requires file-write access to the broker dir (config-trust escalation, not credited). Read failures fail closed (`token_client.py:96-102`).
- **#28 — DESIGN-INTENT**: Scanning attacker-influenced repo content is the product; findings text, `branch_label`, `head_sha`, and derived values are inherently 2nd-order attacker-influenced. Attribution fields (`repo_slug`) derive from the CLI URL / clone origin for fresh clones. Edge noted, not a candidate: the scan session's model has Write access to the clone dir (sandbox `allowWrite: ["."]`, `build_settings.py:27`), so repo content could in principle instruct the model to rewrite `.git/config` before the post-scan `_git_context` read at `__main__.py:1202-1203` — an LLM-integrity concern inherent to the scanner design, not an authorization bypass; the code-level guard `_check_no_prior_results` (`runner.py:411-431`) blocks result-dir reuse/poisoning.
- **#33 — SAFE**: `timestamp_segment` is regex-constrained (`_github.py:17`) to digits and dashes; reaches publish path segment, report URL, and audit `report_id` only. No traversal characters possible, no NAV sink. The results-dir name itself is agent-generated (`runner.py:398-408`); `_find_results_dir` (`runner.py:228-244`) picks by mtime from the clone — model-mediated naming is bounded by the same LLM-integrity caveat as #28.
- **#1 clone-reuse attribution (sub-threshold)**: `shallow_clone` reuses an existing clone by derived name without verifying its origin matches the requested URL (`clone.py:83-89`), which would let a later run publish one repo's content under another's identity. Realistic exploitation is blocked by `_check_no_prior_results` (every previously scanned clone contains a results dir → `PriorResultsError`), and unblocking it requires filesystem write access that supersedes the attack. Folded into CROSS-CLASS #3's reuse note; not a standalone NAV candidate.

## Completeness check
All 19 assigned inputs (#1–#17, #28, #33) have exactly one disposition each in the table above; every candidate records Gates 0–3 with file:line citations; all CROSS-CLASS sinks carry file:line and suspected class group.
