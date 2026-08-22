# SG-1 NAV Trace Results

Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution).

Scope note: `agent/config.py` has a live SyntaxError at line 783 (missing `)` closing the
`token_path_prefixes=tuple(...)` generator before `max_comment_pages=`), confirmed via
`py_compile`. Per partition defect D-0, the whole agent package is unimportable as-written;
all findings below are evaluated against the code as intended (D-0 tracked separately).
None of the three candidates depend on the config-defined guards D-0 disables
(`allowed_clone_hosts`, `token_path_prefixes` — verify-mode only, out of this partition's
file scope).

---

## Candidates

#### [VULN-NAV-001] Clone-reuse basename collision: attacker content scanned/published/filed under a different repo's identity (confused deputy)
- **Input**: #1 (CLI repo URL, operator) interacting with #12 (cloned repo content, attacker-data) via the on-disk clone store
- **Class**: CWE-441: Unintended Proxy or Intermediary ('Confused Deputy'); also CWE-345 (insufficient verification of data authenticity of the cached clone)
- **Severity**: Medium (multi-step chain required; would be High if single-request)
- **Location**: vulnhunter-agent/agent/clone.py:81-86 (reuse without origin check) + clone.py:44-53 (`_derive_repo_name` keeps only the last path segment)
- **Gate 0 (intended behavior?)**: Clone reuse is a designed caching feature, but the design assumes the cached clone corresponds to the requested URL. Nothing binds the store key to the repo origin — the feature does not intend to serve repo A's content for repo B's scan.
- **Gate 1 (reachable?)**: `shallow_clone` called at vulnhunter-agent/agent/__main__.py:902 (scan mode, default path) and clone.py:211. Production-reachable.
- **Gate 2a (attacker-controlled?)**: The stored *content* is attacker-controlled (#12 — attacker authors the scanned repo). The store key (`_derive_repo_name`) is attacker-influenceable: the attacker names their repo identical to the victim repo's basename (`https://github.com/attacker/api` and `https://github.com/victim/api` both derive to `<clone_base>/api`).
- **Gate 2b (sanitization?)**: None. clone.py:83-86 returns the existing directory on `target.exists()` with no `git remote get-url origin` comparison against `repo_url`. The only guard is `_check_no_prior_results` (runner.py:411-431), which raises if the reused clone still contains a `*_VULNHUNT_RESULTS_*` dir — but its own error message instructs operators to "move or remove" results dirs before re-scanning, which is exactly the operator action that re-opens the flaw.
- **Gate 3 (new capability?)**: Attacker (admin of `attacker/api`, previously scanned by the operator) gets attacker-authored content scanned and then: (a) published into the operator's private destination repo under `victim/api/...` paths (publish.py:327-338, `source_owner/source_name` parsed from the victim URL), and (b) GitHub issues containing attacker-influenced finding text POSTed by the operator's `scan` token to `victim/api`'s issue tracker (__main__.py:1052-1053 `target_repo_url = ... or repo_url`; issues.py:335-336 `_create_issue`). The attacker has no access to the victim repo — without the collision they cannot write to its tracker or impersonate a scan of it. Audit `repo_slug` is also derived from the stale clone's origin (runner.py:296-300, __main__.py:1202-1203), so the findings stream misattributes the run.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` (second invocation, after a prior scan of a same-basename attacker repo and operator cleanup of the prior results dir; no `--re-clone`).
- **Data Flow**: attacker authors `attacker/api` (#12) → operator scans it → clone stored at `<base>/api` (clone.py:81) → operator later runs scan for `victim/api` → `_derive_repo_name("https://github.com/victim/api")` = `api` (clone.py:44-53) → `target.exists()` true → attacker content returned as "victim" clone (clone.py:83-86) → `run_vulnhunt` scans it → `publish_results(results_dir, source_repo_url="victim/api")` (publish.py:214,327) → `post_issues(target_repo_url="victim/api")` (__main__.py:1052 → issues.py:335) with operator credentials.
- **Root Cause**: The clone cache key is the repo basename only, and the reuse path performs no origin-URL verification, so the content-to-identity binding established at clone time is silently transferable to any same-named repo.
- **Exploitability**: Requires the operator to (1) scan the attacker's repo once, (2) remove/move the resulting `*_VULNHUNT_RESULTS_*` dir (an operator action the tooling itself instructs), then (3) scan a same-basename victim repo. Repo-name twins are common across orgs (`api`, `web`, `infra`), making the collision plausible in multi-tenant scan fleets.

#### [VULN-NAV-002] Dedup "already reported" signal is forgeable: attacker-planted vulnfix-key marker suppresses finding issue creation
- **Input**: #15 (GitHub API responses — open-issue bodies on the target repo, attacker-influenced)
- **Class**: CWE-290: Authentication Bypass by Spoofing / security-signal spoofing (unverified authenticity of the "already reported" marker); CWE-345
- **Severity**: Medium (suppression limited to the GitHub issue channel; finding still present in published report + audit findings stream)
- **Location**: vulnhunter-agent/agent/issues_dedup.py:99-115 (`_key_pass` trusts any open labeled issue body containing `<!-- vulnfix-key: ... -->`); pool built at issues_fetch.py:55-129 (no author recorded on `OpenIssue`); suppression consumed at issues.py:943-958 (`continue` skips POST).
- **Gate 0 (intended behavior?)**: Key-based dedup is designed, but the design comment assumes markers exist because "every issue body posted by this stage carries" one (issues_dedup.py:5-8) — i.e., marker ⇒ agent-authored issue. That invariant is never verified; the forge path is not intended.
- **Gate 1 (reachable?)**: `dedup` called at issues.py:920; issues stage enabled by default. Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes. Issue bodies on the target repo are attacker-content (repo collaborator/admin can open an issue, apply the dedup label — default `vulnhunter`, config.py:637-638 — and paste a marker). The `vulnfix_key` algorithm is public in this repo (issues_extract.py:115-121: `sha256(location|cwe|root_cause)[:16]`); an attacker who knows the planted vulnerability (they wrote the code) can precompute the key for the finding a scan will produce.
- **Gate 2b (sanitization?)**: None — `_coerce` (issues_fetch.py:170-183) does not capture `issue.user.login`; `_key_pass` does not compare marker-bearing issues against the agent's own identity (e.g., author == the `scan` token's authenticated user). Semantic pass (issues_dedup.py:226-336) provides a second, LLM-mediated suppression vector for a lookalike issue body (residual prompt-injection bounded to chunk issue numbers by the output allow-list at lines 315-334).
- **Gate 3 (new capability?)**: Yes — *persistent, quiet* suppression. Baseline alternatives for the attacker (close/delete the agent's posted issue) are noisy and non-persistent: closed/deleted issues leave the open-issue pool, so the next scan re-posts the finding. A planted marker keeps the finding perpetually skipped while operator logs show a legitimate-looking "Skip VULN-001 — duplicate of #N (via key)". The finding never reaches the repo's issue-tracker audience (other org members, public viewers) even though the attacker cannot remove it from the operator's report/audit.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` issues stage (default on).
- **Data Flow**: attacker plants open issue w/ dedup label + `<!-- vulnfix-key: <precomputed> -->` → `fetch_open_issues_with_label` pool (issues_fetch.py:92-129) → `_key_pass` matches finding key (issues_dedup.py:106-115) → `DedupDecision(matched_issues=[N])` → `post_issues` skips POST (issues.py:943-958). Second sink (same fix): clean-scan receipt appends to the lowest-numbered attacker-planted open `clean_scan_label` issue instead of creating a fresh receipt (issues.py:700-767, pool from issues_fetch with no author check).
- **Root Cause**: A security decision ("this finding is already tracked") is made on attacker-writable data without verifying the signal's origin (issue authorship by the agent identity).
- **Exploitability**: Practical for a malicious repo collaborator/admin (the threat model's stated actor for content-side inputs). Requires triage permission to apply the dedup label; key precomputation is trivial.

#### [VULN-NAV-003] Repo-admin-controlled GitHub custom properties land as top-level fields of the security findings record (identity/security-signal spoofing)
- **Input**: #14 (GitHub custom repo properties, attacker-data: repo admin)
- **Class**: CWE-290 (identity/security-signal spoofing); mass-assignment flavor — attacker values merged into the findings record under arbitrary operator-mapped field names, able to collide with and overwrite core record fields (CWE-915-adjacent)
- **Severity**: Medium → adjust-down candidate (requires opt-in operator property map + downstream consumer trust); record at Medium, Phase 2b may lower to Low
- **Location**: vulnhunter-agent/agent/repo_properties.py:192-220 (`_coerce_from_payload`, values unfiltered) → consumed at __main__.py:1045 / issues.py:128 → vulnhunter-agent/agent/audit.py:792-794 (`record[key] = value` merge into the top-level findings event)
- **Gate 0 (intended behavior?)**: The feature intentionally imports operator-mapped GitHub properties, but the docstring frames values as "operator-defined ... operational context" while the actual value supplier is the *scanned repo's admin* — the attacker in this threat model. NAV Gate 0 exemption applies (security-signal spoofing is exempt from Gate 0 dismissal).
- **Gate 1 (reachable?)**: `fetch_from_github` called from __main__.py:751 via `_resolve_repo_properties` (audit on by default); also from the verify-mode path at __main__.py:1120-1124 where the repo URL derives from the attacker-supplied issue URL (`_issue_url_to_repo_url`, __main__.py:1149-1165). Production-reachable when `[repo_properties].github_property_map` is configured.
- **Gate 2a (attacker-controlled?)**: Yes — GitHub custom property values on the target repo are set by its admin (attacker). Only the *field names* are operator-chosen (the map); every *value* is attacker text. CLI `--repo-property` overrides win per-field (repo_properties.py:73-80), but only for fields the operator explicitly overrode.
- **Gate 2b (sanitization?)**: None on values (`_stringify` only normalizes type). The merge at audit.py:792-794 applies no namespace prefix and no collision guard: if the operator maps a property to a field name that collides with a core record key (`app_id`, `severity`, `status`, `repo_slug`, `title`, ...), the attacker value silently overwrites the operator-configured value already placed in the record (audit.py:763-790 sets them first; the loop at 792 replaces them).
- **Gate 3 (new capability?)**: Attacker gains write access to attribution/trust-classification fields of the operator's security findings stream (e.g., stamp their findings with a different `app_id`/owning team/component), misrouting or camouflaging findings in downstream ingest/routing/dashboards — a channel they otherwise cannot influence. Field-collision raises it from "extra metadata" to overwriting authoritative fields.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` with `[repo_properties].github_property_map` configured; verify mode analog via attacker issue URL.
- **Data Flow**: attacker sets custom property on target repo → `GET /repos/{o}/{r}/properties/values` (repo_properties.py:129,143) → `_coerce_from_payload` maps to field names (192-220) → `RepoProperties` threaded to `build_finding_event` (__main__.py:1037-1048; issues.py:103-130) → `record[key] = attacker_value` (audit.py:792-794) → findings JSONL downstream ingest.
- **Root Cause**: Values from a less-trusted principal (scanned-repo admin) are imported into the operator's security record without provenance marking, namespacing, or collision protection.
- **Exploitability**: Requires the operator to enable the property map (documented use: app-id/team/component routing) and to scan an attacker-administered repo — the tool's core use case for third-party scanning.

---

## Non-candidate dispositions

- **SAFE (input #1)** — CLI repo URL is operator-trust per threat model. Token attach is host-scoped
  (`inject_token` host equality at _url.py:114; no path restriction is documented design for the
  operator-supplied target clone, _url.py:93-97). CWE-88 guards present (clone.py:31-41, 109-119).
  Its *interaction* with the clone store is captured as VULN-NAV-001.
- **NO-MATCH (input #4)** — `--clone-dir`/`--scratch-dir` are operator paths flowing to filesystem
  sinks (mkdir/rmtree/copytree); outside NAV class group, operator-trust.
- **SAFE (input #5)** — audit paths/`--app-id`/`--audit-actor`/`--repo-property` are operator-set
  identity fields stamped on the operator's own audit stream; the operator is the principal, so no
  spoofing boundary is crossed. CLI repo-properties correctly override GitHub values
  (repo_properties.py:73-80).
- **SAFE (input #6)** — config TOML is operator-trust. Note: D-0 SyntaxError (config.py:775-783)
  makes the package unimportable; no NAV sink evaluated here depends on the verify-mode guards it
  disables.
- **SAFE (input #7)** — env-var overrides are operator-trust; `_resolve` fails closed on
  empty required values (config.py:376-388).
- **CROSS-CLASS (input #12, sink vulnhunter-agent/agent/runner.py:171 + issues_extract.py:200-206,
  suspected class: LOG)** — cloned attacker content is read into the scan prompt and (via the
  generated report) into the extractor/dedup LLM prompts: prompt-injection / agent-steering
  territory with existing regression coverage (verify_001-013, verify_009). Second-order NAV flow
  through the clone store is VULN-NAV-001.
- **SAFE (input #15, partial)** — GitHub-mediated response fields `html_url`/issue `number` feed
  `_issue_number_from_url` (issues.py:838-853), which fails closed on unparseable input, and
  label-ensure paths use operator-configured label names only. The attacker-influenced portion of
  #15 (open-issue bodies in the dedup/clean-scan pools) is VULN-NAV-002.
- **SAFE (input #16, Gate 3 elimination)** — broker token file substitution (CWE-345-shaped):
  `_read_token_field` validates only JSON shape (token_client.py:105-112), but an attacker who can
  write `broker_token_dir` can already *read* the live token at token_client.py:106
  (`path.read_text()`) and use it directly — substitution grants no capability beyond the
  prerequisite. `expires_at` is never checked, but token validity is enforced downstream by GitHub
  (401 fails closed); missing/empty/malformed files raise (token_client.py:96-112).
- **CROSS-CLASS (input #18, sink vulnhunter-agent/agent/issues_extract.py:200-206, suspected class:
  LOG)** — attacker-derived report markdown is fed to the extractor LLM (prompt injection; existing
  verify_001-013 coverage). Its fields otherwise flow as pure data into fixed-key GitHub payloads
  (no NAV sink).

---

## Mandatory checks

**Request Body Gate (CWE-915):** All outbound JSON bodies are fixed-key dicts built in code —
`_create_issue` (issues.py:327-331), `_close_issue` (377), `_post_issue_comment` (419),
`_ensure_label` (250-254), `ensure_destination_repo` (publish.py:110-117). No DTO/struct
passthrough of attacker fields into extra keys. Mass assignment: no candidate. (The one
merge-into-record sink is captured as VULN-NAV-003.)

**Resource ID Gate (CWE-639):** IDs in scope: owner/repo segments (operator URLs — trust-boundary
documented), issue numbers (GitHub-mediated, parse-validated), `results_dir_name` (verify-mode,
attacker-adjacent input #10 — consumed in verify files outside this partition's scope; flagged for
the verify partition). No per-caller ownership concept exists (single-tenant CLI); IDOR N/A.

**Absent-input / Conditional Validation Bypass:** Audited all presence-gated security checks:
token checks fail closed at every stage (issues_fetch.py:67-71, issues.py:290-293, 618-624,
publish.py:72-75, 207-211, issues_remote_report.py:100-104); broker-mode skip of
`_validate_modes`/preflight (__main__.py:481-482, 808-811) defers to per-use fail-closed checks;
`clone.py:145` scrub skip fires only when no token was injected (no token to leak); `_validate_modes`
rejects incoherent stage combos (454-497). No fail-open conditionals found in scan flow.

**Auth-helper coverage audit:** No handler/module asymmetry — every credentialed stage
(issues, publish, remote-report download, properties fetch) resolves the correct role token via
`get_github_token`/`BrokerTokenAuth` and fails closed on absence. Properties fetch downgrades to
blank by documented design (feature opt-in, non-security).

**Missing-auth (all-NONE threat model):** No network-exposed endpoints; entry point is CLI
invocation. Outbound calls all carry role tokens. N/A.
