# SG-1 NAV Trace Results

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution.

Partition: SG-1 (scan + clone + SDK stage), inputs #1, 3-7, 13, 14, 18, 20-24 (+ 2nd-order #36).
Files traced: `vulnhunter-agent/agent/{__main__,clone,runner,build_settings,manifest}.py` plus shared
nodes `_url.py`, `config.py`, `auth.py`, `token_client.py`, `_github.py`, `publish.py`,
`repo_properties.py` (forward traces of #1), `_llm.py`/`_stream_events.py` (skimmed).

Threat-model context applied: no network listeners; entry point EP-A is a local CLI. Remote-attacker
profile (b) applies to #1 (repo URL) and #36 (scanned-repo content) per the partition data.
#21-#24 are `config` trust (operator TOML/env; config-file compromise explicitly out of the
attacker's control per threat model, noted as config-trust where relevant).

---

## Disposition Summary

| Input | Disposition |
|---|---|
| #1 targets (repo URL) | **CANDIDATE** (VULN-001, clone-path collision) + DESIGN-INTENT (token attach) + CROSS-CLASS (INJ, LOG) |
| #3 `--config` | SAFE |
| #4 `--model` | SAFE |
| #5 `--clone-dir` | SAFE (note: defines shared clone namespace enabling VULN-001) |
| #6 `--re-clone` | SAFE (absent-input enabler of VULN-001; see finding) |
| #7 `--scan-id` | SAFE (NAV) + CROSS-CLASS (LOG) |
| #13 `--read-only/--no-read-only` | SAFE (fail-closed verified) |
| #14 `--enable-bash` | SAFE (fail-closed verified; Bash strip enforced in code) |
| #18 `-v`, `--log-level` | SAFE |
| #20 `--repo-property NAME=VALUE` | DESIGN-INTENT |
| #21 `VULNHUNT_AGENT_CONFIG` | SAFE |
| #22 `VULNHUNT_<SECTION>_<KEY>` env overrides | DESIGN-INTENT (config-trust observations recorded) |
| #23 `ANTHROPIC_API_KEY` | SAFE |
| #24 TOML config file | DESIGN-INTENT (config-trust observations recorded) |
| #36 2nd-order (cloned repo content) | CROSS-CLASS (INJ) |

---

## Candidates

### [VULN-001] Clone-directory reuse without origin verification lets mismatched repo content be scanned and published under the requested repo's identity

- **Input**: #1 — CLI positional `targets` (repo URL), `agent/__main__.py:109` (scan mode); interacts with #6 `--re-clone` (default False).
- **Class**: CWE-639 (Insecure Direct Object Reference / resource-identity confusion; confused deputy). The filesystem clone path is an object reference derived from the URL, and the code never verifies the object it reuses corresponds to the requested ID.
- **Severity**: High (cross-principal integrity: fabricated or misattributed security findings published to `publish.destination_repo` and filed as GitHub issues on the requested repo; adjustment noted in Exploitability).
- **Location**: `vulnhunter-agent/agent/clone.py:44-53` (`_derive_repo_name` — last path segment only) and `clone.py:83-86` (unconditional reuse). Sink: `agent/__main__.py:910` (`run_vulnhunt(clone_dir, ...)` scans whatever directory was reused).
- **Gate 0 (intended behavior?)**: Reuse of a prior clone is an intended efficiency feature, but only for the *same* repo. Reusing a directory whose origin differs from the requested `repo_url` is not intended — the operator asked to scan `repo_url` and the agent scans different content. Not Gate-0-protected.
- **Gate 1 (reachable?)**: `shallow_clone` has production call sites at `agent/__main__.py:902` (scan mode, primary EP-A entry) and `agent/verify_resolve.py:148,188` (verify mode). Reachable.
- **Gate 2a (attacker-controlled?)**: Per partition threat model, #1 (repo URL) is attacker-controllable in the deployed model (attacker profile b). Even setting that aside, the collision occurs between any two operator-supplied URLs sharing a final path segment — no attacker required for the misattribution outcome.
- **Gate 2b (sanitization?)**: None. `_derive_repo_name` (`clone.py:44-53`) keeps only the last path segment (sanitized to `[A-Za-z0-9._-]`), so `github.com/victim/finance`, `github.com/spin/finance`, `gitlab.com/x/finance`, and `github.com/a/finance.git` all map to `<clone_base>/finance`. On reuse (`clone.py:83-86`) the code returns the existing directory without reading its `git remote origin` or comparing it to `repo_url`. Grep confirms `_git_repo_url` (`runner.py:296-300`) reads origin only to build audit metadata/prompt text — it is never compared to the CLI-supplied `repo_url`. The only guard, `_check_no_prior_results` (`runner.py:411-431`), checks for `*_VULNHUNT_RESULTS_*` dirs, not clone identity.
- **Gate 3 (new capability?)**: The attacker (or the accidental operator collision) causes the scan, publish, and issues stages to operate on content that is NOT the requested repo's content while attributing the results to the requested repo: `publish_results(..., source_repo_url=repo_url, ...)` (`__main__.py:940-946`) namespaces the results under the *requested* owner/repo, and `target_repo_url = ... or repo_url` (`__main__.py:1052-1054`) files issues on the *requested* repo. Result: security findings (including a possible false "clean scan" receipt, `issues.py:551+`) describing attacker-chosen code are pushed to the operator's destination repo and posted on a victim's repo — content substitution without write access to the victim repo. Without this bug, the content scanned for repo X is always repo X's content.
- **Entry Point**: EP-A — `python -m agent --mode=scan <repo-url>` (and, for the reused directory, any prior scan of a colliding URL into the same `clone_base_dir`).
- **Data Flow**:
  1. `args.targets[0]` → `repo_url` (`__main__.py:797`);
  2. prior run: `shallow_clone("https://github.com/attacker/finance", clone_base, ...)` creates `<clone_base>/finance` (`clone.py:81`);
  3. later run: `shallow_clone("https://github.com/victim/finance", clone_base, re_clone=False, ...)` → `target.exists()` → returns stale `<clone_base>/finance` without cloning or checking origin (`clone.py:83-86`);
  4. `run_vulnhunt(clone_dir, ...)` (`__main__.py:910-919`) scans attacker's content; `_git_context` reads origin = attacker's URL for audit `repo_slug` (`runner.py:296-300, 570-571`);
  5. `publish_results(..., source_repo_url="…/victim/finance")` (`__main__.py:940-946`) pushes results under `victim/finance/…` path segment in the destination repo (`publish.py:327-343`);
  6. `post_issues(target_repo_url=…victim/finance…)` (`__main__.py:1052-1068`) files findings on the victim's repo with the scan token.
- **Root Cause**: `_derive_repo_name` collapses every repo URL to its final path segment, and `shallow_clone` reuses any existing directory at that derived path without verifying that the directory's git origin matches the requested `repo_url`.
- **Exploitability**: The pure cross-repo substitution requires a poisoned clone that contains no `*_VULNHUNT_RESULTS_*` directory (otherwise `PriorResultsError` fails closed, `runner.py:411-431`). Windows that leave that state: a prior run that failed after `shallow_clone` but before `results_dir.mkdir` (`runner.py:539-540` token refresh failure; `runner.py:585-604` skill-not-found), or an operator who follows the `PriorResultsError` message ("Move or remove them before re-scanning") and deletes only the results dirs, leaving the foreign clone. The no-attacker variant (operator scans two same-named repos, e.g. forks both named `finance`) is trivially reachable and silently produces a misattributed report — including a false clean-scan receipt issue on the second repo. Race/chain adjustment suggests Medium-High; emitted at High for the cross-principal integrity impact, for Phase 2b to settle.
- **Fix direction**: On reuse, read `git remote get-url origin` in the target dir and compare (after `_normalize_repo_url`) to the requested `repo_url`; on mismatch, re-clone (or fail loudly). Including the owner in the derived directory name (`owner/repo`) also removes most collisions but not host/owner aliases, so the origin check is the real fix.

---

## Per-Input Detail

### #1 — CLI positional `targets` (repo URL)
- **CANDIDATE**: VULN-001 above (sink `agent/__main__.py:910` via `clone.py:83-86`).
- **DESIGN-INTENT** (token attachment, Resource ID Gate (b) evaluated): `shallow_clone(repo_url, …, github_token=get_github_token("scan", config), github_host=config.github.host)` at `__main__.py:902-909` passes no `allowed_token_path_prefixes`, so the scan token is attached to any same-host URL. The confused-deputy guard (CWE-441) is deliberately omitted for the operator-designated target — documented at `clone.py:74-78` — while verify-mode additional-repo clones pass restricted prefixes (`verify_resolve.py:130-160`) precisely because those URLs are attacker-influenceable. Downstream (GitHub) receives the service credential, which itself carries the authorization (installation-token scopes / PAT scopes enforced server-side on every request); the token is never disclosed to the requester. Cloning the requested URL with the scan token is the core designed function per the threat-model baseline. No separate candidate.
- **CROSS-CLASS (INJ)**: `repo_url` is interpolated unescaped into the LLM kickoff prompt — `agent/runner.py:171` (`f"/vulnhunt {clone_path}…"` uses the clone path; repo URL at `runner.py:211` `- Repository URL: {resolved_repo_url}`) → `client.query(prompt)` at `agent/runner.py:1016`. A URL is attacker-influenced per threat model; newline/CRLF content in it lands in the prompt unescaped (prompt-injection surface). Suspected class: INJ (LLM prompt injection). For the INJ agent.
- **CROSS-CLASS (LOG)**: `repo_url` flows into log lines and error strings throughout (`clone.py:90,128,136`, `__main__.py` stage prints). `_url.redact` masks embedded credentials — LOG agent to verify coverage.

### #3 — `--config` path; #21 — `VULNHUNT_AGENT_CONFIG`
- **SAFE**: local operator selects which operator-authored TOML to load (`config.py:332-355`); missing file raises `FileNotFoundError` (fail closed, `__main__.py:1302-1307` → exit 64). No authorization, identity, or security-signal sink reachable from the path value itself. Path only gates which config-trust source (#24/#22) is read.

### #4 — `--model`
- **SAFE**: local operator override consumed as `model_override` → `model` (`runner.py:551`) → SDK `model` option (`runner.py:695`), prompt model tag (`runner.py:166`), autocompact heuristic (`build_settings.py:35-44`). Model choice is a documented feature knob; no authz/identity sink. (Model allow-list policy itself is config-side, not attacker-reachable per threat model.)

### #5 — `--clone-dir`
- **SAFE** (NAV): local operator path override (`__main__.py:901` `clone_base = args.clone_dir or config.scan.clone_base_dir`) → filesystem location only. Note: it defines the *shared* clone namespace across runs, which is what makes VULN-001's collision reachable; the flag itself is operator-trust.

### #6 — `--re-clone`
- **SAFE** (NAV): boolean, default False. Absent-input analysis: absent `--re-clone` → existing directory reused (`clone.py:84-86`) — this is the fail-open freshness gate that enables VULN-001; recorded there rather than as a separate CVB because the security property violated (clone content matches requested repo) is the subject of VULN-001, whose fix (origin verification) closes it regardless of flag state.

### #7 — `--scan-id`
- **SAFE** (NAV): embedded in OTEL resource attributes only (`build_settings.py:196` `resource_attributes = f"{resource_attributes},scan.id={scan_id}"`); no authz/identity/security-signal sink in class group. Local operator input.
- **CROSS-CLASS (LOG)**: `scan_id` is unvalidated and appended to the comma-separated `OTEL_RESOURCE_ATTRIBUTES` env (`build_settings.py:191-213`) — a comma/`=`-bearing value injects or overrides telemetry resource attributes exported to the OTLP collector. Local-trust caveat applies (operator CLI), but the LOG agent should evaluate. Sink: `agent/build_settings.py:196`.

### #13 — `--read-only / --no-read-only`
- **SAFE**: security-relevant toggle verified fail-closed. Absent → `effective_read_only = True` (`__main__.py:846`); read-only suffix appended to prompt (`runner.py:92-95, 168-169`). Pairing with `--enable-bash` enforced twice: parser level (`__main__.py:1251-1265`) and belt-and-suspenders in `_run_scan_flow` (`__main__.py:846-858`). No bypass path found for absent values.

### #14 — `--enable-bash`
- **SAFE**: default False; `Bash` stripped from the config allow-list *unconditionally in code* (`runner.py:644` `effective_tools = [t for t in config.scan.allowed_tools if t != "Bash"]`) and re-added only when the CLI flag is passed (`runner.py:645-646`). There is genuinely no TOML/env knob (grep of `config.py` confirms no `enable_bash` key). Absent-input: absent flag → Bash removed → fail closed. The documented CLI-only guarantee is real.

### #18 — `-v`, `--log-level`
- **SAFE**: verbosity/level only (`__main__.py:771-779` force `per_turn_usage`/`retries`; `_configure_logging` at `376-387`). No security decision keyed on verbosity.

### #20 — `--repo-property NAME=VALUE`
- **DESIGN-INTENT**: repeatable operator CLI metadata stamped onto emitted findings records (`__main__.py:704-752` → `repo_props.resolve` → `audit_extract.build_finding_events(..., repo_properties=…)`). Names/values are operator-authored local input; parse fails closed on malformed pairs (exit 64). Adjacent flow examined: GitHub-custom-property-sourced values (`repo_properties.py:83-235`) are writable by the scanned repo's owner and land in the same findings fields, but field names are constrained by the operator's `github_property_map`, the feature is explicitly opt-in, and no in-codebase consumer makes an authorization decision on these values (they are emitted only). Mechanism-without-outcome for a spoofing claim in this codebase; if the downstream ingest treats such fields as trusted, that is a consumer-side concern outside the audited flow. Not a candidate.

### #22 — `VULNHUNT_<SECTION>_<KEY>` env overrides
- **DESIGN-INTENT** (config-trust): env-over-env-TOML precedence is the documented deployment model (`config.py:358-409`). Security-relevant knobs are env-overridable by design: `sandbox.enabled`, `sandbox.fail_if_unavailable`, `sandbox.allow_unsandboxed_commands` (`config.py:504-522` → `build_settings.py:99-112`), `tls.ssl_cert_path` (`config.py:498-502` → `auth.py:53-58`), `scan.permission_mode` (`config.py:575-577` → `runner.py:691`, unvalidated string), `scan.allowed_tools`. Per the partition threat model, env/config compromise is outside the attacker's control ("Attacker does NOT control: … model allow-list/tool policy (config-file compromise excepted — that is config trust)") and Phase 1 already classified host/URL config values as config-trust. Observations recorded for the report (not candidates under the stated trust model):
  1. The code-level Bash strip (`runner.py:644`) survives env overrides — the one control the design promises to keep out of config is actually enforced in code. Verified.
  2. `scan.permission_mode` is not validated against an allow-list (`config.py:575-577`), so a config/env value such as `bypassPermissions` reaches the SDK verbatim (`runner.py:691`). The "--enable-bash is CLI-only so a stray TOML can't re-enable execution" rationale (`__main__.py:237-247`) does not extend to this knob.
  3. `sandbox.enabled=false` (env or TOML) disables the filesystem/network sandbox that the partition identifies as the enforcement layer for #36 prompt injection — config-trust caveat.

### #23 — `ANTHROPIC_API_KEY`
- **SAFE**: credential fallback only (`config.py:444-446` `api_key = … or os.environ.get("ANTHROPIC_API_KEY", "")`), consumed as the Anthropic bearer (`build_settings.py:181`). Threat model explicitly lists it as not attacker-controlled. No NAV sink.

### #24 — TOML config file
- **DESIGN-INTENT** (config-trust): operator-authored source of tokens, endpoints, hosts, and policy (`config.py:412-902`). Request Body Gate executed: this is the only body-like deserialization in scope; it is operator-authored local TOML with no remote attacker per the threat model, so CWE-915 cross-endpoint field analysis has no lower-trust endpoint to compare against — gate N/A. Notable validation present: `auth_mode` enum (`config.py:437-441`), required-value non-empty checks (`config.py:404-409`), publish-token compatibility check enforcing destination host == `github.host` (`publish.py:188-211`). Phase-1-noted gap stands: no schema on host/URL values (`github.host`, `oauth.token_endpoint`, `anthropic.bedrock_base_url`) — config-trust SSRF surface, already dispositioned at Phase 1; not re-emitted here.

### #36 — 2nd-order: cloned repo content → LLM prompt → tool execution → results files
- **CROSS-CLASS (INJ)**: scanned-repo content (arbitrary repo authors) enters the SDK session via the model's Read/Grep tools and can steer tool calls (Write/Edit within the clone; Bash only with `--enable-bash`; sandbox fs/network policy from config). Sinks: LLM-driven file writes inside the clone → results files → `publish_results` push (`__main__.py:940`) and issue bodies posted to the target repo (`__main__.py:1056`, `issues.py:960-961`). Suspected class: INJ (prompt injection / content integrity). One NAV-relevant nuance for the INJ agent and Phase 2b: when `issues.target_repo` or `--issues-target-repo` points at a repo other than the scanned repo, attacker-influenced finding text is posted under the operator's scan-token identity to that repo (confused-deputy shape); Gate 0 covers the intended function (file findings as issues), so this is recorded as context for the INJ finding, not a separate NAV candidate.

---

## Mandatory Post-Trace Audits

### Absent-input analysis (conditional validation bypass)
Checked every security-critical block gated on input presence. All fail **closed** except where noted:
- `read_only` absent → True (`__main__.py:846`); `enable_bash` absent → Bash stripped (`runner.py:644`). Fail closed.
- `--enable-bash`/`--no-read-only` pairing enforced at parser (`__main__.py:1251-1265`) and flow level (`__main__.py:846-858`). No omit-one-bypasses-other path (mutual requirement).
- `_validate_modes` token presence checks (`__main__.py:483-497`): `issues` without `scan_token`, `publish` without `reports_token`, `--no-scan+--issues` without `reports_token`/`destination_repo` all raise. Early return when `broker_token_dir` set is documented design (tokens come from broker files; missing file raises after one retry — `token_client.py:96-102`, fail closed).
- `_preflight_standalone_tokens` skipped in broker mode (`__main__.py:808-811`): preflight is an early-failure smoke test, not an authorization gate — GitHub enforces the token on every subsequent request — and the broker's initial mint is the documented proof. Not a CVB. Preflight accepting 404 / PAT-marker-403 / 5xx as "ok" (`__main__.py:583-590`) only weakens the early warning, not any enforcement; the marker check (`__main__.py:599-606`) is a response-body heuristic against the configured host (config-trust caveat noted under #22/#24).
- `inject_token` with empty token → no rewrite (`_url.py:104-105`). Fail closed.
- `resolve_verify` with absent `ssl_cert_path` → system trust (`auth.py:53-58`). Fail closed.
- Boolean-gate trap check on `if auth_token:` (`runner.py:541-549`): logging-only; the value flows to `build_claude_settings` unconditionally. No hidden store.
- Clone reuse on absent `--re-clone` (`clone.py:83-86`) is the one fail-open freshness gate → captured as VULN-001 (with `PriorResultsError` as the partial compensating control that itself fails closed).
- No CVB candidates recorded.

### Authentication branch enumeration
Single auth mechanism per outbound dependency (no multi-auth endpoints): Anthropic (3 modes selected by validated config enum, `config.py:432-441`), GitHub (scan/reports role tokens + optional broker mode). The three Anthropic modes produce equivalent-trust credentials from operator config; no weaker-credential branch exists.

### Request Body Gate (CWE-915)
Executed: no HTTP request bodies exist anywhere (no listeners; CLI + TOML only). The TOML config (#24) is operator-authored. Gate N/A — no mass-assignment surface found. See #24 and #36 notes.

### Resource ID Gate (CWE-639)
Executed for every ID-shaped input: `repo_url` (#1) → clone target (VULN-001 candidate; token-attachment aspect DESIGN-INTENT with GitHub-side scope enforcement), issues target fallback (`__main__.py:1052-1054`, DESIGN-INTENT — issues are filed on the repo that was scanned, enforced by token scopes server-side), `--clone-dir`/`--scratch-dir` (filesystem, operator), `--scan-id` (telemetry tag). Downstream-authorization check: GitHub calls carry the role service token whose server-side scopes ARE the authorization; publish additionally self-checks host compatibility (`publish.py:188-211`).

### Authorization helper coverage audit
No HTTP routes/controllers exist (CLI stages only), so handler-vs-sibling auth coverage is N/A. Role-token usage verified per stage: clone/properties-fetch/issues use the `scan` role; publish/prior-report-download use the `reports` role (`__main__.py:907, 561`, `repo_properties.py:118`, `publish.py:72, 88, 207, 255`); Anthropic LLM calls use the Anthropic token manager. No stage was found using the wrong role or skipping its credential check.

### CSRF
No inbound HTTP surface at all — CSRF class has no sinks in this partition. All HTTP is outbound (httpx to GitHub/token endpoint/OTLP). Class closed with zero findings.
