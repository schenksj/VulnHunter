# SG-3 LOG (Logic/Crypto) Trace Results

Class group: race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow.
Inputs assigned: #10-12, 19, 20, 24, 31-34, 37. Repo root `/Users/schenksj/tmp/x/vulnhunter`; agent paths under `vulnhunter-agent/agent/`.

## Disposition Summary

| Input | Disposition | Detail |
|---|---|---|
| 10 | NO-MATCH | Boolean stage toggle; no LOG sink |
| 11 | NO-MATCH | Local-trust target repo selector; credential scope verified sound |
| 12 | NO-MATCH | Boolean toggle; no LOG sink |
| 19 | SAFE | Audit writer sinks reviewed: perms, redaction, no race |
| 20 | SAFE | Operator-controlled keys only; remote values cannot choose record keys |
| 24 | SAFE | tomllib safe parse; TLS fails closed; no weak crypto; resource caps fail loud |
| 31 | SAFE | CWE-400 bounds present on both pagination paths |
| 32 | CANDIDATE (VULN-001) + SAFE sub-flows + CROSS-CLASS(INJ) | vulnfix-key marker forgery |
| 33 | NO-MATCH | Informational metadata strings only; no LOG sink |
| 34 | SAFE | Response not attacker-controlled (TLS + operator-configured host); preflight advisory |
| 37 | SAFE + CROSS-CLASS(INJ) | No int-overflow/deser sinks; unsanitized VULN_ID flagged to INJ |

---

## Candidates

### [VULN-001] Forgeable `vulnfix-key` marker allows persistent suppression of vulnerability re-reporting
- **Input**: #32 (open-issue bodies/titles/labels — dedup pool) with #37 as second-order key-input influence
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-840 (Business Logic Errors)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/issues_dedup.py:103-115` (`_key_pass`), marker regex at `issues_dedup.py:40`
- **Gate 0 (intended behavior?)**: Partially — dedup against open issues is the designed feature, and the partition notes assert "collision resistance comes from SHA-256 key". But collision resistance was never the right property: the marker is *bearer data in a remote-writable store* and is never authenticated. Trusting an unauthenticated marker is not the designed intent; the design intent (idempotent re-posting of *unresolved* findings) is precisely what forgery defeats.
- **Gate 1 (reachable?)**: Yes. `_key_pass` is called only from `dedup()` (`issues_dedup.py:356`), called from `post_issues()` (`issues.py:920`), called from the production scan flow at `__main__.py:1056` whenever the issues stage is enabled (default on). 1 production call chain; test callers excluded.
- **Gate 2a (attacker-controlled?)**: Yes. The dedup pool is every open issue on the target repo carrying `dedup_label` (default `vulnhunter`), fetched at `issues_fetch.py:55-129`. Per the partition threat model, attacker profile (b) is "anyone who can write issues/labels on the target repo" — i.e., the malicious scanned-repo owner or a collaborator. Issue bodies are fully attacker-authored text with no author validation anywhere in `_key_pass`.
- **Gate 2b (sanitization?)**: None for authenticity. `_KEY_RE` only checks the marker is well-formed hex; there is no check that the carrying issue was created by the agent, no author allow-list, no cross-check of the marker against a local computation. (Contrast: the *semantic* pass validates model output against `chunk_numbers` at `issues_dedup.py:326-333`; the key pass has no analogous trust anchor.)
- **Gate 3 (new capability?)**: Yes. Baseline: when a posted finding issue is closed (e.g. "fixed"), it leaves the open-issue pool, so a later scan that re-detects the same (or regressed) vulnerability re-posts it — the "one open issue per unresolved finding" invariant self-restores. With forgery: the attacker copies the `<!-- vulnfix-key: <hash> -->` footer marker from any previously-posted finding issue (the marker is rendered verbatim into the public issue footer, `issues_render.py:158` / template footer) into a decoy open issue carrying the dedup label. The decoy then matches the key forever, so every subsequent scan records `Skipped ... via key` (`issues.py:943-957`) and never re-posts — permanent, silent suppression of re-reporting with no per-scan attacker action. This is strictly stronger than the baseline capability of closing issues (which only suppresses until the next scan). Per the LOG class "Do NOT eliminate" rule, violating the count/idempotency invariant is a new capability even for self-owned resources. Capability boundary: keys cannot be pre-computed for never-reported vulns (SHA-256 preimage over `location|cwe|root_cause`, `issues_extract.py:115-121`), so suppression applies only to previously-reported findings; the 64-bit truncation additionally allows a theoretical ~2^32 birthday collision via second-order control of `root_cause` (#37), but LLM-nondeterministic text makes that impractical next to the trivial marker-copy channel.
- **Entry Point**: `python -m agent --mode=scan` with issues stage enabled; remote precondition is issue+label write access on the target repo.
- **Data Flow**: attacker-created open issue body (target repo, labeled `vulnhunter`) → `issues_fetch.fetch_open_issues_with_label` (`issues_fetch.py:107-117`, `_coerce` at :170-183) → `issues_dedup.dedup` → `_key_pass` scans `_KEY_RE.findall(issue.body)` (`issues_dedup.py:108-110`) → `by_key[k].append(issue.number)` → finding skipped when `f.vulnfix_key in by_key` (`issues_dedup.py:113-114`) → `post_issues` skip branch (`issues.py:943-957`) → no issue POSTed for that finding on every future scan.
- **Root Cause**: The dedup entity key is treated as an authentic idempotency token, but it is unauthenticated content in attacker-writable issue bodies. Anyone who can read one posted issue and write one labeled issue can register any already-published key.
- **Exploitability**: Practical and cheap (two GitHub API writes per suppressed finding), but bounded: requires issue+label write on the target repo; the published report and the audit findings stream still record the finding (`__main__.py:1037-1048` emits finding events regardless of dedup), and the run summary exposes `Skipped: VULN-NNN→#decoy (via key)` with the decoy's issue number, so an operator auditing skips would see a decoy they did not create. Impact limited to GitHub-notification integrity.

---

## Per-Input Dispositions

### #10 — CLI flag `--issues/--no-issues` (`agent/__main__.py:181/189`)
**NO-MATCH.** Boolean stage toggle resolved in `_resolve_modes` (`__main__.py:447-451`); only consumers are stage gating and `_validate_modes`. Reaches no crypto, race, cache, credential, allocation, or parsing sink in the LOG group. Absent-input check: omission falls back to `config.issues.enabled` (default `true`, `config.py:652`) — fails toward running the stage, not toward skipping a security check.

### #11 — CLI flag `--issues-target-repo` (`agent/__main__.py:196`)
**NO-MATCH.** Local full-trust operator input (threat model: attacker does not control operator identity). Credential-scope review performed since it steers where the `scan`-role token operates: `target_repo_url` → `parse_owner_repo` (`__main__.py:1052-1054` → `issues.py:932`) → all issues-stage calls use `BrokerTokenAuth("scan", config)`. Scope is sound: every operation the flag steers (label ensure, issue POST/comment/close, dedup fetch, clean-scan receipt) is target-repo-scoped and matches the documented dual-identity design (`config.py:122-143`); the `reports` token is never used on this path, and GitHub enforces the token's actual repo permissions server-side on each call (non-201/200 raises, `issues.py:338-358`). Gate 0/2a: operator choosing the posting target is the designed feature.

### #12 — CLI flag `--notify-clean-scan` (`agent/__main__.py:202/211`)
**NO-MATCH.** Boolean applied via `_apply_issues_overrides` (`__main__.py:695-701`) to `config.issues.notify_clean_scan`, gating only the zero-findings receipt path. No LOG sink. Absent-input: defaults to config `true` (`config.py:723-731`) — more notification, not less.

### #19 — CLI flags `--audit/--no-audit`, `--audit-events-path`, `--audit-findings-path`, `--audit-stdout`, `--app-id`, `--audit-actor` (`agent/__main__.py:302-353`)
**SAFE** (reaches LOG-group sinks — audit JSONL writes — with effective controls):
- **No CWE-532 sensitive-data leak**: every string in every record passes `_url.redact` (basic-auth, bearer headers, query tokens, raw `ghp_`/`sk-ant-` prefixes — `audit.py:356-369`, `_url.py:28-48`); free-text fields truncated at 1000 chars (`audit.py:708-715`); attacker-shaped ids coerced by `_VULN_ID_RE` (`audit.py:149-155, 682-699`).
- **No race on the audit stream**: `AuditWriter` is single-event-loop, emits are synchronous (no `await` inside `_emit`), and `ULIDGenerator` monotonicity is documented single-threaded (`audit.py:54-65`). Appends use `O_APPEND` (`audit.py:339`).
- **File permissions fail closed**: 0o600 file / 0o700 dir regardless of umask (`audit.py:327-347`).
- `--app-id` / `--audit-actor` are local-trust strings stamped as record fields; JSON-serialized.
- Absent-input: audit defaults to `enabled=true` (`config.py:839`); write errors log-and-continue unless `strict` — a documented availability-over-strictness tradeoff, not a validation bypass.

### #20 — CLI flag `--repo-property NAME=VALUE` (`agent/__main__.py:363`)
**SAFE.** Parsed in `_cli_repo_properties` (`__main__.py:704-724` — `=` required, NAME non-empty) → merged in `repo_properties.resolve` (`repo_properties.py:61-80`) → stamped via `build_finding_event` (`audit.py:792-794`, `record[key] = value`). Record keys come only from CLI (operator) or config `github_property_map` values (operator) — remote GitHub property *values* can never choose record keys, so no key-injection/record-clobbering from remote content. Prototype pollution: N/A (Python; no recursive merge — flat dict overlay only). Design note (operator-gated, not a finding): an operator who maps a property to a reserved field name (`id`, `status`, `severity`) lets a remote value overwrite that audit field at `audit.py:792-794`; keys are static trusted config.

### #24 — TOML config `raw` → AgentConfig (`agent/config.py:412-530`)
**SAFE.** Config is local full-trust (threat model attacker does not control it). LOG-group checks performed:
- **Deserialization**: `tomllib.load` (`config.py:422`) — safe parser, no object reconstruction. No pickle/yaml.load anywhere in the agent package (grep verified).
- **CWE-295 TLS**: `resolve_verify` (`auth.py:53-58`) returns the CA-bundle path or `True` — it can never return `False`; every httpx client in scope passes `verify=resolve_verify(...)` (`issues.py:298, 654, 698, 938`; `issues_fetch.py:85`; `repo_properties.py:138`; `__main__.py:576`). No `verify=False` / insecure-flag path exists (grep verified).
- **Crypto**: no hardcoded secrets (tokens sourced from env/TOML by design with documented env precedence); no MD5/SHA1/DES/RC4; RNG uses `secrets` (`issues_dedup.py:147`, `audit.py:80`). SHA-256 key truncation to 64 bits is an idempotency convention, not a security boundary (see VULN-001 note).
- **Resource caps fail loud**: `max_open_issues` (default 1000) raises when hit (`issues_fetch.py:112-117`); `token_budget_fraction`/`model_context_tokens` misconfiguration degrades to a non-empty chunk floor then a model-side token-limit error (`issues_dedup.py:196-208`) — fail-closed, not unbounded.
- **Credential scope**: dual-role token design enforced via `get_github_token(role)`; broker mode has explicitly no in-agent cache with per-request re-resolution (`token_client.py:55-93`) — no stale-credential/revocation-window issue.
- **Integer handling**: config ints (timeouts, caps) are plain values; Python arbitrary-precision ints mean no CWE-190 allocation-overflow sinks; slicing bounds (`[:200]`, `[:300]`, `[:4000]`) are constants.

### #31 — API response header `Link: rel="next"` pagination URLs (`agent/_github_verify.py:311-329,384-395`; `issues_fetch.py:99`)
**SAFE** (CWE-400 resource-exhaustion review):
- **Verify path** (`_github_verify.py`): comment pagination stops at `max_pages` (default 20) or 5 MB cumulative body budget (`_github_verify.py:38-42`, enforced at `:313-328`); event pagination stops at `max_pages` (`:372-379`); both overridable from `config.verify` (`config.py:284-290`). Attacker comment/event volume cannot drive unbounded work — explicit, cited bounds.
- **Issues-dedup path** (`issues_fetch.py`): the Link header is never parsed; pagination is a local page counter (`issues_fetch.py:91-120`), the pool is capped at `max_open_issues` with a hard error (`:112-117`), and PR-only pages don't accumulate. Worst-case in-memory pool is `max_open_issues ×` GitHub's 64 KB body cap ≈ 64 MB — bounded, config-tunable, and the cap's failure mode is fail-closed.
- Cross-class note below re: the followed URL itself.

### #32 — API response: open-issue bodies/titles/labels (dedup pool) (`agent/issues_fetch.py:100-117,170-183`)
Mixed disposition:
- **CANDIDATE VULN-001** (above): forgeable vulnfix-key marker → persistent suppression of vulnerability re-reporting.
- **SAFE — ReDoS**: `_KEY_RE = <!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->` (`issues_dedup.py:40`) has no nested/overlapping quantifiers — linear-time on attacker-supplied bodies. All other scope-file regexes (`issues_extract.py:66-69`, `issues_render.py:57, 174`, `audit_extract.py:35`) are similarly linear; the fence regex in `_llm.py:218` fails after at most one full scan (a second ``` run would complete a match), so O(n).
- **SAFE — LLM resource bounds**: bodies truncated to 4000 chars before the prompt (`issues_dedup.py:54, 133`); chunks sized to `token_budget_fraction × model_context_tokens` minus boilerplate with a 1000-token floor (`issues_dedup.py:48, 165-223`); model output issue-numbers allow-listed to chunk-present numbers with bool filtering (`issues_dedup.py:315-333`).
- **SAFE — race conditions**: the dedup TOCTOU (fetch pool → decide → POST, `issues.py:914-927`) requires two operator-launched overlapping scans; the remote attacker cannot trigger scan timing (Gate 2a fails), the outcome is duplicate GitHub issues (cosmetic, visible, and the sibling label-create race *is* handled at `issues.py:262-277`). The clean-scan open-issue lookup→POST race self-heals by design (append-to-lowest path, `issues.py:700-767`).
- **DESIGN-INTENT — prompt injection (documented residual)**: issue bodies flow into the dedup LLM prompt wrapped in a per-call `secrets.token_hex(8)` nonce envelope with system-prompt data-only instructions (`issues_dedup.py:88-96, 137-162`); residual semantic steering is bounded to chunk-present issue numbers by the output allow-list. This is the in-code-documented VULN-009/CWE-1427 residual — not re-reported as a new candidate.
- **CROSS-CLASS (INJ)**: input #32 → `issues_dedup.py:150-162` `_build_user_msg` LLM prompt — suspected class INJ (prompt injection), documented residual as above.

### #33 — API response: repo custom-properties values + `properties_url` (`agent/repo_properties.py:143,213-219`)
**NO-MATCH.** Values are coerced to strings (`_stringify`, `repo_properties.py:223-235`), keyed only by operator-configured field names (`_coerce_from_payload`, `:195-220`), and land as informational metadata on findings JSONL records. No use as cache keys, credentials, allocation sizes, loop bounds, or crypto material; no collection-typed request body (this is a response, and fetch is bounded to a single unpaginated GET with timeout at `:136-143`). Failure modes downgrade to blank (`:153-192`). The operator-key overwrite note is recorded under #20. No LOG-group sink reached.

### #34 — API response: preflight response body/headers, PAT-vs-App classification (`agent/__main__.py:577-606`)
**SAFE.** The classification gate — `if resp.status_code in (401, 403) and not _is_pat_on_app_endpoint(resp)` (`__main__.py:583`) — branches on remote body content, but Gate 2a fails: the body comes from `GET {api}/installation/repositories` over TLS (`verify=resolve_verify(...)` — never `False`) against `api_base(config.github.host)`, an operator-configured trusted host. Only GitHub/GHE itself (or the trusted OAuth/token infrastructure) can produce that body; the threat-model attacker (issue/label writers on target repos) cannot influence it. `_is_pat_on_app_endpoint` (`:602-606`) requires a specific GitHub-authored marker string; absent marker on 401/403 → `PreflightError` (fail closed for genuine bad-credential/SSO/scope failures, per the documented acceptable-response matrix at `:533-553`).
Hardening note (not a candidate — Gate 3 code smell): any status outside {401, 403} — e.g. a 500 — logs "preflight ok" and proceeds (`:585-590`), because the check only guards the 401/403 arm. The preflight is advisory: every subsequent real API call re-authenticates server-side and raises on non-success (`issues.py:338-358`, `issues_fetch.py:164-167`, `_github_verify.py` retry paths), so a bypassed preflight grants no capability — mechanism without outcome.
CWE-532 posture: `_format_preflight_failure` (`:620-649`) embeds only a 4+4-char token fingerprint (documented "Never logs the token itself"), response body truncated to 500 chars, and diagnostic headers — deliberate bounded operator diagnostics.
Cross-class note below (response body into log/error output).

### #37 — Results files: findings JSON — ids, titles, severity, paths, exploit text (`agent/issues_extract.py:273-285, 151-177`)
**SAFE** for the LOG group (with one CROSS-CLASS flag):
- **No insecure deserialization**: LLM output is `json.loads` → plain dicts with field-by-field `str().strip()` coercion (`_coerce_finding`, `issues_extract.py:149-179`) — no object reconstruction, no eval.
- **No integer-overflow sinks (CWE-190)**: Python arbitrary-precision ints; `_canonical_vuln_id`'s `int(raw_number)` (`:131`) over regex-captured digits bounded by filename length; LLM-emitted issue numbers validated by `isinstance(int)` + chunk membership (`issues_dedup.py:326-332`); `int(raw["number"])` is GitHub-supplied; `duration` clamped `max(0, ...)` (`issues.py:496`).
- **Resource exhaustion**: findings count is bounded by the scan-produced README (itself LLM-context-bounded); a malformed/oversized result fails loudly through the model-fallback chain to `LLMError` (`issues_extract.py:208-277`) — fail closed.
- **Crypto**: `_compute_vulnfix_key` (`:115-121`) uses SHA-256 (not weak); the 64-bit truncation's collision implications are folded into VULN-001 (impractical ~2^32 birthday path through nondeterministic LLM text; marker-copy is the practical channel).
- **PoC/exploit-test paths** come from filesystem enumeration, not the LLM (`:134-146`), and are relativized on emit (`audit_extract.py:147-159`).
- **CROSS-CLASS (INJ)**: input #37 → `issues_render.py:159` (`"VULN_ID": f.id` rendered **unsanitized** into the issue body footer, per the deliberate not-sanitized comment at `issues_render.py:153-161`) — a 2nd-order attacker-influenced finding id (e.g. containing `-->` or HTML) can break out of the `<!-- vulnhunt-finding-id: ... -->` comment and inject markup into the posted GitHub issue body (CWE-79). Suspected class: INJ. Also `render_title` (`issues_render.py:92-95`) interpolates `f.title`/`f.cwe` raw into the issue title (plain-text context on GitHub — lower risk).

---

## Cross-Class Flags (for routing)

| Input | Sink | Suspected class |
|---|---|---|
| #32 | `vulnhunter-agent/agent/issues_dedup.py:150-162` — attacker-controlled issue bodies into LLM dedup prompt | INJ (prompt injection; documented residual VULN-009, nonce envelope + output allow-list in place) |
| #37 | `vulnhunter-agent/agent/issues_render.py:159` + issue-body template — unsanitized `{VULN_ID}` in posted issue body footer | INJ (CWE-79 markup/comment breakout) |
| #31 | `vulnhunter-agent/agent/_github_verify.py:329,380` — `Link: rel="next"` URL followed by the authed client with no host/scheme validation | NAV (SSRF/token-egress if the header source were attacker-controlled; header is GitHub-generated over TLS — bounded, noted for NAV group) |
| #34 | `vulnhunter-agent/agent/__main__.py:631-649` — remote response body/headers interpolated into PreflightError/log output | INJ (log forging; source not attacker-controlled per Gate 2a) |

## Absent-Input / Fail-Direction Analysis (mandatory pass)

- **#34 preflight**: marker absent from 401/403 body → `PreflightError` (fail **closed**). Non-401/403 statuses (e.g. 500) → proceed (fail **open**, advisory-only check; every real API call re-authenticates — see #34).
- **#19 audit**: flags absent → config defaults, `audit.enabled=true` (`config.py:839`) — fails toward *more* auditing.
- **#10/#12**: absent → stages default **on** (config defaults true) — fails toward running the notification paths.
- **#32**: empty dedup pool → no matches → all findings posted (fail **safe**).
- **#37**: missing/malformed `findings` list → `LLMError` (`issues_extract.py:273-277`) → issues stage errors (exit 4 path, `__main__.py:1069-1073`) — fail **closed**.
- **#33**: property map absent or fetch failure → blank fields dropped from records (`repo_properties.py:102-192`) — no fail-open trust in remote values.

## Authentication Branch Enumeration (mandatory pass)

Preflight (`__main__.py:554-590`) enumerates: 200 = installation token accepted; 404 = PAT-on-App-endpoint (auth layer exercised); 403-with-PAT-marker = credential accepted, endpoint refused for token type; other 401/403 = hard failure with diagnostics. Each branch still yields the same downstream identity (the role token, applied per-request via `BrokerTokenAuth`, `token_client.py:90-93`) — no branch mints identity from an unverified parameter. Standalone vs broker split (`__main__.py:808-811`): broker mode skips preflight because the broker's initial mint proves the App credentials (documented at `:803-807`); standalone mode preflights each required role. No query-param-auth, unauthenticated, or weaker-credential branch exists in this partition. Token scope per role is enforced at every call site via `get_github_token(role)` — no cross-role token use found in the issues/audit/repo-properties stage.

## Positive-Security Observations (controls verified, cited)

- TLS verification cannot be disabled (`auth.py:53-58`); no `verify=False` anywhere (grep).
- No weak crypto or insecure RNG (`secrets` at `issues_dedup.py:147`, `audit.py:80`); no hardcoded secrets in scope.
- CWE-532 posture: `_url.redact` 4-pass redaction over all audit strings (`audit.py:356-369`); token fingerprints only (4+4 chars) in preflight errors.
- CWE-400 posture: verify-path pagination/byte budgets (`_github_verify.py:38-42`); dedup pool cap (`issues_fetch.py:112-117`); issue-body truncation + token-budget chunking (`issues_dedup.py:48-54, 133, 165-223`); audit free-text truncation (`audit.py:708-715`).
- Race handling: label-create race explicitly handled (`issues.py:262-277`); broker token-file rename window absorbed by retry (`token_client.py:96-102`); OAuth refresh is synchronous on a single loop — no check-then-act interleaving (`auth.py:105-148`).
- Audit file permissions 0o600/0o700 regardless of umask (`audit.py:327-347`).
