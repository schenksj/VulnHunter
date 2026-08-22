# SG-1 — NAV class trace results

**Partition:** SG-1 (agent scan flow, EP-1 `agent --mode=scan <repo-url>`)
**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution
**Repo:** `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a` — READ-ONLY static trace.

---

## Threat-model note (applies to every disposition below)

Per `_common.md`, EP-1 is a **local CLI process**; there is no network listener, no
session, no cookie, no HTTP request body. The classical NAV surface (CSRF tokens, route
guards, session binding, request-body DTO mass assignment) is structurally absent, so the
"Missing Auth Assessment (all-NONE)" and "Authorization Helper Coverage" audits below
resolve to *not-a-finding* on structural grounds, not on assumption.

What **does** exist in this partition, and where the real NAV-class findings are, is the
**trust-signal layer**: the agent makes security-relevant decisions (is this finding a
duplicate? did this token authenticate? which repo gets the operator's token?) from data
that AP-A (repository-content attacker) or AP-B (GitHub issue participant) can influence.
Those are treated as identity/security-signal spoofing under CWE-290 / CWE-807 and are
Gate-0 exempt per `phase2_class_nav.md` §"Gate 0 Exemptions (NAV-specific)".

Critical structural fact used repeatedly below (`__main__.py:1052-1054`):

```python
target_repo_url = (
    args.issues_target_repo or config.issues.target_repo or repo_url
)
```

**By default, issues are posted to — and dedup issues are read from — the scanned repo
itself.** For AP-A (who owns the scanned repo) that means the dedup input pool is fully
attacker-writable, including labels.

---

## CANDIDATES

### [VULN-N01] Dedup suppression via forged `vulnfix-key` marker in an attacker-authored issue

- **Input**: #— (GitHub API response: open-issue bodies fetched at `issues_fetch.py:170-183`;
  reachable by AP-B / AP-A). Second-order flow from input #6/#1 which select the repo read.
- **Class**: CWE-290 (Authentication Bypass by Spoofing) / CWE-807 (Reliance on Untrusted
  Inputs in a Security Decision). NAV: **security signal spoofing**.
- **Severity**: **High** — an attacker silently suppresses security findings about their own
  repository; the operator's run reports `Skipped: N (duplicates: ...)` and posts nothing.
  Matches the "audit trail manipulation (attacker can cover their tracks)" High tier.
- **Location**: `vulnhunter-agent/agent/issues_dedup.py:99-115` (`_extract_keys` / `_key_pass`)
- **Gate 0 (intended behavior?)**: **Not dismissed.** Idempotent dedup is an intended
  feature, but the feature is a *security-relevant suppression decision* made from an
  unauthenticated marker. Shared-file Gate 0 explicitly does not apply "when the designed
  behavior is a security check being conditionally skipped," and the NAV class file makes
  security-signal spoofing Gate-0 exempt.
- **Gate 1 (reachable?)**: Reachable. `issues.py:920` → `issues_dedup.dedup(...)` →
  `issues_dedup.py:356 _key_pass(findings, open_issues)`; `dedup()` is called
  unconditionally on the findings path in `post_issues`. The key pass runs regardless of
  `config.issues.semantic_dedup` (that flag only gates the *second* pass —
  `issues_dedup.py:361`). 1 production call site, no dev-only guard.
- **Gate 2a (attacker-controlled?)**: Yes. `OpenIssue.body` is set verbatim from the GitHub
  API at `issues_fetch.py:180` (`body=str(raw.get("body") or "")`), for every open issue on
  `target_repo_url` carrying `config.issues.dedup_label`. Default `target_repo_url` is the
  **scanned repo** (`__main__.py:1052-1054`), which AP-A owns outright — they can open
  issues and apply any label. AP-B needs triage rights to attach the label, but AP-A does
  not. The agent itself guarantees the label exists (`issues.py:910 _ensure_all_labels` →
  `_ensure_label` creates it).
- **Gate 2b (sanitization?)**: **None.** `_KEY_RE = re.compile(r"<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->")`
  (`issues_dedup.py:40`) is a *format* validator — it constrains the key to hex, not the
  issue's provenance. There is no check that the issue was authored by the agent's own
  bot identity, no signature over the marker, and no cross-check that the referenced issue
  body actually describes the finding. Per shared-file "Sanitizer-sink match check", a
  format regex on a trust-decision sink is not a defense.
- **Gate 3 (new capability?)**: Concrete new outcome — the attacker causes **specific,
  chosen** genuine findings about their repository to never be filed as GitHub issues by
  the operator's scanner, while the run still exits 0 and reports success. Baseline for
  AP-A is "can publish repository content the operator chooses to scan"; that baseline does
  not include suppressing the operator's security reporting pipeline. Not achievable by any
  other cited path.
- **Entry Point**: EP-1, `agent --mode=scan <repo-url>` with `--issues` enabled.
- **Data Flow**:
  1. Attacker opens issue on the target repo with body containing
     `<!-- vulnfix-key: <16-hex> -->`, labelled `config.issues.dedup_label`.
  2. `issues.py:914` → `issues_fetch.fetch_open_issues_with_label(target_repo_url, dedup_label, ...)`
  3. `issues_fetch.py:92-111` GET `/repos/{owner}/{name}/issues?state=open&labels=...`
  4. `issues_fetch.py:180` `body=str(raw.get("body") or "")` → `OpenIssue.body`
  5. `issues_dedup.py:356` `_key_pass(findings, open_issues)`
  6. `issues_dedup.py:100` `_KEY_RE.findall(body)` → `by_key[k].append(issue.number)`
  7. `issues_dedup.py:113` `if f.vulnfix_key and f.vulnfix_key in by_key: matches[f.id] = ...`
  8. `issues.py:928,943-958` → finding lands in `duplicate_map` → `continue`, no issue posted.
- **Root Cause**: The idempotency marker is treated as an authenticated assertion ("this
  vulnerability is already tracked") but is read from world/owner-writable issue bodies with
  no provenance binding to the agent that originally wrote it.
- **Exploitability**: Practical for AP-A with **zero** prerequisites beyond owning the
  scanned repo. The key is `sha256(f"{location}|{cwe}|{root_cause}")[:16]`
  (`issues_extract.py:115-121`) over fields the attacker can predict from their own source —
  and a blanket approach works too: seed one issue per plausible key, or observe keys from a
  prior scan's issues. Note `_key_pass` matches on *any* key present in *any* fetched body,
  so a single issue containing many markers suppresses many findings at once.

---

### [VULN-N02] Unsanitized `VULN_ID` / `RESULTS_DIR_NAME` break out of the HTML-comment trust markers (marker forgery under the operator's identity)

- **Input**: #19 (LLM JSON `parsed["findings"][i]["id"]`, trust **M**, AP-A-steerable);
  secondarily #35 (`results_dir_name`).
- **Class**: CWE-290 (security-signal spoofing) via marker injection; CWE-116 (improper
  output encoding) as the mechanism. Distinct fix from VULN-N01.
- **Severity**: **Medium** (→ High if chained with VULN-N01's consumer: the forged marker is
  read back by a *later* scan's `_key_pass` and suppresses genuine findings; the issue
  carrying it was posted by the agent under the operator's GitHub identity and *does* carry
  the dedup label, so it is guaranteed to be in the next run's dedup pool).
- **Location**: `vulnhunter-agent/agent/issues_render.py:153-160` +
  `vulnhunter-agent/agent/templates/issue_body.md` (last 3 lines)
- **Gate 0 (intended behavior?)**: Not dismissed. The markers are explicitly designed as
  machine-readable trust/correlation signals (module docstring `issues_render.py:8-17`);
  letting the model forge extra ones is not the designed behavior. Also Gate-0 exempt as
  identity/security-signal spoofing.
- **Gate 1 (reachable?)**: Reachable. `issues.py:961 issues_render.render_body(...)` on every
  non-duplicate finding; the template markers are unconditional. 1 production call site.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly but verifiably. `f.id` is
  `str(raw.get("id",""))`.strip() at `issues_extract.py:164` — raw LLM output. The extractor
  prompt at `issues_extract.py:200-206` interpolates the **scanned repo's README** into the
  user message with **no nonce envelope and no delimiter defense** (contrast
  `issues_dedup.py:147-160`, which does use a nonce envelope). AP-A therefore steers `id`
  directly. `results_dir_name` (`ExtractedReport.results_dir_name`,
  `issues_extract.py:293`) is the directory basename, which on the `--no-scan` path comes
  from the publish destination tree (`issues_remote_report.py:140-152`).
- **Gate 2b (sanitization?)**: **None on these fields.** `issues_render.py:136-152` applies
  `_sanitize_for_issue_body` to 11 attacker-influenced fields, then at lines 153-160
  deliberately skips it for `SCAN_DATE`, `REPORT_URL`, `REPORT_ACCESS_MESSAGE`,
  `IDEMPOTENCY_KEY`, `VULN_ID`, `RESULTS_DIR_NAME`, with the comment *"Agent-derived /
  machine-parseable fields — NOT sanitized so the footer markers stay exact."* That premise
  is false for `VULN_ID` and `RESULTS_DIR_NAME`: neither is agent-derived. `_coerce_finding`
  performs **no** format validation on `id` (no `VULN-\d+` regex is enforced — the
  `re.search` at `issues_extract.py:155` is only used for the *file lookup*, and a
  non-matching `id` is still stored verbatim). `IDEMPOTENCY_KEY` is safe (hex digest).
  Note also `render_title` (`issues_render.py:92-95`) uses `f.title` unsanitized, but a
  GitHub issue title is plain text — not a marker sink.
- **Gate 3 (new capability?)**: The attacker gets the operator's bot to publish, in the
  operator's own repo, an issue containing **forged `vulnfix-key` markers of the attacker's
  choosing** — a trusted-provenance artifact they cannot otherwise create. On the next scan
  those keys hit `_key_pass` and suppress real findings. Baseline ("can publish repository
  content") does not include "can emit content under the operator's GitHub identity"
  (explicitly excluded in `_common.md` Gate 3 baseline).
- **Entry Point**: EP-1 with `--issues`.
- **Data Flow**: attacker README (`issues_extract.py:198 readme.read_text()`) → un-enveloped
  prompt (`issues_extract.py:200-206`) → `_llm.call_json_with_fallback` (`:209`) →
  `parsed["findings"][i]["id"]` (`:281-288`) → `_coerce_finding` `id=fid`
  (`issues_extract.py:151,163`) → `render_body` `"VULN_ID": f.id` (`issues_render.py:159`,
  no sanitizer) → `body.replace("{VULN_ID}", value)` (`:164`) → template line
  `<!-- vulnhunt-finding-id: {VULN_ID} -->` → `issues.py:967 _create_issue` → POST
  `/repos/{owner}/{name}/issues` with `labels=config.issues.labels` (includes the dedup
  label) → next run: `issues_fetch` → `issues_dedup._key_pass`.
  Payload shape: `id = "VULN-001 -->\n<!-- vulnfix-key: 0123456789abcdef -->\n<!--x"`.
- **Root Cause**: Fields excluded from output encoding on the rationale that they are
  agent-derived, when two of them originate from LLM output that is itself steered by
  untrusted repository content — and the sink is a delimiter-based trust marker whose
  delimiter (`-->`) the field can contain.
- **Exploitability**: Requires successful prompt injection of the Haiku extractor. The
  extraction prompt has no envelope defense at all, and `id` is a short low-attention field
  the model copies near-verbatim, so this is a realistic single-shot payload. The absence of
  any `VULN-\d+` validation on the stored `id` is the decisive gap.

---

### [VULN-N03] Preflight token validation bypassed by a response-body substring from an env-overridable host

- **Input**: #39 (`resp.text` from the GitHub preflight response) combined with #12
  (`VULNHUNT_GITHUB_HOST` generic env override, `config.py:391`).
- **Class**: CWE-290 (security-signal spoofing) / CWE-807 — an authentication-success
  decision made from unauthenticated response content.
- **Severity**: **Low** — the bypassed check is a preflight smoke test; downstream API calls
  still fail on a genuinely bad token. Impact is loss of the fail-fast guarantee, not direct
  access.
- **Location**: `vulnhunter-agent/agent/__main__.py:583` and `602-606`
- **Gate 0**: Not dismissed — this is a security check being conditionally skipped, so
  generic Gate 0 does not apply; also Gate-0 exempt as security-signal spoofing.
- **Gate 1 (reachable?)**: Reachable — `_preflight_standalone_tokens` is on the EP-1 call
  graph per `sg-1_data.md`; the branch executes on every 401/403 preflight response.
- **Gate 2a (attacker-controlled?)**: Partially. `resp.text` comes from
  `{api}/installation/repositories` where `api = api_base(config.github.host)`
  (`_github.py:24-32`). `config.github.host` is overridable via the generic
  `VULNHUNT_<SECTION>_<KEY>` mechanism at `config.py:391` (input #12, trust E) and by config
  file (#14). Anyone able to set the process environment — or a GHES host operator — can
  return a 403 body containing the marker string.
- **Gate 2b (sanitization?)**: The decision is `_PAT_ON_APP_ENDPOINT_MARKER in resp.text.lower()`
  (`__main__.py:605-606`) — a substring test on an untrusted body, with no status-code,
  header, or cryptographic corroboration. Not a defense.
- **Gate 3 (new capability?)**: The attacker/misconfigurator turns a hard preflight abort
  into a "preflight ok" log line (`__main__.py:585-590`). Concretely: the run proceeds past
  the guard rail that exists specifically to stop it. Weak but non-zero; recorded at Low.
- **Data Flow**: `config.py:391` env override → `config.github.host` → `_github.py:32 api_base`
  → `__main__.py:577 client.get(f"{api}/installation/repositories")` → `resp` →
  `__main__.py:583 _is_pat_on_app_endpoint(resp)` → `__main__.py:605` substring test →
  `PreflightError` **not** raised.
- **Root Cause**: An auth-success/auth-failure discrimination is made from a human-readable
  error string returned by the very endpoint being authenticated against.

---

### [VULN-N04] `repo_properties` merged into audit finding records with no reserved-key guard

- **Input**: #10 (`--repo-property NAME=VALUE`, trust P), #22 (GitHub custom-property
  values, trust A).
- **Class**: CWE-915 (mass assignment / improperly controlled modification of object
  attributes). NAV: **parameter pollution**.
- **Severity**: **Low** (Gate 2a is the limiter — see below).
- **Location**: `vulnhunter-agent/agent/audit.py:792` (`for key, value in (repo_properties or {}).items(): record[key] = value`)
- **Gate 0**: Not dismissed for the *field-level* question — per the NAV class file,
  authorization to use a feature is not authorization to modify all fields it touches, and
  DESIGN-INTENT must not be recorded for a body/field input on caller-role grounds.
- **Gate 1 (reachable?)**: Reachable — 2 production call sites:
  `issues.py:103-129 audit_writer.emit_finding(_audit.build_finding_event(..., repo_properties=props.values))`
  and `audit_extract.py:143` (via `__main__.py:1037-1048 build_finding_events`).
- **Gate 2a (attacker-controlled?)**: **Keys are not.** Request Body Gate step (d) executed:
  the mapper is `_coerce_from_payload` (`repo_properties.py:195-220`), which is an
  **allow-list** — `field_name = property_map.get(prop)`, and `if field_name is None: continue`.
  So the emitted key always comes from `config.repo_properties.github_property_map`
  (operator config); only the *value* comes from GitHub (#22, AP-A-adjacent). CLI keys
  (`__main__.py:704-724 _cli_repo_properties`) are unrestricted but operator-supplied (P).
  `resolve()` (`repo_properties.py:61-80`) unions both key sets with no filter.
- **Gate 2b (sanitization?)**: None. `record[key] = value` at `audit.py:792` runs *after* the
  fixed record is built (`audit.py:784-790`), so a property mapped to `severity`, `status`,
  `id`, `app_id`, `github_issue_url`, `event_id`, or `repo_slug` **silently overwrites the
  authoritative value**. There is no reserved-key set and no nesting under a
  `repo_properties` sub-object (contrast `proposed_fix` / `files`, which are nested).
- **Gate 3 (new capability?)**: Bounded — an operator/CI job definition can rewrite the
  severity or status of its own audit records (audit-integrity), but AP-A cannot choose the
  key. Recorded at Low rather than eliminated, because the field-level authorization gap is
  real and a one-line config change (mapping a GitHub property to `severity`) hands the
  *value* — which AP-A does influence — direct control of an audit field.
- **Root Cause**: Operator-defined metadata is flattened into the same namespace as the
  audit schema's authoritative fields instead of being nested or key-filtered.

---

### [VULN-N05] `inject_token` attaches the operator's GitHub token over cleartext `http://`

- **Input**: #1 (`repo_url` CLI positional, trust P) / `config.publish.destination_repo`.
- **Class**: CWE-319 (cleartext transmission) weakening the CWE-441 confused-deputy guard
  this function exists to provide.
- **Severity**: **Low** — requires the operator (or an env override of `github.host` /
  `destination_repo`, input #12) to specify an `http://` URL.
- **Location**: `vulnhunter-agent/agent/_url.py:108`
- **Gate 0**: Not dismissed — the function's own docstring (`_url.py:88-91`) states *"Only
  rewrites **HTTPS** URLs whose host matches expected_host"*, which the code contradicts;
  a guard that documents a restriction it does not implement is an incomplete sanitizer,
  not a feature.
- **Gate 1 (reachable?)**: Reachable — 5 production call sites: `clone.py:98`, `clone.py:239`,
  `publish.py:253`, `issues_remote_report.py:108`, `issues_remote_report.py:211`.
- **Gate 2a**: `repo_url` is operator-supplied (P); `github.host` and
  `publish.destination_repo` are env/config-overridable (#12, #14, trust E).
- **Gate 2b**: `if parsed.scheme not in ("http", "https"): return repo_url` — `http` is
  explicitly permitted, then `netloc = f"x-access-token:{token}@{parsed.hostname}"`
  (`_url.py:123`) sends the token in a plaintext request. The host-equality, userinfo, and
  path-prefix checks (`_url.py:110-119`) are all correct; only the scheme check is loose.
- **Gate 3**: Token disclosure to any on-path observer. Bounded by requiring an `http://`
  URL to reach the function.
- **Note (verified NOT a finding)**: `_path_is_authorized` (`_url.py:63-77`) is **correctly
  bounded** despite the recon lead's "path-prefix semantics" flag — it requires
  `candidate == prefix or candidate.startswith(prefix + "/")`, so `acme` does **not**
  authorize `acmecorp/evil`. `_normalize_repo_path` strips slashes and `.git` on both sides.
  Host check uses `parsed.hostname.lower()` (not `netloc`), so `github.com@evil.com` and
  `github.com.evil.com` are both rejected. Userinfo pre-emption at `:110-111` prevents
  double-credential smuggling. This guard is sound.

---

## CROSS-CLASS

- **CROSS-CLASS (input #17, `agent/issues_extract.py:200-206`, suspected class: INJ —
  CWE-1427 prompt injection).** The scanned repo's README is interpolated into the extractor
  prompt with **no nonce envelope and no data-delimiter defense**, in direct contrast to
  `issues_dedup.py:147-160` which does use one. NAV-relevant consequence worth flagging to
  the INJ agent: a successful injection that returns `{"findings": []}` drives
  `issues.py:890` → `_post_clean_scan_notice`, causing the agent to post a **"Clean scan —
  no findings detected"** receipt (`issues_render.py:38`) under the operator's identity for
  a repo that is not clean. That is a security-signal spoofing *outcome*, but its root cause
  and fix live in the INJ class. Also the source of VULN-N02's taint.

- **CROSS-CLASS (input #21, `agent/issues_dedup.py:316-336`, suspected class: INJ —
  CWE-1427).** Semantic-dedup LLM output drives finding suppression. Mitigations verified
  present: nonce envelope (`:147-149`), output allow-list `n in chunk_numbers` (`:331`),
  bool-vs-int filter (`:329-330`). Residual semantic steering is acknowledged in-code as
  VULN-009. Not re-reported as NAV; the un-allow-listed `finding_id` (`:319`) only matters
  if it matches a real finding, and the issue-number allow-list bounds the damage.

- **CROSS-CLASS (input #39, `agent/__main__.py:644-645`, suspected class: LOG).**
  `_format_preflight_failure` embeds `resp.text[:500]` and five response headers verbatim
  into a multi-line error message, with **no `redact()` call** — unlike every other
  external-string sink in this partition (`clone.py:128,135`, `publish.py:250`,
  `issues_remote_report.py:73`). Log/message injection.

- **CROSS-CLASS (input #— , `agent/__main__.py:630,652-663`, suspected class: LOG —
  CWE-522).** `_token_fingerprint` emits the first 4 and last 4 characters plus the exact
  length of the GitHub token into a printed error message. Note `_url.redact`'s
  `_RAW_TOKEN_RE` would not mask this (the middle is already elided, so no full token
  matches), and `redact()` is not applied to this string anyway.

- **CROSS-CLASS (input #— , `agent/issues_remote_report.py:247`, suspected class: NAV/INJ
  path traversal, and **out of EP-1 scope**).** `download_named_report` passes an
  issue-marker-derived `results_dir_name` (AP-B controlled, per `_common.md`'s
  `verify_extract.py:117-145` → `verify_resolve.py:249-252` boundary row) into
  `owner_dir.rglob(results_dir_name)`. Constrained by the `p.name == results_dir_name`
  re-check at `:248` and the `len(matches) > 1` abort at `:256`. Reached only from
  `--mode=verify`, which is **not** EP-1 — routing to SG-2/SG-3 rather than claiming it here.

---

## SAFE / NO-MATCH / DESIGN-INTENT (per assigned input)

| # | Disposition | Reason |
|---|---|---|
| 1 | **DESIGN-INTENT** (+ contributes to VULN-N05) | `repo_url` (trust P) selects the repo to clone and, by default, to post issues to (`__main__.py:1052-1054`). Resource ID Gate applied: this is the operator naming their own target from a local CLI — removing it removes the application's only function. `shallow_clone` (`__main__.py:902-909`) omits `allowed_token_path_prefixes` → `None` → no path scoping; verified intentional per `clone.py:73-77` and confirmed by contrast with `verify.py:910-911`, which **does** pass `authorized_token_path_prefixes(...)` for the attacker-influenceable verify path. Not a fail-open gap in EP-1. |
| 3 | SAFE | `--clone-dir` → `Path(...).expanduser().resolve()` then `mkdir` (`clone.py:79-80`); operator-controlled filesystem destination, no NAV-class sink. Any traversal concern is INJ/LOG-class and operator-privileged. |
| 4 | NO-MATCH | `--scan-id` → OTEL span attributes only. No auth, identity, or trust-decision sink in this class group. |
| 5 | SAFE (fails closed) | `--enable-bash` gates the SDK tool allow-list. Absent-input analysis: default `effective_read_only = True` when unset (`__main__.py:846`); `enable_bash` requires an *explicit* `--no-read-only` — `__main__.py:1252` rejects `--enable-bash` unless `read_only is False`, and `:847-852` re-asserts the invariant at the call site. Omitting inputs makes the sandbox *tighter*, never looser. Correct fail-closed design. |
| 6 | DESIGN-INTENT | `--issues-target-repo` (trust P) selects the issue destination. Resource ID Gate: operator names the destination; the operator's own token bounds what is writable. Its *default* (falling back to `repo_url`) is the enabler for VULN-N01 and is documented there rather than double-counted here. |
| 9 | NO-MATCH | Audit output paths → filesystem writes. No NAV sink. |
| 10 | **CANDIDATE — see VULN-N04** | Request Body Gate applied: `_cli_repo_properties` (`__main__.py:711-724`) accepts arbitrary `NAME`, `resolve()` unions key sets unfiltered, mapper `audit.py:792` copies every key into the record top level with no reserved-key guard. |
| 11 | NO-MATCH | `VULNHUNT_AGENT_CONFIG` selects the config file path. Config-source selection by the operator; no NAV sink. |
| 12 | **Contributes to VULN-N03** | Generic `VULNHUNT_<SECTION>_<KEY>` override (`config.py:391`) can rewrite `github.host`, token endpoints, and `publish.destination_repo`. Trust E, same privilege as running the binary (AP-C). Recorded as the enabling condition for VULN-N03 rather than a standalone NAV finding — the override mechanism itself is the documented configuration surface for AP-C. |
| 13 | NO-MATCH | `ANTHROPIC_API_KEY` — credential consumed by the SDK; no NAV sink in this partition. |
| 14 | NO-MATCH | TOML config (trust P). Same disposition as #12; feeds VULN-N03/N05 as an alternate override channel. |
| 15 | NO-MATCH (this class) | `os.environ.copy()` into git subprocess env (`clone.py:95`, `publish.py:259`, `issues_remote_report.py:67`). `GIT_SSH_COMMAND`/`http_proxy` inheritance is an env-injection concern → INJ/LOG class, and AP-C already has process-execution privilege. Note the code *does* set `GIT_TERMINAL_PROMPT=0` (fail-closed on credential prompts) and scrubs the token from `.git/config` afterwards (`clone.py:145-164`). |
| 16 | SAFE (fails closed) | Broker token file. Absent-input analysis: every consumer fails closed on a missing/empty token — `issues_fetch.py:68-71` raises `IssuesFetchError`, `issues.py:290-293` raises `IssuesStageError`, `issues.py:618-624` returns a `skipped` outcome, `issues_remote_report.py:101-104,198-202` raise `RemoteReportError`, `_url.py:104-105` returns the URL un-injected, `repo_properties.py:118-126` returns empty. No consumer treats a missing token as "authenticated". |
| 17 | **CROSS-CLASS (INJ)** + taint source for VULN-N02 | See CROSS-CLASS section. |
| 18 | SAFE | `results_dir/poc/*`, `exploit_tests/*` filenames. Reach `_VULN_FILE_RE.search(f.name)` (`issues_extract.py:142`) → `_canonical_vuln_id` → `f"VULN-{int(raw_number):03d}"` — **integer-coerced**, so the derived key is type-constrained. `str(f)` is stored as `poc_path`/`exploit_test_path`, which flow only to `audit_extract.relativize` (`issues.py:120-123`) — never to an issue body or a trust marker. No NAV sink. |
| 19 | **CANDIDATE — see VULN-N02** | Request Body Gate applied to the `Finding` "body type": `_coerce_finding` (`issues_extract.py:149-179`) is an explicit field allow-list — 12 fields read from `raw`; `poc_path`, `exploit_test_path`, `vulnfix_key` are **server-derived and cannot be set by the model** (filesystem lookup / SHA-256). That is a correct mass-assignment defense and is noted as such. The finding is the *encoding* gap on `id` at the marker sink, not field injection. |
| 21 | **CROSS-CLASS (INJ)** | See CROSS-CLASS section. |
| 22 | SAFE (keys) / Low (values, folded into VULN-N04) | `_coerce_from_payload` (`repo_properties.py:195-220`) is a strict allow-list on `property_name` via `property_map.get(prop)`; unmapped properties are dropped (`:216-217`). `_stringify` (`:223-235`) coerces to `str`. The emitted **key** is never attacker-controlled. |
| 23 | SAFE (this class) | `owner_dir.rglob("*VULNHUNT_RESULTS*")` → `max(candidates, key=lambda p: p.name)` (`issues_remote_report.py:140-152`). Restricted to the sparse-checked-out `<owner>/<name>/` subtree of the operator's own private publish destination; `README.md` presence is required (`:143`). Selection is a lexicographic max over server-side content the operator's own pipeline wrote. No trust decision, no identity sink. |
| 35 | SAFE (this class) | `_find_results_dir` (`runner.py:228-244`) selects by mtime among dirs matching `_VULNHUNT_RESULTS_`. An AP-A-planted decoy dir in the scanned repo is **blocked upstream**: `_check_no_prior_results` (`runner.py:411-431`, called at `runner.py:611` *before* the scan) raises `PriorResultsError` if any such dir already exists in the clone. The actual scan dir name is Python-generated (`_compute_results_dir`, `runner.py:398-408`), not model-chosen, for the EP-1 local-scan path. The `results_dir_name` → unsanitized marker concern is carried in VULN-N02. |
| 36 | SAFE | `_git_context` (`runner.py:256-330`). `_run_git` uses a module-load-resolved absolute git path with a fully static argv (`runner.py:375-381`) — no untrusted value enters the argv. `_normalize_repo_url` (`:303-328`) **strips embedded basic-auth userinfo** (`:324`) before the value is used, which is a real credential-leak defense. Output flows to the kickoff prompt and audit `repo_slug`. Prompt-content concerns → INJ. |
| 37 | SAFE | `templates/issue_body.md`, `clean_scan_*.md` ship with the package and are explicitly listed under "attacker does NOT control" in `_common.md`. The template is the *sink context* for VULN-N02, not itself an input. |
| 39 | **CANDIDATE — see VULN-N03**; also CROSS-CLASS (LOG) | Preflight response body/headers. |

---

## Mandatory audits

### Absent-input analysis (shared file, "Absent-input analysis")

Enumerated every input above that gates a security-critical block. Results:

- **Token presence** (#16): every consumer fails **closed** — see row #16. No
  `if (token) { validate() }` with a missing `else`.
- **`--enable-bash` / `--read-only`** (#5): fails **closed**; omission tightens the sandbox
  (`__main__.py:846`, `:1252`, `:847-852`).
- **`allowed_path_prefixes` omitted** (`_url.py:116`): `if allowed_path_prefixes is not None
  and not _path_is_authorized(...)` — omitting the kwarg **disables** the confused-deputy
  path scoping. This is the one fail-open-shaped conditional in the partition. Traced all
  callers: `__main__.py:902` (EP-1 target clone) omits it deliberately for the
  operator-supplied repo; `verify.py:910-911` supplies it for the attacker-influenceable
  path. Since no EP-1 caller needs the restriction and the one attacker-facing caller
  applies it, this is **not** a CVB in SG-1. Flagging for SG-2 to confirm coverage on the
  verify side.
- **`config.issues.semantic_dedup=false`**: disables the *semantic* pass only; the key pass
  (VULN-N01) still runs (`issues_dedup.py:356` is outside the `if` at `:361`). Disabling the
  flag does not mitigate VULN-N01.
- **`audit_writer is None`** (`issues.py:87`, `:531`): skips audit emission. Not a security
  check — it is the audit feature toggle itself, and the surrounding `try/except Exception`
  (`issues.py:131-132`, `:547-548`) is documented as "a lost audit record is preferable to a
  lost issue." Recorded as design intent, not CVB.
- **Missing `id` on an LLM finding** (`issues_extract.py:285-287`): fails **closed** — the
  finding is skipped.

No Conditional Validation Bypass findings in SG-1.

### Missing Auth Assessment (all-NONE threat model)

Per `phase2_class_nav.md`, evaluated EP-1 against the CANDIDATE(CWE-306) criteria.
EP-1 is a **local CLI process** with no listener and no bearer-less resource identifier
serving as access control. It does not "mutate or read resources scoped to distinct
principals" across a network boundary — the operator's own GitHub token is the sole
authority for every outbound write, and its scope is what bounds the blast radius.
There is no unauthenticated management/admin/debug endpoint bound to a network-exposed
interface, so the NAV severity floor does not trigger. **Not a finding.**

### Authorization Helper Coverage audit (structural absence check)

Grepped the partition for `Can*`, `Has*Permission`, `check*Access`, `require*Role`,
`authorize*`, `verify*` helpers. The only authorization-shaped helper in scope is
`_url._path_is_authorized` / `authorized_token_path_prefixes`. Sibling-comparison result:
within `clone.py` both `shallow_clone` and `clone_at_commit` accept and forward the
parameter symmetrically (`clone.py:64,102,179,218,243`) — no handler omits a check its
siblings perform. Within `issues.py`, every outbound GitHub call uses the same
`BrokerTokenAuth("scan", config)` construction (`:89`, `:301`, `:657`, `:698`, `:940`) —
no handler is missing the auth attachment its siblings apply. **No CWE-862 gaps.**

### Request Body Gate coverage

No HTTP request bodies exist at this entry point. The two structural analogues were run
through the gate in full: the `Finding` dataclass built from LLM JSON (row #19 — mapper is
a correct allow-list with server-derived `poc_path`/`exploit_test_path`/`vulnfix_key`) and
`RepoProperties` (rows #10/#22 — GitHub side is allow-listed, CLI side is not; see
VULN-N04).

### Resource ID Gate coverage

Resource identifiers in scope: `repo_url` (#1), `target_repo_url` (#6), `owner`/`name` from
`parse_owner_repo` (`_github.py:35-56`), and `results_dir_name`. Each evaluated
independently. `parse_owner_repo` is a pure string split with **no** path-segment
validation — `parts[0]`, `parts[1]` are interpolated into both API paths
(`issues.py:241,256,333`, `issues_fetch.py:92`, `repo_properties.py:129`) and filesystem
paths (`issues_remote_report.py:107,133`). All of these derive from operator-supplied URLs
(trust P) at EP-1, so gate step (a) is satisfied by the operator being the principal. The
outbound credential (step b) is the operator's own scoped GitHub token, and the "downstream"
is GitHub itself, which enforces per-token authorization independently. Flagging for
SG-2/SG-3: if any partition finds a path where `parse_owner_repo` receives an
**attacker-supplied** URL, the missing segment validation becomes a live path-traversal /
API-path-injection sink at `_github.py:53-56`.

---

## Summary

| ID | Class | Severity | Location |
|---|---|---|---|
| VULN-N01 | CWE-290 / CWE-807 — dedup marker spoofing | **High** | `agent/issues_dedup.py:99-115` |
| VULN-N02 | CWE-290 / CWE-116 — trust-marker forgery via unsanitized `VULN_ID` | **Medium** | `agent/issues_render.py:153-160` |
| VULN-N03 | CWE-290 / CWE-807 — preflight bypass via response substring | **Low** | `agent/__main__.py:583,602-606` |
| VULN-N04 | CWE-915 — audit-record key pollution | **Low** | `agent/audit.py:792` |
| VULN-N05 | CWE-319 — token attached over cleartext `http://` | **Low** | `agent/_url.py:108` |

Cross-class referrals: 5 (2× INJ prompt injection, 2× LOG disclosure/injection, 1× verify-mode
path traversal routed to SG-2/SG-3).
Inputs traced: 21 of 21 assigned. Every row has a disposition.
