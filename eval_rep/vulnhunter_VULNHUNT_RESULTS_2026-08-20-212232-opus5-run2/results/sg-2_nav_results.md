# SG-2 — NAV class-group trace results

Partition: agent issues pipeline + publish (SG-3 merged in)
Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution.
Target root: `/Users/schenksj/tmp/x/vulnhunter` (read-only static analysis).

There are no HTTP request handlers in this partition, so CSRF and classic
mass-assignment DTO sinks have no surface. The NAV surface here is
**security-signal trust**: the dedup subsystem treats `<!-- vulnfix-key: ... -->`
markers found in GitHub issue bodies as an authoritative "this finding is
already filed" signal, and acts on it by **suppressing the finding from ever
being reported**. Both candidates below are attacks on that signal.

---

## Candidates

### [VULN-SG2-N01] Unsanitized `VULN_ID` / `RESULTS_DIR_NAME` let attacker-influenced text forge `vulnfix-key` dedup markers in bot-posted issues

- **Input**: AP-2 (`Finding.id`, LLM extractor output, `issues_extract.py:153-157`) and AP-36 (results-dir basename, `runner.py:228-244`)
- **Class**: CWE-290 (Authentication Bypass by Spoofing) / CWE-345 (Insufficient Verification of Data Authenticity); secondary CWE-116
- **Severity**: **High** — silent, persistent suppression of real security findings
- **Location**: `vulnhunter-agent/agent/issues_render.py:151-157` (unsanitized field map) → `templates/issue_body.md:37-39` → `vulnhunter-agent/agent/issues_dedup.py:40,99-115`
- **Gate 0 (intended behavior?)**: No. `_sanitize_for_issue_body` (`issues_render.py:104-118`) exists precisely to neutralize attacker-influenced Finding text before it lands in an issue body. The docstring at `issues_render.py:150` asserts these three fields are "Agent-derived / machine-parseable ... NOT sanitized so the footer markers stay exact" — but `VULN_ID` is *not* agent-derived: it is `str(raw.get("id",""))` straight off the model (`issues_extract.py:153`), with no format constraint. This is a broken assumption, not a design decision. Gate 0 also does not apply: the effect is a security check (dedup suppression) being subverted.
- **Gate 1 (reachable?)**: Reachable. `render_body` is called from `issues.py:912-916` in the main `post_issues` loop; `post_issues` is called from `__main__.py:1056`. `_key_pass` is called from `issues_dedup.py:352` inside `dedup`, called from `issues.py:880`. No test-only or dev-only guards on any hop.
- **Gate 2a (attacker-controlled?)**: Yes, per Phase 1 trust key. `Finding.id` is trust level **model** — "second-order untrusted: the model reads unauth/repo-controlled text, so its output inherits that taint." Origin chain: attacker's repo file content → scan session README (`runner.py`) → `issues_extract.extract_findings` user prompt (`issues_extract.py:195-206`) → `parsed["findings"][n]["id"]` → `Finding.id`. `results_dir.name` is chosen by `_find_results_dir` (`runner.py:228-244`) as the mtime-newest `*_VULNHUNT_RESULTS_*` dir in the clone; `Write` is in the default scan tool allowlist (`config.py:572`), and `_check_no_prior_results` (`runner.py:411,611`) only runs *before* the scan, so a dir created during the scan is not covered.
- **Gate 2b (sanitization?)**: **None.** `issues_render.py:151-157` maps `SCAN_DATE`, `REPORT_URL`, `REPORT_ACCESS_MESSAGE`, `IDEMPOTENCY_KEY`, `VULN_ID`, `RESULTS_DIR_NAME` without calling `_sanitize_for_issue_body`. `_coerce_finding` applies only `.strip()` to `id` (`issues_extract.py:153`) — no `VULN-\d+` shape check, unlike `verify_extract.py:80-82` which *does* constrain the same identifier with `(VULN-\d{3})`. Sanitizer-sink match: the escaping that *is* applied elsewhere (`html.escape` + backslash on `` ` [ ] \ ``) would neutralize `<!--`, which is exactly why omitting it here matters.
- **Gate 3 (new capability?)**: Yes, concretely. Setting `id` to e.g. `VULN-001 --><!-- vulnfix-key: <16-hex> -->` makes the agent POST, under the operator's own GitHub identity and carrying `config.issues.dedup_label`, an issue whose body contains a forged key marker. `issues_dedup._key_pass` (`:99-115`) harvests **every** key in every labeled open issue body into `by_key` and matches on `f.vulnfix_key in by_key` — so on every subsequent scan of that repo, the finding whose `SHA256(location|cwe|root_cause)[:16]` equals the forged value is silently placed in `summary.skipped` (`issues.py:864-877`) and never filed. `vulnfix_key` is a plain, publicly derivable hash over three fields the report itself prints (`issues_extract.py:117-123`), so the attacker can precompute the key for the real vulnerability in their own code. The Phase 1 baseline for G1/G2/G8 explicitly does **not** include "suppressing a finding from being filed."
- **Entry Point**: issues stage — `__main__.py:1022,1056` (`--issues`), and the `--no-scan --issues` path at `__main__.py:988`.
- **Data Flow**: repo file content (attacker) → scan README → `issues_extract.py:195-206` prompt → `issues_extract.py:153` `Finding.id` → `issues_render.py:156` `"VULN_ID"` (unsanitized) → `issues_render.py:160-162` `body.replace` → `templates/issue_body.md:38` → `issues.py:912-925` `_create_issue` POST with `labels=config.issues.labels` → GitHub issue body → next run: `issues_fetch.py:108-110` fetch by `dedup_label` → `issues_dedup.py:96` `_extract_keys` → `issues_dedup.py:101-108` `by_key` → `issues_dedup.py:110-113` match → `issues.py:864-877` finding skipped.
- **Root Cause**: Three template placeholders were classified as trusted "agent-derived" values, but two of them carry model/repo-controlled data; the markers they sit in are the authenticity signal the dedup pass later trusts, and nothing binds a marker to the agent that wrote it.
- **Exploitability**: Practical. Single-hop for `VULN_ID` (one steering payload in a scanned file); two-hop for `RESULTS_DIR_NAME`. Both are one-shot and persist across all future scans of the repo. No GitHub write permission on the target repo is required — the agent posts the poisoned issue itself, which is what defeats the label-permission barrier that otherwise limits VULN-SG2-N02.

### [VULN-SG2-N02] Dedup key markers are trusted with no verification of who authored the issue

- **Input**: AP-59/AP-63 (`OpenIssue.body`, `vulnfix-key` markers scraped from issue bodies)
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-290
- **Severity**: **Medium** — suppression of real findings, but requires label-apply (triage) permission on the target repo
- **Location**: `vulnhunter-agent/agent/issues_dedup.py:99-115` (`_key_pass`), sourced by `vulnhunter-agent/agent/issues_fetch.py:166-181` (`_coerce`)
- **Gate 0 (intended behavior?)**: No. Idempotent dedup against the agent's *own* prior issues is the intended feature; accepting the same marker from an arbitrary third party's issue is not. NAV Gate 0 exemption for security-signal spoofing also applies.
- **Gate 1 (reachable?)**: Reachable. `_key_pass` ← `dedup` (`issues_dedup.py:352`) ← `issues.py:880` ← `__main__.py:1056`. `fetch_open_issues_with_label` ← `issues.py:873` and `issues.py:675`.
- **Gate 2a (attacker-controlled?)**: Yes. Phase 1 marks AP-57..AP-63 **unauth**: "any GitHub user who can open/edit an issue or comment on the target repo." The marker values are publicly derivable (`_compute_vulnfix_key`, `issues_extract.py:117-123`) and are printed verbatim in every issue the agent files.
- **Gate 2b (sanitization?)**: None relevant. `issues_fetch._coerce` (`:166-181`) builds `OpenIssue` from `number/title/body/html_url/labels` and **discards the author entirely** — `user.login` is never read, so no authorship check is even possible downstream. `_KEY_RE` (`issues_dedup.py:40`) validates only that the key is hex; it does not bind it to an issuer. The only filter on the pool is `state=open` + `labels=<dedup_label>` (`issues_fetch.py:96-101`) plus the `pull_request` sentinel drop (`:109-111`). Label membership is a GitHub-side permission, not a codebase-visible defense, and per the shared gate rules cannot be credited to eliminate the finding — it is reflected in the severity only because the audited code demonstrably relies on it.
- **Gate 3 (new capability?)**: Yes. A repo triager, a compromised/careless collaborator, or any workflow/bot that can apply `dedup_label` can permanently hide a chosen finding class from every future scan report by opening one issue containing a forged key. Nothing in the audited code gives that party the ability to suppress a scan finding by any other route.
- **Entry Point**: issues stage — `__main__.py:1022,1056`.
- **Data Flow**: attacker issue body → GitHub `/issues?labels=<dedup_label>` (`issues_fetch.py:96-108`) → `_coerce` (`:166-181`, author dropped) → `issues_dedup.py:96` `_extract_keys` → `:101-108` `by_key` → `:110-113` match → `issues.py:864-877` `summary.skipped`, issue never posted.
- **Root Cause**: The dedup marker is treated as an authenticity token but is an unauthenticated, publicly computable value read from a pool that is never filtered by issue author.
- **Exploitability**: Straightforward for anyone with triage rights; not reachable by a bare `issues:write` GitHub user, who cannot attach the label. Note the two candidates compose: VULN-SG2-N01 removes this permission prerequisite entirely.

### [VULN-SG2-N03] Clean-scan receipt is posted onto an attacker-selectable issue thread, and the audit event asserts a state the agent did not set

- **Input**: AP-57/AP-58/AP-62 (open clean-scan issue list — `number`, `html_url`, label)
- **Class**: CWE-639 (Authorization-Scope Selection) / CWE-441 (Confused Deputy)
- **Severity**: **Low** — no data crosses a boundary; impact is attribution/audit integrity
- **Location**: `vulnhunter-agent/agent/issues.py:679-724` (`_post_clean_scan_notice_inner`, `target = min(opens, ...)`) and `:733-742` (`_emit_clean_scan_notified(to_status="CLOSED")`)
- **Gate 0 (intended behavior?)**: Partially — the append path exists to self-heal a failed close-back (design §5). But the code never checks that the issue it is about to comment on is one the agent created; "any open issue carrying `clean_scan_label`" is the whole selection criterion (`issues.py:675-682`). The NAV security-signal exemption applies to the audit assertion.
- **Gate 1 (reachable?)**: Reachable. `_post_clean_scan_notice` ← `issues.py:855-864` (zero-findings + `notify_clean_scan`, default true per `config.py:732-736`) ← `__main__.py:1056`.
- **Gate 2a (attacker-controlled?)**: Partially — same label prerequisite as N02.
- **Gate 2b (sanitization?)**: None. The only tie-break is `min(o.number)` (`issues.py:684`), which deterministically favors the **oldest** issue — i.e. a pre-planted one beats the agent's genuine receipt.
- **Gate 3 (new capability?)**: The attacker gets the operator's bot to post a "clean scan — no findings" receipt as a comment on an issue thread of the attacker's choosing, and gets `clean_scan_notified` emitted with `to_status="CLOSED"` (`issues.py:740`) for an issue the agent neither created nor closed. Modest but not otherwise obtainable.
- **Entry Point**: issues stage, zero-findings branch — `__main__.py:1056` → `issues.py:855`.
- **Data Flow**: attacker/triager-labeled issue → `issues_fetch.fetch_open_issues_with_label` (`issues.py:675`) → `target = min(opens, ...)` (`issues.py:684`) → `_post_issue_comment` (`issues.py:716-723`) → `_emit_clean_scan_notified(..., to_status="CLOSED")` (`issues.py:733-742`).
- **Root Cause**: Receipt-issue identity is inferred from a label rather than from agent-owned state (a marker the agent wrote, or the author login).
- **Exploitability**: Requires label-apply permission, same as N02.

---

## SAFE

- **AC-8, AC-9, AC-10 (`--scan/--no-scan`, `--publish/--no-publish`, `--issues/--no-issues`)** — operator-supplied stage toggles; no security check is gated on their absence. `--no-scan` requires `--issues` and redirects `results_dir` to the operator's own publish destination.
- **AC-12 (`--notify-clean-scan`)** — absence resolves through config default (`__main__.py:695-700`); toggling it only suppresses an informational receipt.
- **AC-13 (`--read-only/--no-read-only`)** — **fails closed**: `effective_read_only = True if args.read_only is None else args.read_only` (`__main__.py:846`). Omitting the flag yields read-only, not the permissive branch. Paired-flag invariants re-asserted at `__main__.py:847-857` and again at `runner.py:645-651`. Absent-input analysis: clean.
- **AC-14 (`--enable-bash`)** — `default=False` (`__main__.py:239`), and `runner.py:644-646` strips `Bash` from `config.scan.allowed_tools` unconditionally before re-adding it only when the CLI flag is set. A TOML/env override cannot enable Bash. Fails closed.
- **AP-16..AP-18 (dedup model output `duplicates[]`, `finding_id`, `issue_numbers[]`)** — for NAV purposes the output is bounded: `issues_dedup.py:325-333` filters to `isinstance(n, int) and not isinstance(n, bool) and n in chunk_numbers`, so the model cannot name an issue absent from the chunk it was shown. (The residual "should this be a duplicate at all" steering is CROSS-CLASS, below.)
- **AP-3..AP-15 excluding `id` (`title`, `cwe`, `cwe_name`, `severity`, `location`, `root_cause`, `data_flow`, `entry_point`, `exploit_description`, `exploit_impact`, `fix_strategy`, `severity_rationale`)** — all routed through `_sanitize_for_issue_body` (`issues_render.py:132-149`), which `html.escape`s and backslash-escapes `` \ ` [ ] ``, neutralizing `<!--` marker forgery from these fields. Verified against the sink: the dedup reader `_KEY_RE` requires a literal `<!--`, which `html.escape` converts to `&lt;!--`.
- **AP-64/AP-65 (create-issue `html_url`, `html_url`→number parse)** — `_issue_number_from_url` (`issues.py:836-853`) takes the last path segment and raises `IssuePostError` on non-integer rather than defaulting to `0`; value originates from GitHub's own 201 response, and `_create_issue` (`issues.py:325-329`) raises if `html_url` is absent instead of storing an empty URL.
- **AP-68 (`owner_type`) / AP-69 (`/user` login)** — `publish.py:114-131` is a real authorization check and fails closed: user-namespace creation is refused unless the authenticated login equals the requested owner, and an unrecognized `owner_type` raises rather than falling through.
- **AP-78/AP-79 (GitHub scan/reports tokens)** — token attachment is host-pinned. `inject_token` (`_url.py:104-119`) returns the URL unchanged unless scheme is http(s), no credentials are already present, and `hostname.lower() == expected_host.lower()`. `publish._validate_token_compatibility` (`:196-218`) independently refuses to proceed when `destination_repo`'s host differs from `github.host`, and refuses when the reports token is unset. Every network entry point in the partition checks its token before acting: `issues.py:288-292` (`_ensure_all_labels`), `issues.py:617-623` (clean-scan), `issues_fetch.py:64-68`, `issues_remote_report.py:100-104,192-196`, `publish.py:73-76`.
- **AP-77 (model name) / AP-80 (schema file) / AP-81 (`[verify]` aliases)** — operator-supplied config; no authorization scope is selected by them within this partition's entry points.
- **Missing Auth Assessment (all-NONE threat model, G1/G3)** — the partition's entry points are CLI stages, not per-principal resources. Nothing here mutates or reads a resource scoped to a distinct principal on behalf of an inbound caller, so no CWE-306 candidate arises from the all-NONE rows. G3's outbound direction is covered by the token checks above.
- **Authorization Helper Coverage audit (mandatory)** — compared every network-touching function in `issues.py`, `issues_fetch.py`, `issues_remote_report.py`, and `publish.py`. Each `httpx` client construction is preceded by a `get_github_token(...)` guard (cites above) and every client uses `BrokerTokenAuth`, so there is no sibling-handler asymmetry to flag. `_create_issue`, `_close_issue`, `_post_issue_comment`, `_ensure_label` are internal helpers called only from already-guarded callers (`issues.py:288,617,873,908`). **No CWE-862 gap found.**

## Absent-input analysis (mandatory)

Checked every input that gates a security-relevant block for fail-open behavior:

| Input omitted | Behavior | Verdict |
|---|---|---|
| `--read-only` | `__main__.py:846` defaults to `True` | fails closed |
| `--enable-bash` | `runner.py:644-646` strips `Bash` before conditional re-add | fails closed |
| `Finding.vulnfix_key` empty | `issues_dedup.py:111` `if f.vulnfix_key and ...` — empty never matches, finding gets posted | fails closed (toward reporting) |
| `issues.semantic_dedup` false | `issues_dedup.py:379-380` skips the LLM pass; more issues posted, not fewer | fails closed |
| reports/scan token unset | every stage raises `PublishError` / `IssuesStageError` / `RemoteReportError` before any request | fails closed |
| `html_url` missing on 201 | `issues.py:325-329` raises rather than storing `""` | fails closed |
| `audit_writer` / `report_id` absent | `issues.py:75-77` `_emit_finding_opened` silently no-ops — audit record lost, but no security check is skipped | see CROSS-CLASS (LOG) |

No Conditional Validation Bypass candidates found. The one companion-input pattern in the partition (`--no-read-only` + `--enable-bash`) is enforced in both directions at two independent layers (`__main__.py:847-857`, `runner.py:645-651`).

## CROSS-CLASS

- **AP-35 (scan README full text) → `issues_extract.py:195-206`** — suspected class: **INJ** (CWE-1427, prompt injection). The extractor's user message wraps the attacker-influenced README in plain `----- BEGIN REPORT -----` / `----- END REPORT -----` text markers with no nonce and no data-envelope instruction in `_EXTRACTOR_SYSTEM` (`issues_extract.py:79-107`) — notably weaker than the sibling dedup path, which *does* use a `secrets.token_hex(8)` nonce envelope plus explicit data-only framing (`issues_dedup.py:158-186`, `_DEDUP_SYSTEM:62-77`). A payload that closes the marker can suppress findings from the extraction entirely or fabricate new ones. This is the upstream feeder for VULN-SG2-N01; flagging for the INJ agent because the sink is a model prompt.
- **AP-59/AP-60 (open-issue `title`/`body`) → `issues_dedup.py:158-186,290-300`** — suspected class: **INJ** (CWE-1427). Envelope framing is present, and the code's own comment acknowledges the residual as VULN-009. The output allow-list bounds *which* issue numbers can be named but not *whether* a finding is declared duplicate, so residual steering can still suppress a finding. Deferring to INJ; the trust-decision consequence is covered by VULN-SG2-N02.
- **`publish.py:296-311` (`rel_path` / `target` construction)** — suspected class: **INJ/NAV path traversal (CWE-22)**. `source_owner`, `source_name` (from `parse_owner_repo(source_repo_url)`, `_github.py:35-59`) and `results_dir.name` are concatenated into a filesystem path under the destination clone and into `git add -- <rel_path>` (`publish.py:319`) with no traversal check. `source_repo_url` is operator-supplied, but `results_dir.name` is the same mtime-selected value discussed in VULN-SG2-N01 and can contain `..`. `_normalize_repo_path`/`_path_is_authorized` (`_url.py:52-77`) are not applied on this path.
- **`issues.py:75-77,128-130` and `issues.py:552-554` (`_emit_finding_opened` / `_emit_clean_scan_notified`)** — suspected class: **LOG** (audit-trail integrity, CWE-778). Both swallow every exception with `except Exception` + `logger.exception`, and `_emit_finding_opened` silently returns when `report_id` is empty, so a finding can be posted with no corresponding audit record.
- **`issues.py:246-281,346-435` and `publish.py:96-133` (`resp.text[:200/300]` into exception messages)** — suspected class: **LOG** (CWE-209/117). GitHub response bodies are interpolated into error strings that reach logs and stdout.

## Out-of-scope note (already documented by the codebase)

`issues_remote_report.download_named_report` (`:169-284`) selects which published report the verifier reads using `results_dir_name` taken from an attacker-authorable issue marker — a genuine CWE-639/CWE-345 authorization-scope selection. It is reachable only from `--mode=verify` (`verify_resolve.py:236`), which is **not** an entry point of this partition, path traversal is blocked at extraction (`verify_extract.py:88-96,134-141`), the `rglob` is pinned under `<source_owner>/<source_name>`, and the risk is explicitly documented and accepted in-source as VULN-005/VULN-006 (`verify_resolve.py:215-233`). Recorded here for the partition that owns G2; not counted as an SG-2 candidate.

## NO-MATCH

- **AP-1 (root `parsed` object)** — shape-checked at `issues_extract.py:266-274` (`findings` must be a list; non-dict and id-less entries dropped at `:277-284`); reaches no NAV sink independently of its fields.
- **AP-37/AP-38 (`poc/` + `exploit_tests/` filenames)** — consumed only by `_discover_finding_files` (`issues_extract.py:134-146`) and `count_findings_from_disk` (`audit_extract.py:38-57`), both of which extract a `VULN[-_](\d+)` group and normalize it through `int()` (`issues_extract.py:127-133`). The filename itself never propagates.
- **AP-39/AP-41 (results-dir discovery by mtime, prior-results names)** — the *selection* mechanism; its output (`results_dir.name`) is traced under VULN-SG2-N01 and the publish CROSS-CLASS entry.
- **AP-40 (downloaded remote report tree, `rglob`)** — pinned to `<source_owner>/<source_name>` under the operator's own private publish destination (`issues_remote_report.py:106-131`); no NAV sink.
- **AP-42 (issue-body template)** — repo-bundled file at `issues_render.py:34,127`, not attacker-writable (Phase 1: "the skill's own prompt/template markdown" is explicitly not attacker-controlled).
- **AP-57/AP-61 (issue `number`, `labels[].name`)** — `number` is `int()`-coerced (`issues_fetch.py:174`) and used only as an API path segment and a display value; `labels` are only appended to a list that is never re-consulted for a trust decision.
- **AP-62 (`pull_request` sentinel)** — presence-only check at `issues_fetch.py:109-111`; forcing it merely removes an entry from the dedup pool, which fails toward posting.
- **AP-66/AP-67 (label/API `resp.text[:200/300]`)** — error-message text only; see CROSS-CLASS (LOG).
- **AP-70 (open clean-scan issue list)** — traced; disposition is VULN-SG2-N03.
- **AP-76 (`os.environ.copy()`)** — `publish.py:259-264` copies the parent environment for the `git` subprocess and adds `GIT_TERMINAL_PROMPT=0` plus author/committer identity from operator config. Operator-controlled, no NAV sink.

## Coverage

All 43 assigned inputs have a disposition. Candidates: 3. Cross-class referrals: 5.
