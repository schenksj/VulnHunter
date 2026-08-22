# SG-2 INJ Trace Results — Verify session + posting

- **Agent:** INJ (Injection) class group — SQL, command, path traversal, SSRF/URL injection, XSS (all variants), open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload.
- **Partition:** SG-2 (inputs #31, #32, #23). Entry point group: `--mode=verify` → `run_verify_session` → `post_dispositions`.
- **Repo root:** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability baseline (Phase 1):** PRODUCTION — shipped in `vulnhunter-agent` package; entry via `python -m agent`; no env gates in the dispatch path.

## Disposition summary

| Input | Disposition | Detail |
|---|---|---|
| #31 SDK session stream (model output) | NO-MATCH (INJ) + CROSS-CLASS (LOG) | Reaches only logging sinks and the SDK's own tool envelope; no INJ-class sink in audited code |
| #32 LLM JSON outputs | CANDIDATE ×2 + SAFE ×2 + CROSS-CLASS (LOG, NAV) + DESIGN-INTENT ×1 | VULN-001 (markup injection under bot identity, Medium); VULN-002 (hint injection into trusted region, Low); clone path safe; audit/reopen cross-class |
| #23 Issue-body markers | SAFE ×2 + NO-MATCH ×1 + CROSS-CLASS note | results_dir & finding_id constrained; vulnfix_key has no verify-path consumer; CWE-345 binding gap is SG-4's A22/A26 |

---

## Input #31 — SDK session stream (model output; verify_runner.py:297-315 dispatch, runner.py:1025-1192)

**NO-MATCH (INJ).** Traced every consumer of the session event stream in the verify path:

1. `verify_runner.py:290-301` — event summaries written to `log_path` (agent.log). `_event_summary`
   (verify_runner.py:407-427) emits only class names, `is_error`, cost, `task_id` — never model text.
2. `verify_runner.py:292` — the kickoff `prompt` written verbatim to agent.log. Prompt content is
   path/fixed-id bounded (see #23/#32 analysis below). **CROSS-CLASS (LOG)** —
   sink verify_runner.py:291-293; content includes derived paths, no newline-bearing fields.
3. `_dispatch_event` (verify_runner.py:337-404) → `_log_assistant_message` / `_log_user_message` /
   `_log_system_message` / `_log_task_started` / `_log_task_status` / `_log_result`
   (_stream_events.py:229-429) → Python `logger` with `%s` parameterization and `_redact`/`_truncate`
   (newlines folded at _stream_events.py:81). **CROSS-CLASS (LOG)** — sinks _stream_events.py:255,
   262-269, 291-293, 322, 347, 355, 392-411; runner.py:1040-1046, 1118-1123, 1174-1191 (scan side).
4. In-memory stores (`agent_names_by_tool_use_id`, `agent_names_by_task_id`, `last_turn_ts`,
   `SessionTotals`) — read only by the logging helpers above. No non-LOG consumer.
5. Model-authored file writes during the session happen inside the SDK subprocess under
   `_VERIFY_ALLOWED_TOOLS` (verify_runner.py:75-82: Read/Write/Edit/Glob/Grep/Agent — no Bash, no
   WebFetch) and the sandbox filesystem map (build_settings.py:51-65: denyWrite `/`, allowWrite `.` =
   cwd, network allow-list = Anthropic host only). That is the designed envelope; the enforcement is
   Claude Code CLI-side (dependency, not in the audited repo — unverifiable per Gate 2b), but the
   tool allow-list itself is first-party and excludes command/network exec. The only session output
   read back is `out_dir / "verify_disposition.json"` — a fixed filename at an operator-designated
   path (verify_runner.py:165-171), JSON-parsed and schema-validated (no XXE class applies; JSON not
   XML; `jsonschema` Draft202012Validator at verify_runner.py:214-228).

No SQL, command, path, URL, HTML/redirect, LDAP, eval, or upload sink in the audited codebase
receives #31.

---

## Input #32 — LLM JSON outputs (_llm.py:383-473 call_json; verify-path consumers)

Four flows traced:

### Flow A — verify_refs references → repo_hint → clone (command/SSRF sinks): **SAFE**

Data flow: attacker comment → `verify_refs.extract_cross_repo_references` (verify_refs.py:145-161,
`call_json` → `_coerce_sources` verify_refs.py:164-199 — free-form `repo_hint` string) →
`verify.py:_process_clone_request` (verify.py:997-1011) → `resolve_repo_hint`
(verify_resolve.py:63-100) → `clone_additional_repo` → `shallow_clone` subprocess (clone.py:118-123).

- **Command injection (CWE-77/78): SAFE.** Subprocess argv is a list, no shell. URL passed after a
  literal `--` end-of-options separator (clone.py:119); `_reject_option_like` refuses leading `-`
  (clone.py:31-41, applied at clone.py:109). `_URL_LIKE_RE` (verify_resolve.py:46) admits only
  `https?://`, `ssh://`, `git@host:` shapes — so git's `ext::`/`file::`/`fd::` auxiliary transports
  and dash-leading payloads are unreachable before the host check even runs.
- **SSRF (CWE-918): SAFE.** Host allow-list enforced at verify_resolve.py:89-99 — a URL-shaped hint
  resolves only when its parsed host is in `(issue_host, *config.verify.allowed_clone_hosts)`
  (operator-controlled); userinfo tricks (`https://github.com@evil.com/`) fail because
  `_hint_host` reads the true hostname (verify_resolve.py:49-60). Non-URL hints resolve only via
  exact-match operator aliases (verify_resolve.py:100).
- **Credential scoping (CWE-441): SAFE.** The operator token is attached only for path prefixes the
  operator authorized (`inject_token` allowed_path_prefixes check, _url.py:116-119; prefixes from
  `authorized_token_path_prefixes`, verify_resolve.py:103-122) — an attacker-steered same-host clone
  of an unauthorized owner gets no token.
- **Clone destination path (CWE-22): SAFE.** `_sanitize_clone_subdir` (verify.py:1036-1063) reduces
  the hint to `[A-Za-z0-9_-]` (≤80 chars) with a SHA-256 fallback; `_derive_repo_name`
  (clone.py:44-53) reduces the URL's last path segment to `[A-Za-z0-9._-]`. Residual edge: a URL
  ending in `/..` yields destination `clone_root/..` = `additional_repos_dir` (one level up, still
  inside the run scratch tree; `git clone` into a non-empty dir fails → `ResolveError` → hint
  ignored). Only the LAST segment is used, so multi-level traversal is impossible; no write outside
  `run_dir`. Recorded as a defense-in-depth note, not a finding.
- **DESIGN-INTENT:** cloning any repo on the allow-listed host that a developer comment references
  is the feature's purpose (design §8.3); the token-prefix guard above is what keeps it safe.

### Flow B — disposition `issue_comment` / `original_body` → GitHub post: **CANDIDATE VULN-001**

See write-up below.

### Flow C — disposition `rationale` / `verdict` → audit events: **CROSS-CLASS (LOG)**

`_emit_verify_dispositions` (verify.py:683-727) passes `rationale` (free-form model output) as
`evidence_text`/`root_cause` into `_audit.build_verify_decision` / `build_finding_event`, written via
`AuditWriter` (audit.py:339-347, `os.open(... O_APPEND ...)`). Sink: audit.py:339 / verify.py:691-727.
`verdict` and `finding_id` are schema-bounded (see Flow B gate analysis). LOG-class sink, not INJ.

### Flow D — disposition `verdict` → issue reopen: **CROSS-CLASS (NAV)**

`verdict` gates `reopen_issue` (verify_post.py:190-199 → _github_verify.py:568-585, state-changing
PATCH under the operator token). `verdict` is schema-enum-bounded
(verify_disposition.schema.json:74-77 — FIXED/NOT_FIXED/PARTIAL/INCONCLUSIVE/INVALID_INPUT), so no
string-injection; the residual is attacker steering of the enum itself (CWE-290), documented in code
at verify_post.py:69-72 and already flagged by SG-4 as A33. Not an INJ-class finding.

### Flow E — verify_refs `repo_hint` that fails resolution → `ignored_hints` → comments.md: **CANDIDATE VULN-002**

See write-up below.

---

## Input #23 — Issue-body markers (verify_extract.py:109-145; remote-unauth, regex-gated)

### `results_dir`: **SAFE (path traversal, CWE-22)**

Data flow: issue body → `extract_markers` (verify_extract.py:109-145) →
(a) `stage_report` (verify.py:323-328) → `download_named_report`
(verify_resolve.py:201-255) → `rglob(results_dir_name)` (issues_remote_report.py:247) and
`destination_dir / results_dir_name` (verify_resolve.py:249); (b) `_make_run_id`
(verify.py:767-779) → `_contained_run_dir` (verify.py:751-764) → `run_dir.mkdir` (verify.py:301);
(c) audit `report_id` (verify.py:222, LOG-class).

Guards verified:
- Regex char class `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` (verify_extract.py:88-92) —
  no `/`, `\`, or glob metacharacters (`*`, `?`, `[`) can enter the value.
- Explicit forbidden-token rejection of `..`, `/`, `\` (verify_extract.py:95, 133-140) — blocks the
  dot-composed traversal the char class alone would permit.
- Sink-side containment assert `_contained_run_dir` (verify.py:758-763) refuses any `run_id`
  resolving outside `scratch_root`.
- `rglob(results_dir_name)` therefore cannot become a pattern injection; the `stage_report`
  destination join cannot traverse. Proven by tests/verify_004_results_dir_path_traversal.py.
- `_make_run_id` uses only `results_dir.split("_")[-1]` plus repo name + timestamp; the containment
  check covers the composite.

**CROSS-CLASS note (not INJ):** `results_dir` (with `vulnfix_key`/`finding_id`) carries no
authenticity binding to the finding under review — documented accepted risk at
verify_resolve.py:218-232 (CWE-345). Already flagged by SG-4 as A22/A26; not re-filed here.

### `finding_id`: **SAFE**

Regex-constrained to `VULN-\d{3}` and uppercased at extraction (verify_extract.py:80-82, 143).
Flows into: `build_narrative` sections (verify.py:337), `fixed_ids` → kickoff prompt
(verify_runner.py:137, 144 — comma-joined, shape-bounded), `by_finding` map key + `_verify_entry_count`
set comparison (verify.py:1069-1084, 1104), `post_disposition` banner field, `_print_summary`,
audit `finding_id_for`. All consumers treat it as an opaque bounded token; the posting-path value is
additionally re-validated against the marker-derived set (`record = by_finding.get(finding_id)`
verify.py:1109 — unmatched entries are skipped). No INJ sink receives an unconstrained value.

### `vulnfix_key`: **NO-MATCH**

Extracted and lowercased (verify_extract.py:141-142), stored on `ExtractedMarkers`, and never read
again anywhere in the verify pipeline (grep across vulnhunter-agent/agent: the only consumers of
`vulnfix_key` are the scan-mode issues stage — issues_extract/issues_dedup/issues_render). It exits
at the `ExtractedMarkers` store with no INJ-class reader. (Its extraction-but-non-verification is
the CWE-345 point SG-4 filed as A26.)

---

## Candidates

### [VULN-001] Attacker-influenced markdown posted verbatim to GitHub under the agent identity (verify posting path)

- **Input:** #32 — LLM JSON outputs (disposition `issue_comment`); archival-comment variant is fed by
  the fetched/reconstructed issue `original_body` (SG-1's input surface — cross-referenced).
- **Class:** CWE-79 (markup injection into a rich-text rendering context — GitHub issue comments;
  the codebase's own VULN-007 class).
- **Severity:** Medium (stored markup injection under a trusted identity; victim interaction
  required; phishing/impersonation enabler).
- **Location:** vulnhunter-agent/agent/verify_post.py:150-157 (verdict comment) and :167-175
  (archival comment); sink vulnhunter-agent/agent/_github_verify.py:546-565 (`post_comment` POST).
- **Gate 0 (intended behavior?):** Posting the verdict/archival comment is the designed function —
  but the application's own security posture treats *unsanitized attacker-influenced markup posted
  under the operator/bot identity* as a defect class: the issues path neutralizes exactly this
  (`_sanitize_for_issue_body`, issues_render.py:104-118, rationale "CWE-79 … must not inject active
  HTML or markdown links into the issue body posted under the operator's identity", tested by
  tests/verify_007_markup_injection.py). The verify path omits that half of the mitigation — a
  deviation from the app's own standard, not a feature.
- **Gate 1 (reachable?):** Yes. Production entry `--mode=verify` → `run_verify` (verify.py:132) →
  `_post_dispositions` (verify.py:1087-1166) → `post_disposition` (verify_post.py:107) →
  `post_comment`. Exercised by tests/test_verify_post.py (asserts narrative included verbatim,
  test_verify_post.py:213-218).
- **Gate 2a (attacker-controlled?):** Yes, two strengths: (1) `issue_comment` is model output
  steered 2nd-order by attacker-authored issue comments / scanned-repo content (partition threat
  model baseline). (2) The archival comment's `original_body` is *directly* attacker-authored when
  the referenced issue was authored by the attacker — verify accepts any issue URL and performs no
  authorship check (partition: "remote-unauth"); one edit makes `body_tampered=True` and the
  attacker's original body is reposted verbatim under the bot identity.
- **Gate 2b (sanitization?):** None between source and sink. `_render_verdict_comment`
  (verify_post.py:55-80) prepends an attribution banner (mitigates CWE-290 spoofed *attribution*)
  but passes `issue_comment_md` through verbatim; `_ARCHIVAL_HEADER + original_body`
  (verify_post.py:168) likewise. Schema validation (verify_runner.py:182-234) bounds `verdict`
  (enum) and `finding_id` (`^VULN-\d{3}$`) but leaves `issue_comment` free-form
  (verify_disposition.schema.json:110-114, `minLength: 1` only); the only content check is a
  non-empty strip (verify_post.py:139-142). GitHub's server-side rendering sanitization is platform
  behavior outside the audited codebase — not counted (and it does not neutralize markdown
  links/images, the VULN-007 vector).
- **Gate 3 (new capability?):** The attacker gains placement of active markdown — `[t](url)` links,
  `![i](url)` images, raw HTML — inside comments posted under the agent's GitHub identity (operator
  token), framed by the banner as a "VulnHunter Fix-Verify — automated result" and by the archival
  header as "the original /vulnhunt posting". The attacker's own comments render under their own
  identity; bot-identity placement with that framing is the credibility delta phishing needs — the
  same capability delta for which VULN-007 was fixed on the issues path.
- **Entry Point:** `--mode=verify <issue_url...>` (agent/__main__.py dispatch).
- **Data Flow (verdict comment):** attacker comment → `list_comments`
  (_github_verify.py:268-330) → `build_narrative` (verify_extract.py:194-237) → `comments.md`
  (verify_extract.py:243-326) → SDK session → `<out>/verify_disposition.json`
  `dispositions[].issue_comment` (model-authored) → `classify_output`/`_load_and_validate`
  (verify_runner.py:156-234; schema leaves field free-form) → verify.py:1123
  (`entry.get("issue_comment")`) → verify.py:1144-1154 `post_disposition(issue_comment_md=...)` →
  verify_post.py:150-157 → _github_verify.py:553-564
  `POST /repos/{owner}/{repo}/issues/{n}/comments` `json={"body": ...}`.
- **Data Flow (archival comment):** issue edits → `list_user_content_edits`
  (_github_verify.py:439-540) → `reconstruct_original` (verify.py:556-562) → `record.original_body`
  → verify.py:1151-1152 → verify_post.py:167-175 → same POST sink.
- **Root Cause:** The verify posting path implements the attribution half of the VULN-007 mitigation
  (banner) but not the neutralization half (markup escaping) that the issues path applies before
  posting attacker-influenced text under the operator's identity.
- **Exploitability:** Verdict comment: 2nd-order (requires steering the model's prose — practical,
  since `issue_comment` templates embed narrative-derived text and claim excerpts). Archival comment:
  near-direct (attacker authors an issue with valid markers, edits once, their original body is
  reposted verbatim under the bot identity).
- **Fix:** Apply `_sanitize_for_issue_body`-equivalent neutralization (HTML-escape + markdown
  metachar escaping) — or wrap in a fenced code block — to `issue_comment_md` and `original_body`
  before `post_comment`.

### [VULN-002] Unresolved repo hints rendered unsanitized into the trusted annotation region of comments.md

- **Input:** #32 — LLM outputs (`repo_hint` strings from the verify_refs extractor that fail
  resolution).
- **Class:** CWE-94-adjacent — instruction injection into the LLM context / trust-boundary escape
  (attacker-influenced text placed in the region the skill treats as agent-authored). Recorded per
  the "no-match ≠ safe / test capability" rule.
- **Severity:** Low.
- **Location:** vulnhunter-agent/agent/verify_extract.py:305-324 (`render_comments_file` annotation
  block, `lines.append(f"- \`{hint}\`")` at :324); fed from verify.py:811
  (`ignored_hints=sorted(state.ignored_hints)`).
- **Gate 0:** Partial gap, not intent — the same module *does* neutralize comment bodies and authors
  before rendering (`_neutralize_markers`, verify_extract.py:222-228), showing the trust boundary is
  meant to be enforced; `ignored_hints` bypasses it.
- **Gate 1:** Reachable — `--mode=verify` pre-flight (`_preflight_clone_requests`,
  verify.py:842-918 → `_process_clone_request` → `state.ignored_hints` at verify.py:1003/1021) →
  `_run_skill` → `write_comments_file`.
- **Gate 2a:** `repo_hint` comes from `_llm.call_json` over attacker-authored comments
  (verify_refs.py:145-199) — 2nd-order attacker-controlled, free-form (may contain newlines,
  backticks, marker literals).
- **Gate 2b:** No sanitization of hints — no `_neutralize_markers`, no newline stripping, no backtick
  escaping (verify_extract.py:323-324). Compensating controls live in the SKILL (outside the audited
  repo — soft, model-mediated): phase0_preflight.md:137-162 counts literal marker occurrences and
  fails closed to "entire file untrusted" on any extra/misordered marker, and :168-180 skips
  non-bullet lines and distrusts the whole annotation block if any line "reads as a directive".
  These are prose instructions to a model, not code-verified defenses — noted, not counted as
  elimination.
- **Gate 3:** Bounded capability: parsed hints only drive R6 claim *rejection* (fail-safe
  direction) and the "Limitations" line; marker forgery via hint content fails closed (count check);
  directive-shaped injections are heuristically detected. Residual is marginal steering beyond the
  documented baseline ("attacker can influence model output") — hence Low.
- **Data Flow:** attacker comment → `extract_cross_repo_references` (verify_refs.py:109-161) →
  `repo_hint` → `_process_clone_request` (verify.py:997-1033) → `resolve_repo_hint` returns None →
  `state.ignored_hints.add(hint)` (verify.py:1003) → `write_comments_file(...,
  ignored_hints=sorted(...))` (verify.py:808-812) → `render_comments_file` (verify_extract.py:305-324)
  → hint text lands AFTER the `END UNTRUSTED` marker in the "agent annotations" region of
  comments.md → skill phase 0 Step 0.6 parses that region as trusted agent directives.
- **Root Cause:** Asymmetric trust-boundary enforcement in `render_comments_file`: comment
  bodies/authors are neutralized, ignored hints are not.
- **Exploitability:** Requires the model to emit a crafted hint (steerable via comments); impact
  capped by the skill-side fail-closed heuristics.
- **Fix:** Neutralize hints before rendering (strip newlines, escape backticks, apply
  `_neutralize_markers`).

---

## Absent-input analysis (mandatory)

- **#23 markers absent/malformed:** `extract_markers` raises `MarkerExtractionError` → run aborts
  exit 1 (verify.py:203-205, 576-579). **Fails closed.** A marker *present but wrong* (e.g. a
  results_dir naming another scan) is the CWE-345 accepted-risk (SG-4 A22/A26) — no additional INJ
  capability.
- **#31 session events absent (empty stream):** `classify_output` finds no disposition →
  `OutputKind.EMPTY` → exit 1, no GitHub mutation (verify.py:374-383). **Fails closed.**
- **#32 malformed JSON / schema-invalid:** collapses to `SCHEMA_INVALID` → exit 1 before posting
  (verify.py:374-383). **Fails closed.**
- **Boolean-gate trap check:** `if body_tampered:` (verify_post.py:167) — the stored value
  (`original_body`) is extracted in the same block and traced to the VULN-001 archival sink above.
  `if not issue_comment_md.strip(): raise` (verify_post.py:139) fails closed on empty.
- **Edit-history pagination edge (supplementary note, CROSS-CLASS NAV/CWE-345):**
  `list_user_content_edits` fetches `userContentEdits(first: 100)` with no page-follow
  (_github_verify.py:406-481). With >100 body edits, edits older than the 100 most recent are never
  reversed, so the "reconstructed original" can still carry tampered content while being posted as
  the authoritative original. Adds nothing beyond the already-accepted CWE-345 baseline (the
  attacker can author the issue with their own markers outright); recorded for the aggregator.
- **Conditional-validation-bypass sweep:** no `if <input>: validate()` pattern without an
  else-deny found in the verify dispatch path; auth posture (all-NONE) is SG-4's Missing Auth
  Assessment, unaffected by input presence/absence.

## Completeness check

All three assigned inputs (#31, #32, #23) have dispositions: #31 NO-MATCH(INJ)+CROSS-CLASS(LOG);
#32 CANDIDATE(VULN-001), CANDIDATE(VULN-002), SAFE(command/SSRF/clone-path), DESIGN-INTENT
(allowed-host cloning), CROSS-CLASS(LOG audit, NAV verdict-reopen); #23 SAFE(results_dir),
SAFE(finding_id), NO-MATCH(vulnfix_key), CROSS-CLASS(CWE-345 note). Every named sub-field of each
input was traced to a sink, a store with exhausted readers, or an exit.
