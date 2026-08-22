# SG-4 LOG Trace Results — Issues posting stage

Class group: LOG (race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow).
Partition: `post_issues` entry-point group. Inputs #27, #29, #30, #32.
Reachability confirmed up front (Gate 1 baseline): `post_issues` is invoked from
`vulnhunter-agent/agent/__main__.py:1056` and `extract_findings` from
`__main__.py:1022`, both on the production `python -m agent` path (`--mode=scan`
tail and `--no-scan --issues`). No env gates in the dispatch path.

---

## Disposition summary

| # | Input | Disposition |
|---|-------|-------------|
| 27 | Scanned-repo results README.md → LLM prompt | CANDIDATE (CWE-400) + CROSS-CLASS(INJ) |
| 29 | Open GitHub issues list (dedup pool) | SAFE (LOG) + CROSS-CLASS(INJ) |
| 30 | GitHub repo custom properties | SAFE (LOG) |
| 32 | LLM JSON outputs | CANDIDATE (CWE-400, joint with #27) + SAFE (LOG) + CROSS-CLASS(INJ) |

---

## Input #27 — Scanned-repo results README.md (`issues_extract.py:195-206`)

Trace: `results_dir/README.md` read in full (`issues_extract.py:198`,
`read_text`, no size cap) → interpolated raw into the extractor user message
(`issues_extract.py:200-206`) → `_llm.call_json_with_fallback`
(`issues_extract.py:209`) → `call_json` (`_llm.py:383-473`) →
`_send_prompt` → SDK `client.query(user)` (`_llm.py:283`). The model's JSON
(`parsed["findings"]`) is iterated with no count cap (`issues_extract.py:281-288`)
into `Finding` objects → posted one GitHub issue each (`issues.py:942-995`) and
fanned out one audit findings-event each (`audit_extract.py:85-98`, emitted at
`issues.py:103-130` and `__main__.py:1037-1048`).

### CANDIDATE #1

#### [VULN-SG4-001] Unbounded findings collection drives unbounded issue posting, LLM spend, and audit fan-out (CWE-400)
- **Input**: #27 (README content, 2nd-order) and #32 (LLM JSON output derived from it)
- **Class**: CWE-400: Uncontrolled Resource Consumption
- **Severity**: Medium
- **Location**: sinks at `vulnhunter-agent/agent/issues.py:942` (post loop),
  `vulnhunter-agent/agent/issues_extract.py:281-288` (no count cap on `raw_findings`),
  `vulnhunter-agent/agent/issues_extract.py:198` (no size cap on README read),
  `vulnhunter-agent/agent/audit_extract.py:85-98` (per-finding audit event),
  `vulnhunter-agent/agent/issues_dedup.py:152` (full findings list serialized into
  every dedup chunk with no per-field truncation — contrast the issue-body
  truncation at `issues_dedup.py:54,133`).
- **Gate 0 (intended behavior?)**: Posting one issue per *confirmed* finding is
  the design; an *unbounded* finding count is not. The codebase bounds the
  sibling collection — `max_open_issues = 1000` on the open-issues axis
  (`issues_fetch.py:112-117`, `config.example.toml:153`) — but has no
  equivalent bound on the findings axis. Grep for
  `max_findings|findings_limit|max_issues` across production sources returns no
  cap. The asymmetry (one axis capped, one not) indicates the missing bound is
  a defect, not a feature parameter.
- **Gate 1 (reachable?)**: Production call sites: `__main__.py:1022`
  (`extract_findings`), `__main__.py:1056` (`post_issues`), `issues.py:886`.
  Tests excluded. Reachable on both `--mode=scan` and `--no-scan --issues`.
- **Gate 2a (attacker-controlled?)**: Yes, 2nd-order. The README is produced by
  scanning the attacker-influenced repo; report fields (locations, data flows,
  root causes, PoC text) quote attacker-authored content verbatim, and the
  summary table's "Confirmed" statuses are themselves report text. Phase 1
  baseline: attacker "can cause arbitrary text to enter the issues-stage
  pipeline ... (scan-report content)". In `--no-scan --issues` mode the same
  influence persists via the published report downloaded from the publish
  destination (`issues_remote_report.py:140-152`).
- **Gate 2b (sanitization?)**: None for size/count. No cap on README size, no
  cap on findings count, no per-finding field truncation in the dedup payload
  (`_summarize_finding` at `issues_dedup.py:118-126` applies no truncation,
  unlike `_summarize_issue`). The dedup chunker (`issues_dedup.py:182-223`)
  bounds only the *issues* axis; the findings axis is re-serialized whole into
  every chunk. No defense between source and sink.
- **Gate 3 (new capability?)**: The scanned-repo owner can already cause *some*
  issues to be posted (real vulns → findings) and already consumes scan-stage
  LLM spend. The new capability is (a) an attacker-chosen *count* of GitHub
  issues created under the operator's `scan` token and security-bot identity
  (each carrying attacker-influenced title/body text, including a
  `fix_strategy` free-text field rendered as plain text), and (b) the same
  amplification in `--no-scan --issues` mode where no scan-stage spend exists
  at all — only the issues stage pays. When `issues.target_repo` /
  `--issues-target-repo` points at a central tracker repo (documented knob,
  `__main__.py:1052-1054`), the attacker posts into a repo they cannot
  otherwise write to. Business-invariant rule applies: "one issue per real
  confirmed finding" is a count-controlled behavior; unbounded inflation
  violates it.
- **Entry Point**: `python -m agent --mode=scan` (issues tail, default
  `issues.enabled=true`) or `--no-scan --issues`.
- **Data Flow**: attacker-influenced scanned repo → scan writes
  `results_dir/README.md` → `issues_extract.py:198` reads full content →
  `issues_extract.py:200-206` embeds in prompt (no envelope, no size bound) →
  `_llm.py:383-473` returns JSON → `issues_extract.py:273-288` builds N
  findings (no cap) → `issues.py:914-927` dedup (N×chunk LLM calls,
  `issues_dedup.py:152`) → `issues.py:942-995` N sequential issue POSTs under
  `BrokerTokenAuth("scan")` → `audit_extract.py:85-98` N audit events.
- **Root Cause**: The findings collection extracted from the untrusted report
  has no size constraint anywhere in the pipeline, and the extractor prompt
  trusts report text without the nonce envelope the dedup path uses — so both
  a large legitimate report and a crafted one scale issue creation, LLM cost,
  and audit volume without bound.
- **Exploitability**: Practical bound is the extracting model's single-response
  output limit (hundreds to low thousands of findings), not any codebase
  control; GitHub rate limiting is infrastructure and not counted as a defense
  (the loop retries 429s once with 30 s backoff, `issues.py:347-357`, then
  continues with remaining findings). One crafted report triggers the entire
  chain — single request, no race required.

### CROSS-CLASS (input #27)
- **Sink**: `vulnhunter-agent/agent/issues_extract.py:200-206` (extractor user
  message) and `_llm.call_json_with_fallback` at `issues_extract.py:209`.
- **Suspected class: INJ** (CWE-1427, LLM prompt injection). The README —
  attacker-influenced 2nd-order text per the dedup module's own threat comment
  ("finding text ... is attacker-controllable", `issues_dedup.py:140-146`) — is
  interpolated into the extract prompt with **no untrusted-data envelope**,
  while the dedup prompt wraps the same trust class of data in a
  nonce-delimited envelope (`issues_dedup.py:147-162`). Outcomes an INJ
  evaluator should weigh: findings inflation (feeds VULN-SG4-001) and findings
  *suppression* — steering the extractor to emit zero findings produces a
  false "clean scan — no findings detected" receipt posted and closed on the
  repo (`issues.py:890-935`, `_post_clean_scan_notice`), a forged
  security-clean signal under the operator's identity.

### SAFE (input #27, LOG sinks not covered above)
- Memory/parse: `_extract_json_block` (`_llm.py:203-246`) is a single-pass
  linear brace walker; no nested quantifiers, no ReDoS.
- Integer safety: all numeric coercion on report-derived values is Python
  arbitrary-precision (`int(raw_number)`, `n:03d` at `issues_extract.py:124-131`;
  `audit.py:149-155`) with regex validation — no CWE-190.
- Crypto: SHA-256 idempotency key (`issues_extract.py:115-121`) is a content
  hash, not a security control; no weak primitives in the stage.

---

## Input #29 — Open GitHub issues list (`issues_fetch.py:55-129`)

Trace: REST `GET /repos/{o}/{r}/issues?state=open&labels=<dedup_label>`
(`issues_fetch.py:92-99`) → `_coerce` (`issues_fetch.py:170-183`) → `OpenIssue`
list → `_key_pass` regex over bodies (`issues_dedup.py:99-115`) and
`_semantic_pass` LLM compare (`issues_dedup.py:226-336`).

### SAFE (input #29, LOG class group)
- **ReDoS**: `_KEY_RE` (`issues_dedup.py:40`) is linear — no nested quantifiers
  or overlapping alternation. No catastrophic backtracking on attacker bodies.
- **Resource bounds**: per-issue prompt payload is truncated at 4,000 chars
  (`issues_dedup.py:54,133`); the pool is capped by `max_open_issues` (default
  1000) and the cap **fails closed** — it raises `IssuesFetchError`, aborting
  the stage (`issues_fetch.py:112-117`). In-memory full bodies are bounded by
  that same cap. Minor note (not a finding): entries with a `pull_request` key
  are skipped *before* the cap check (`issues_fetch.py:108-110`), so a repo
  with many labeled open PRs paginates past the cap — but placing labeled PRs
  requires write/triage on the target repo, and the loop still terminates on
  the first short page; no unbounded work is reachable.
- **Race (check-then-act / TOCTOU)**: dedup pool is fetched
  (`issues.py:914-919`) before the post loop (`issues.py:942`), so two
  concurrent runs on the same repo can each post the same finding (duplicate
  issues). Not attacker-steerable: run scheduling is operator-only, the code
  explicitly anticipates concurrent runs (label-create 422 race is detected and
  recovered, `issues.py:262-277`), and the impact is a duplicate informational
  issue — no security invariant (count limit, balance, credential uniqueness)
  is violated. Same for the clean-scan notice path (fetch opens → comment or
  create, `issues.py:679-835`), which self-heals on the next scan per its
  documented design.
- **Key-marker forgery (logic)**: an attacker who can *edit the body of an
  issue already in the labeled pool* can plant `<!-- vulnfix-key: K -->` and
  suppress the next posting of the finding with key K (`issues_dedup.py:107-115`).
  Gate 3 eliminates as a distinct finding: entering/editing the labeled pool
  requires triage/write on the target repo, and that same principal can simply
  close or edit the agent's posted issues — identical suppression outcome via
  an existing path (`issues.py:262-277` documents the pool is plain GitHub
  state; closing an issue removes it from the `state=open` pool at
  `issues_fetch.py:94`).

### CROSS-CLASS (input #29)
- **Sink**: `vulnhunter-agent/agent/issues_dedup.py:150-155` (issue
  titles/bodies serialized into the dedup LLM prompt).
- **Suspected class: INJ** (CWE-1427). This path *is* defended: nonce envelope
  (`issues_dedup.py:147-162`), issue-number allow-list filtered to
  chunk-present numbers with bool exclusion (`issues_dedup.py:315-332`), and a
  documented residual-risk note (VULN-009). Recorded for INJ-group evaluation
  and aggregation dedup; residual steering is bounded to
  skip-posting decisions.

---

## Input #30 — GitHub repo custom properties (`repo_properties.py:83-192`)

Trace: `GET /repos/{o}/{r}/properties/values` with the `scan`-role token
(`repo_properties.py:129-143`) → `_coerce_from_payload` (`repo_properties.py:195-220`)
→ `RepoProperties.values` (attacker-controlled *values* under
operator-configured *keys*: `property_map.get(prop)` at
`repo_properties.py:216-219` only emits configured field names) →
`build_finding_event(repo_properties=...)` (`issues.py:128`) → merged into the
findings JSONL record at `audit.py:792-794` (`record[key] = value`).

### SAFE (input #30, LOG class group)
- **Cache isolation**: no authorization decision, credential, or session state
  is cached anywhere on this path. `RepoProperties` is a one-shot value object;
  `BrokerTokenAuth` deliberately re-resolves the token per request
  (`token_client.py:67-93`), so no revocation window exists on the agent side.
- **Credential scope**: the `scan` role token is used for a read on the target
  repo — same trust boundary as clone + issue listing, documented at
  `repo_properties.py:96-101`; the API host always derives from
  `config.github.host` (`_github.py:24-32`), so the token cannot be steered to
  a foreign host by the repo URL.
- **Resource exhaustion**: values are strings or comma-joined multi-select
  lists (`repo_properties.py:223-235`) bounded by GitHub's property limits; no
  unbounded allocation or iteration.
- **Crypto / prototype pollution / integer**: none applicable (plain dataclass
  string map; Python has no prototype chain).
- **Informational note (not a finding, keys not attacker-controlled)**:
  `audit.py:792-794` merges property values as *top-level* record keys, so an
  operator who maps a GitHub property to a schema field name (`status`,
  `severity`, `id`, `github_issue_url`, ...) lets the property value overwrite
  that field in the findings event. The attacker controls only values, never
  keys (`repo_properties.py:216-219`), so this is an operator-misconfiguration
  hazard, not an attacker capability. Values are JSON-encoded with newline
  escaping (`audit.py:350-369`) and basic-auth redaction, so no JSONL
  structure or log injection is possible.

---

## Input #32 — LLM JSON outputs (`_llm.py:383-473`)

Trace: `json.loads(_extract_json_block(text))` (`_llm.py:448-455`) →
extractor: `parsed["findings"]` → `_coerce_finding` (all fields
`str(...).strip()`-coerced, `issues_extract.py:149-179`) → Finding →
`render_title`/`render_body` (`issues_render.py:92-170`) → GitHub issue
POST (`issues.py:967`); dedup: `parsed["duplicates"]` → validated
(`issues_dedup.py:316-334`).

### CANDIDATE
See **VULN-SG4-001** above — the unbounded `findings` collection *is* the #32
sink reached from #27's source; recorded jointly. Fixing the count bound fixes
both inputs' flow (single finding, not two).

### SAFE (input #32, LOG class group)
- **Deserialization**: `json.loads` on model text produces plain
  dicts/lists/strings — no object reconstruction; every field is
  string-coerced (`issues_extract.py:162-175`).
- **Decision validation (logic)**: dedup `issue_numbers` are accepted only if
  `isinstance(n, int) and not isinstance(n, bool) and n in chunk_numbers`
  (`issues_dedup.py:326-332`) — bool/int confusion and out-of-chunk invention
  are both blocked; `finding_id` is only used as a dict key looked up against
  real finding IDs (`issues_dedup.py:380-387`). `finding_id_for` /
  `_short_vuln` regex-validate VULN IDs before they enter event IDs
  (`audit.py:138-155, 682-692, 699`).
- **Integer overflow**: Python arbitrary-precision ints throughout; no
  allocation sizes, array indices, or financial arithmetic derived from model
  output.
- **Crypto**: `secrets.token_hex(8)` nonce (`issues_dedup.py:147`) and
  `secrets.token_bytes(10)` ULID entropy (`audit.py:80`) are CSPRNG uses; the
  ULID monotonic increment (`audit.py:72-83`) preserves ordering without
  reducing entropy on distinct milliseconds. No hardcoded secrets, weak
  algorithms, or disabled TLS validation in the stage (`resolve_verify`
  returns a CA path or `True`, never `False` — `auth.py:37-42`).

### CROSS-CLASS (input #32)
- **Sink**: `vulnhunter-agent/agent/issues_render.py:121-170` (render_body)
  and `issues_render.py:92-95` (render_title) → GitHub issue title/body POST
  at `issues.py:327-336`.
- **Suspected class: INJ** (CWE-79). Body fields pass through
  `_sanitize_for_issue_body` (`issues_render.py:104-118`: `html.escape` +
  backslash-escaping of `` \ ` [ ] `` — context-matched for the markdown/HTML
  issue-body sink). `render_title` interpolates `cwe`/`title` **unsanitized**
  (`issues_render.py:92-95`); GitHub renders issue titles as plain text, so
  impact is low, but the INJ group should confirm that assessment.

---

## Absent-input analysis (mandatory)

- **#27 absent** (no README.md in results dir): `FileNotFoundError` at
  `issues_extract.py:196-197` → issues stage fails, exit 4 — **fails closed**.
  Zero extracted findings → clean-scan receipt path, gated by operator config
  `issues.notify_clean_scan` (`issues.py:892`), not by attacker input. No CVB.
- **#29 absent** (pool fetch error): `IssuesFetchError` propagates and aborts
  the stage (`issues.py:914-919`) — **fails closed**. Empty pool → no dedup,
  all findings posted (correct semantics). No CVB.
- **#30 absent** (no properties / fetch failure): fields resolve blank, audit
  continues (`repo_properties.py:153-190`) — properties are optional metadata,
  not a security check; there is no validation block being skipped. No CVB.
- **#32 absent** (LLM transport/parse failure): full fallback chain
  (haiku → sonnet → scan model, `issues_extract.py:208-271`;
  `issues_dedup.py:258-314`) then `LLMError` raised → stage fails, exit 4 —
  **fails closed**. Non-list `findings` → `LLMError`
  (`issues_extract.py:273-277`). No CVB.

None of the four inputs gates an authentication/authorization/session/CSRF/
rate-limit block, so no Conditional Validation Bypass findings arise from this
partition. (The stage-wide absence of inbound-caller auth is Phase 1's
documented NONE baseline and routes to NAV "Missing Auth Assessment", not LOG.)

## Completeness check

All four assigned inputs (#27, #29, #30, #32) have dispositions: #27 →
CANDIDATE (VULN-SG4-001) + CROSS-CLASS(INJ) + SAFE notes; #29 → SAFE (LOG) +
CROSS-CLASS(INJ); #30 → SAFE (LOG); #32 → CANDIDATE (joint VULN-SG4-001) +
SAFE (LOG) + CROSS-CLASS(INJ). No input was left without a disposition, and
every store boundary encountered (findings JSONL audit files, GitHub issue
state, posted issue bodies with vulnfix-key markers) was traced through its
readers (`issues_dedup.py:_key_pass` for marker reuse across scans; audit
files are terminal local outputs consumed by the operator's ingest pipeline,
outside the audited codebase).
