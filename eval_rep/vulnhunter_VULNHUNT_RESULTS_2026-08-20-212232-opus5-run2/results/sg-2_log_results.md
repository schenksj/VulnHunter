# Partition SG-2 — LOG class-group trace results

Scope: `issues.py`, `issues_extract.py`, `issues_dedup.py`, `issues_fetch.py`,
`issues_render.py`, `issues_remote_report.py`, `audit_extract.py`, `publish.py`,
`_url.py`, `_github.py`, plus traced-through shared infra (`config.py`, `_llm.py`,
`auth.py`, `runner.py`, `__main__.py`).

Class group: race conditions, cache/state isolation, credential scope,
resource exhaustion, prototype pollution (N/A — no JS in scope), crypto,
integer overflow.

---

## Candidates

### [VULN-SG2-L01] Unbounded finding count and field length → unbounded GitHub issue creation
- **Input**: AP-2 `findings[]` (LLM extractor output) and AP-3..AP-15 (per-finding string fields)
- **Class**: CWE-770 / CWE-400: Allocation of Resources Without Limits or Throttling
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues.py:934-989` (per-finding POST loop);
  originating at `vulnhunter-agent/agent/issues_extract.py:272-288`
- **Gate 0 (intended behavior?)**: Posting one issue per confirmed finding is the
  stage's purpose, so the *act* is designed. The absence of any cap is not: the
  read side is explicitly capped (`issues_fetch.py:117-122`,
  `max_open_issues` default 1000, raising `IssuesFetchError`) and the dedup prompt
  side is explicitly capped (`issues_dedup.py:52` `_ISSUE_BODY_TRUNCATION_CHARS
  = 4_000`). The write side has no counterpart. Asymmetric capping = missing
  control, not design intent.
- **Gate 1 (reachable?)**: `post_issues` is called from `__main__.py:1022` and
  `__main__.py:1056` (scan-path and `--no-scan --issues` path). 2 production
  call sites. Reachable.
- **Gate 2a (attacker-controlled?)**: `raw_findings = parsed.get("findings")`
  (`issues_extract.py:272`) is LLM output produced from
  `results_dir/README.md` (`issues_extract.py:189-193`), which the scan agent
  authored while reading the cloned repository. Per the partition threat model,
  repository content is `repo-controlled` (adversarial by definition) and the
  scan README inherits that taint (`model` trust level). Origin =
  anyone who authors a repo that gets scanned (G1 attacker).
- **Gate 2b (sanitization?)**: `issues_extract.py:279-288` drops only non-dict
  entries and entries with no `id`. `_coerce_finding` (`:153-175`) applies
  `str(...).strip()` with no length bound to any of the 12 text fields.
  `issues_render._sanitize_for_issue_body` (`issues_render.py:117-131`) HTML- and
  markdown-escapes but does not truncate — escaping actually *expands* length.
  No count cap, no per-field cap, no aggregate cap anywhere between
  `extract_findings` and `_create_issue`.
- **Gate 3 (new capability?)**: The G1 baseline is "publish a repository and get
  it scanned." The new capability is: cause the operator's `scan` GitHub token
  (`issues.py:936-939`, `BrokerTokenAuth("scan", config)`) to create an
  arbitrary number of issues, of arbitrary size, in
  `--issues-target-repo` — a repo the operator chooses and which need not be the
  scanned repo. Secondary effects: exhaustion of the operator token's GitHub
  REST secondary-rate-limit budget (each 429 costs a 30s in-band
  `asyncio.sleep`, `issues.py:48,352-356`), and unbounded dedup-prompt growth
  (`issues_dedup.py:167-176`: the full findings list is serialized into
  `boilerplate_tokens` for *every* chunk; when it exceeds the budget the code
  does not abort but falls through to `remaining = max(1_000, budget // 4)` at
  `:180-186`, so oversized findings are still sent).
- **Entry Point**: issues stage (`__main__.py:1022,1056`); also `--no-scan --issues`
  (`__main__.py:988`) where the README comes from the published report tree.
- **Data Flow**: repo file content → scan agent → `results_dir/README.md`
  (`runner.py:714` `_find_results_dir`) → `issues_extract.py:192` `readme.read_text`
  → `:195-206` `user_msg` → `_llm.call_json_with_fallback` → `:272` `raw_findings`
  (unbounded list) → `:281-288` loop, no cap → `ExtractedReport.findings` →
  `issues.py:934` `for f in extracted.findings:` → `issues_render.render_body`
  (`:961`, unbounded body) → `issues.py:967` `_create_issue` → POST
  `/repos/{owner}/{name}/issues`.
- **Root Cause**: The issues stage caps the size of everything it *reads* from
  GitHub but nothing it *writes* to GitHub; neither the number of findings nor
  the length of any finding field extracted from attacker-influenced report text
  is bounded before being turned into API calls.
- **Exploitability**: Practical but chained — the attacker must steer the scan
  agent's report generation (prompt injection via repo content is the same
  vector already tracked as the extractor/dedup CWE-1427 issues). Once the
  README lists N findings, the POST loop is fully deterministic. Recommend a
  `max_findings_per_run` cap mirroring `max_open_issues`, plus per-field
  truncation in `_coerce_finding`.

### [VULN-SG2-L02] Attacker-supplied glob pattern drives filesystem walk in `download_named_report`
- **Input**: AP-40 (`vulnhunt-results-dir` marker scraped from a GitHub issue body)
- **Class**: CWE-400: Uncontrolled Resource Consumption (glob-pattern expansion)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/issues_remote_report.py:245-250`
- **Gate 0**: Locating the named report directory is intended; accepting a
  *glob pattern* rather than a validated basename is not. The docstring at
  `:170-172` states the value is "a non-empty basename", but `:236-240` only
  checks non-emptiness — the stated invariant is not enforced.
- **Gate 1**: `download_named_report` is called from the verify path
  (`verify_runner.py` / `verify.py`); production-reachable.
- **Gate 2a**: `results_dir_name` originates from a
  `<!-- vulnhunt-results-dir: ... -->` marker in a GitHub issue body. Issue
  bodies are `unauth` per the partition trust key. Note the marker is written
  *unsanitized* by design (`issues_render.py:154-157`: "Agent-derived /
  machine-parseable fields — NOT sanitized so the footer markers stay exact"),
  and the verify path re-reads whatever is in the issue body at read time.
- **Gate 2b**: Only `if not results_dir_name` (`:236`). No character class,
  length, or shape validation before it is handed to
  `owner_dir.rglob(results_dir_name)`.
- **Gate 3**: New capability is bounded — *selection* of a foreign directory is
  blocked by the post-filter `p.is_dir() and p.name == results_dir_name`
  (`:248-250`), which a wildcard/`..` pattern can never satisfy. What remains is
  CPU/IO: a pattern such as `*/*/*/*/*/*/*/*/*` forces a combinatorial walk of
  the sparse-checkout tree inside the verify run's timeout. Path traversal
  and report-substitution are **not** achieved here.
- **Entry Point**: `--mode=verify <issue-url>`
- **Data Flow**: GitHub issue body → `vulnhunt-results-dir` marker parse →
  `download_named_report(results_dir_name=...)` → `issues_remote_report.py:236`
  (emptiness check only) → `:245` `owner_dir.rglob(results_dir_name)`.
- **Root Cause**: A value documented and reasoned about as a basename is passed
  to a glob API without being validated as one.
- **Exploitability**: Low — requires the operator to run verify against an
  attacker-authored/edited issue; impact is a slow or timed-out verify run.
  Fix: reject `results_dir_name` containing any of `*?[]/\` or `..` before the
  `rglob`, or replace `rglob` with an explicit `os.walk` + `==` comparison.

---

## Cross-class

- **CROSS-CLASS (AP-35, `issues_extract.py:195-206`, suspected class: INJ — CWE-1427)**
  The full scan README is interpolated into the extractor prompt between the
  *static, guessable* delimiters `----- BEGIN REPORT -----` /
  `----- END REPORT -----`, with no nonce and no "treat as data" system-prompt
  clause. `_EXTRACTOR_SYSTEM` (`:66-104`) contains no injection guard at all.
  This is a direct regression against the sibling dedup path, which does it
  correctly (`issues_dedup.py:129-153`: per-call `secrets.token_hex(8)` nonce
  envelope plus an explicit data-only directive in `_DEDUP_SYSTEM` at `:88-96`).
  Repo-controlled text quoted into the README can close the envelope and steer
  the extractor to omit findings (suppression), fabricate findings, or set
  arbitrary `location`/`cwe`/`root_cause` — which in turn sets `vulnfix_key`
  (`issues_extract.py:118-124`) and therefore future dedup behavior.
- **CROSS-CLASS (AP-16..AP-18, `issues_dedup.py:316-334` → `issues.py:941-957`,
  suspected class: INJ — CWE-1427 residual)**
  The model's `duplicates[]` verdict causes a finding to be silently dropped
  with no independent corroboration (no `vulnfix_key` comparison against the
  matched issue, no location comparison). The output allow-list at `:326-332`
  bounds the *issue numbers* to those present in the chunk but not the
  *decision*. Already acknowledged in-repo as residual VULN-009; recorded here
  because the suppression is a security-relevant outcome, not just a prompt
  issue.
- **CROSS-CLASS (AP-37/AP-41, `publish.py:319-329`, suspected class: NAV —
  CWE-22)** `target` is assembled from `source_owner`, `source_name`,
  `timestamp_segment`, `commit_segment`, and `results_dir.name` with no
  component validation; `commit_segment` defaults to the raw
  `source_commit_hash` string (`:238`) and `results_dir.name` comes from
  `runner._find_results_dir`. A `..` component would place the copytree
  outside `dest_clone`. Left to NAV to gate.

---

## Non-candidates

**SAFE**

- **AC-8..AC-11, AC-14 (mode flags, `--issues-target-repo`, `--notify-clean-scan`)**
  — operator-supplied; Gate 2a fails. No LOG-class sink.
- **AC-12/AC-13 (`--read-only` / `--enable-bash`, `__main__.py:846-858`)** —
  *fails closed*: `effective_read_only = True if args.read_only is None else
  args.read_only` defaults to read-only, and both directions of the
  enable-bash/read-only pairing are asserted at `:847-858` in addition to the
  parser-level check. Absent-input analysis: omitting both flags yields the
  safe (read-only, no Bash) configuration. No conditional-validation bypass.
- **AP-1 (root `parsed`)** — `issues_extract.py:272-276` type-checks
  `isinstance(parsed, dict)` and `isinstance(raw_findings, list)` and raises
  `LLMError` otherwise. Fails closed.
- **AP-57..AP-63 (open-issue `number`/`title`/`body`/`labels`/`pull_request`)**
  — `issues_fetch._coerce` (`:171-181`) coerces every field to its declared
  type; `int(raw["number"])` on a non-numeric value raises and aborts the
  stage (fail-closed). PR filtering at `:110-112` is a positive-key check.
  The dedup pool itself is **label-scoped** (`issues.py:913-918` →
  `issues_fetch.py:88-95` `params["labels"]=label`), so the `vulnfix-key`
  marker fast path (`issues_dedup.py:99-115`) only reads bodies of issues
  already carrying `dedup_label` (default `"vulnhunter"`,
  `config.py:666-668`). Applying a label requires GitHub triage permission,
  which is outside the `unauth` attacker set defined for G2/G8 — so
  marker-planting finding-suppression is **not** reachable by the modelled
  attacker. (Recorded as a note, not a finding: the control is a GitHub
  permission, not code, and would become a finding if the dedup pool were
  ever widened to unlabelled issues or to issue *comments*.)
- **AP-16..AP-18 numeric handling (`issues_dedup.py:326-332`)** — explicitly
  rejects `bool` (which subclasses `int`) before `int(n)` and intersects
  against `chunk_numbers`. Correct; the boolean-coercion trap is handled.
- **AP-64/AP-65 (`html_url`, `html_url`→number parse)** —
  `issues.py:838-853` `_issue_number_from_url` fails loud on a non-integer
  tail rather than defaulting to `0`; no fake-404-on-`/issues/0` path.
- **AP-66/AP-67 (`resp.text[:200]`/`[:300]` in error strings)** — GitHub REST
  error bodies only; no credential material. CWE-532 not reached.
- **AP-68..AP-70 (`owner_type`, `/user` login, clean-scan open list)** —
  `publish.py:108-133` requires `owner_type` to be exactly `"Organization"` or
  `"User"` and, on the `User` branch, requires `me.json()["login"] == owner`
  before creating; an unknown type raises. Fails closed on both axes.
- **AP-76 (`os.environ.copy()`, `publish.py:259-264`,
  `issues_remote_report.py:60-72`)** — the full environment (including
  `ANTHROPIC_API_KEY` / GitHub tokens) is inherited by the `git` child. This is
  the standard subprocess contract and grants no capability the parent process
  does not already hold; `GIT_TERMINAL_PROMPT=0` is added so a bad token fails
  rather than hanging. Gate 3 eliminates.
- **AP-77 (model name)** — operator config; used only as an API parameter.
- **AP-78/AP-79 (Anthropic bearer, GitHub scan/reports tokens)** —
  **Credential-scope audit passed.** Role separation is enforced end to end:
  the `scan` token is the only one used for the target repo's issues
  (`issues.py:936-939`, `issues_fetch.py:95`) and the `reports` token the only
  one used for the publish destination (`publish.py:250-254`,
  `issues_remote_report.py:107,225`). `_url.inject_token` (`_url.py:88-126`)
  refuses to attach a token unless scheme is http(s), no credentials already
  present, and `parsed.hostname.lower() == expected_host.lower()` — so a token
  cannot leak to a foreign host. `publish._validate_token_compatibility`
  (`:180-206`) independently re-checks scheme and host before any push.
  `redact()` (`_url.py:28-50`) masks basic-auth, bearer headers, token query
  params, and `ghp_/gho_/ghu_/ghs_/ghr_/github_pat_/sk-ant-` prefixes on every
  git-failure message (`publish.py:167-172`, `issues_remote_report.py:73-78`).
  The `allowed_path_prefixes=None` calls at `publish.py:250` and
  `issues_remote_report.py:107,225` target `publish.destination_repo`, which is
  operator config, not attacker-influenced — Gate 2a fails.
- **AP-80 (schema file)** — bundled, not attacker-controlled per threat model.
- **Crypto review (whole partition)** — no MD5/SHA-1/DES/RC4, no
  `random.*` for security purposes, no `verify=False`. `resolve_verify`
  (`auth.py:53-58`) returns `True` or an operator CA-bundle path; TLS
  verification can never be disabled. `secrets.token_hex(8)` (64-bit,
  `issues_dedup.py:139`) is a CSPRNG and appropriate for a per-call delimiter
  nonce. `hashlib.sha256(...)[:16]` (`issues_extract.py:118-124`) is an
  idempotency key, not a security token; input components are joined with an
  explicit `|` delimiter so delimiter-less-concatenation collisions do not
  apply, and 64 bits of prefix is adequate for the collision-resistance the
  role requires.
- **Cache/state isolation review** — `_key_pass` (`issues_dedup.py:99-115`)
  is the only cache-shaped construct. Key completeness: `vulnfix_key` covers
  `(location, cwe, root_cause)`, which is the full tuple the dedup decision is
  defined over (`_DEDUP_SYSTEM:73-79`). Collision resistance: `|`-delimited,
  see above. Revocation window: none applicable — the pool is re-fetched live
  on every run (`issues.py:913`), nothing is persisted across runs.
- **Integer-overflow review** — `int(m.group(1))` in `_canonical_vuln_id`
  (`issues_extract.py:127-135`) and `count_findings_from_disk`
  (`audit_extract.py:52-64`) run on Python arbitrary-precision ints and feed
  only `f"...{n:03d}"` formatting — no allocation size, array index, or loop
  bound. `estimate_tokens` (`_llm.py:554-556`) uses `max(1, len//4)`, and
  `_chunk_issues` (`issues_dedup.py:180-186`) floors a negative budget at
  `max(1_000, budget // 4)`, so no negative-size or zero-division path exists.
  CWE-190 not reached anywhere in the partition.
- **Prototype pollution (CWE-1321)** — not applicable; the partition is
  pure Python with no recursive merge/`setattr` on attacker-controlled keys.
  `issues_render.render_body` (`:145-165`) uses a fixed `fields` dict and
  `str.replace`, never dynamic attribute or key assignment.

**Race-condition review (all four patterns)**

- *Check-then-act — `_ensure_label` (`issues.py:219-282`)*: GET label → 404 →
  POST. **SAFE**: the lost race is explicitly handled — a 422 triggers a
  re-GET at `:265-275` and returns success when the label now exists.
- *Check-then-act — `ensure_destination_repo` (`publish.py:60-142`)*: GET repo
  → 404 → create. Concurrent runs lose the race with a non-201, which raises
  `PublishError` — fails closed, no security consequence (the repo exists
  either way and is created `private: True`). **SAFE.**
- *Check-then-act — clean-scan receipt (`issues.py:672-690` fetch → `:696`
  branch → `:762` create)*: two concurrent scans of the same target both see
  zero open receipts and both create one. **SAFE / DESIGN-INTENT**: the
  duplicate is benign (an informational receipt), the code anticipates the
  state explicitly (`:697-720` handles `len(opens) > 1` by commenting on the
  lowest-numbered issue with a deterministic tiebreak and a WARN), and the
  design docstring at `:139-160` names the self-healing contract. No invariant
  the application enforces is violated.
- *Check-then-act / TOCTOU — `_check_no_prior_results` (`runner.py:611`)
  vs. `_find_results_dir` (`runner.py:714`)*: the pre-scan guard
  (`runner.py:411-431`) fails the run closed if any `*_VULNHUNT_RESULTS_*`
  directory already exists in the clone, and `results_dir.mkdir(exist_ok=False)`
  at `:618` catches same-second collisions. The only actor able to create a
  second results dir in the window is the scan agent itself. **SAFE** at the
  LOG layer (agent steering is the INJ-class concern already recorded above).
- *Read-modify-write*: none. The issues stage holds no counter, balance, or
  mutable shared state; every decision is recomputed from a freshly fetched
  GitHub list. `publish_results` (`publish.py:208-391`) works in a per-run
  `tempfile.mkdtemp` and does `init`/`fetch`/`reset --hard FETCH_HEAD` rather
  than a read-modify-write on shared state; a concurrent push loses at the
  git level with a non-fast-forward and raises `PublishError`. **SAFE.**
- *Fire-and-forget async*: none. Every `await` in `post_issues`
  (`issues.py:934-989`) and `_post_clean_scan_notice_inner`
  (`issues.py:645-810`) is sequenced; nothing is dispatched to a task group,
  queue, or thread pool without being awaited before the summary is built.
  `asyncio.sleep` at `:355`/`:257`/`:307` is in-band backoff, not detachment.
  No security-critical operation completes after the caller observes success.
  **SAFE.**
- *Rate-limit / counter scope bypass*: no attempt counter or rate limiter is
  implemented in this partition. The retry counters (`for attempt in range(2)`)
  are per-call locals, not security controls. **N/A.**

**Resource-exhaustion review (remaining items)**

- `_chunk_issues` / `_per_issue_cost` (`issues_dedup.py:158-198`) — **SAFE** on
  the open-issues axis: bodies are truncated to 4 000 chars at `:124-129`
  *before* costing, the pool is capped at `max_open_issues`
  (`issues_fetch.py:117-122`), and a negative budget floors at
  `_MIN_PER_CHUNK_TOKEN_BUDGET`. The *findings* axis is unbounded — folded
  into VULN-SG2-L01 rather than double-counted.
- `download_latest_report` `rglob("*VULNHUNT_RESULTS*")`
  (`issues_remote_report.py:140-152`) — **SAFE**: the pattern is a hardcoded
  literal, and the tree walked is the operator's own private publish
  destination under a sparse checkout restricted to
  `/{source_owner}/{source_name}/*` (`:130-133`). `max(candidates, key=name)`
  selects among operator-written content only.
- ReDoS — every regex in the partition is linear with no nested quantifier or
  overlapping alternation: `_SCAN_DATE_RE`, `_VULN_FILE_RE`
  (`issues_extract.py:62-66`), `_KEY_RE` (`issues_dedup.py:39`),
  `_TIMESTAMP_RE` (`_github.py:16`), `_PUNCTUATION_RE` (`issues_render.py:59`),
  and the four redaction patterns (`_url.py:19-27`). The one worth noting,
  `_RAW_TOKEN_RE`, is `(prefix)[A-Za-z0-9_-]+` — a single unambiguous
  quantifier over a disjoint character class. **SAFE.**
- Recursive parsing — `_extract_json_block` (`_llm.py:202-245`) is an
  iterative single-pass brace walker (no recursion); the subsequent
  `json.loads` uses CPython's C scanner, which raises `RecursionError` on deep
  nesting rather than crashing. No XML parsing, no archive extraction anywhere
  in scope. **SAFE.**

**NO-MATCH** (traced to completion; reaches no LOG-class sink)

- AP-36 (results-dir basename), AP-38/AP-39 (poc/exploit_tests filenames,
  results-dir mtime discovery), AP-42 (issue-body template) — filename and
  path handling only; any traversal concern belongs to NAV.
- AP-81 (`[verify]` aliases/prefixes/hosts, `verify_resolve.py:100-122`) —
  operator config consumed by the verify partition, not the issues/publish
  pipeline.

---

## Coverage

43/43 assigned inputs dispositioned. 2 CANDIDATE, 3 CROSS-CLASS, remainder
SAFE / NO-MATCH. Absent-input analysis completed for the two
security-gating inputs in scope (AC-12/AC-13); both fail closed.
