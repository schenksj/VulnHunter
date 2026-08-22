# SG-2 NAV Trace Results (verify flow)

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution.

Scope note: target is a CLI (`python -m agent --mode=verify`); no HTTP server
exists, so CSRF is structurally N/A. D-0 (config.py:775-783 SyntaxError) is
honored per partition instruction: all `config.verify.*`-defined guards
(allowed_clone_hosts, token_path_prefixes, repo_aliases, size caps) are
evaluated as INACTIVE; code is otherwise audited as-written.

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 2 | CLI issue URLs | NO-MATCH |
| 3 | `--commit` SHA | NO-MATCH |
| 6 | Config TOML | NO-MATCH |
| 7 | `VULNHUNT_*` env | NO-MATCH |
| 8 | Issue-body markers (`vulnfix-key`, `results_dir`, `finding_id`) | CANDIDATE (VULN-001) + DESIGN-INTENT (CWE-345, documented) + SAFE (CWE-22 blocked) |
| 9 | Comment `repo_hint` strings | SAFE (NAV) + CROSS-CLASS x2 (INJ) |
| 11 | Timeline events / edit diffs | SAFE (NAV) + CROSS-CLASS (LOG, CWE-400 under D-0) |
| 13 | Downloaded report content | SAFE (NAV) + CROSS-CLASS (INJ, CWE-59) |
| 16 | Broker token files | NO-MATCH |
| 17 | OAuth token endpoint response | NO-MATCH |

---

## CANDIDATE

#### [VULN-001] Duplicate `vulnhunt-finding-id` across batched issues silently collapses verdict routing (one issue gets the verdict/reopen, the other gets nothing)

- **Input**: #8 — GitHub issue body marker `<!-- vulnhunt-finding-id: VULN-NNN -->` (attacker-authored issue content)
- **Class**: CWE-345 / CWE-290 — Insufficient verification of data authenticity / identity binding (user-supplied identifier used for attribution + state-change routing without uniqueness or ownership cross-check)
- **Severity**: Low
- **Location**: agent/verify.py:1104 (`by_finding = {r.markers.finding_id: r for r in records}`); collapse invisible to agent/verify.py:1069-1084 (`_verify_entry_count` compares sets)
- **Gate 0 (intended behavior?)**: No. Design §6 assumes one issue per finding per run; `_enforce_homogeneity` (verify.py:622-640) binds (owner, repo, results_dir) but deliberately nothing about finding_id uniqueness. Silent first-wins/last-wins dict collapse is not a feature.
- **Gate 1 (reachable?)**: verify.py is the production `--mode=verify` orchestrator (`agent/__main__.py:1133` → `verify_module.run_verify`). All paths modulo the global D-0 import failure that applies equally to every file in this audit.
- **Gate 2a (attacker-controlled?)**: Yes. `finding_id` comes from `extract_markers` on the (possibly reconstructed) issue body (verify_extract.py:80-82, 143). Threat model: attacker = author of a GitHub issue the operator verifies. Regex constrains shape to `VULN-\d{3}` only — value is fully attacker-chosen.
- **Gate 2b (sanitization?)**: None applicable — no uniqueness check across records. `_enforce_homogeneity` (verify.py:627-628) keys on `(owner, repo, results_dir)`, not finding_id. `fixed_ids` (verify.py:340) keeps duplicates; `_verify_entry_count` (verify.py:1076-1077) compares `set`s, so `[VULN-001, VULN-001]` passes against a single disposition entry.
- **Gate 3 (new capability?)**: Yes, beyond the documented CWE-345 accepted risk. The documented risk (verify_resolve.py:218-232) covers pointing verify at an unrelated report and skewing the LLM verdict *of the attacker's own issue's finding*. This finding is different: the attacker suppresses or redirects the **GitHub-side delivery** of a verdict computed for a *different* issue in the same run. Concretely: attacker authors and closes an issue carrying valid-shaped markers — same `vulnhunt-results-dir` as the target scan (public info), 16-hex `vulnfix-key` — and a `vulnhunt-finding-id` equal to a target issue's. If the operator batches both issues in one run and the attacker's URL sorts later in `records`, `by_finding[VULN-001]` resolves to the attacker's record: the verdict comment (verify_post.py:150) and any reopen (verify_post.py:190-192) land on the attacker's issue; the target issue silently receives nothing while the run exits 0 and audit emits a consistent single transition (verify.py:691-727). A NOT_FIXED finding on the target issue stays closed with no signal — tracker state desync hiding an unfixed vulnerability.
- **Entry Point**: `python -m agent --mode=verify <issue-urls...>` (`__main__.py:1135`)
- **Data Flow**:
  attacker issue body → `ghv.get_issue` (agent/_github_verify.py:240) → `extract_markers` (agent/verify_extract.py:109-145, finding_id regex at :80-82) → `_FetchedRecord.markers.finding_id` (agent/verify.py:591-600) → `_enforce_homogeneity` passes (agent/verify.py:622-640; finding_id not in key) → `by_finding` dict collapse (agent/verify.py:1104 — later record overwrites earlier) → `_verify_entry_count` passes (agent/verify.py:1069-1084; set compare) → `post_disposition` to exactly one issue (agent/verify.py:1143-1154 → agent/verify_post.py:150, 192) → other issue silently skipped.
- **Root Cause**: `vulnhunt-finding-id` is trusted as a unique routing key for per-issue verdict delivery, but no check enforces uniqueness across the batched records, and the downstream count check is set-based so the collapse leaves no trace.
- **Exploitability**: Requires (a) the operator to include the attacker's closed, marker-bearing issue in the same run as the target issue (consistent with the threat model: scheduler/operator batches closed issues), and (b) the attacker's record to land after the target's in CLI order (attacker cannot control order — unreliable, ~coin-flip absent scheduler knowledge). Impact bounded to issue-tracker state desync on one finding; no code or data exposure.

---

## CROSS-CLASS

1. **CROSS-CLASS** (input #13, sink agent/verify_resolve.py:252 `shutil.copytree(downloaded.path, target)`, suspected class: **INJ** — CWE-59/CWE-22). `download_named_report` (agent/issues_remote_report.py:169-284) sparse-checks-out the publish destination and returns a directory selected by the attacker-influenced `results_dir_name`; a publisher-attacker can commit a **symlink** inside that report directory pointing at an arbitrary local path (e.g. `/etc/passwd`, the agent's `config.toml` with tokens, broker token dir). `shutil.copytree` with default `symlinks=False` dereferences links and copies *target contents* into `run_dir/report/`, which the verify skill is then instructed to read — a local-file-read primitive with an exfil channel via the publicly posted verdict comment. No symlink screening exists between rglob match (issues_remote_report.py:245-249) and copytree.
2. **CROSS-CLASS** (input #9, sink agent/clone.py:44-53 `_derive_repo_name` + clone.py:83-88 reuse branch, suspected class: **INJ** — CWE-22). A URL-shaped `repo_hint` ending in `/..` (e.g. `https://github.com/org/..`) passes the host allow-list (`_hint_host` = github.com ∈ allowed); `_derive_repo_name` preserves `.` characters so the clone target becomes `<base>/..`, `target.exists()` is true (parent was mkdir'd), and `shallow_clone` returns the **parent directory** (up to `run_dir` itself for `/../..`) as the "additional repo" root handed to the skill. Capability beyond baseline appears marginal (skill already reads run_dir children) — flagging per no-match≠safe rule for the INJ agent to gate.
3. **CROSS-CLASS** (input #11, sink agent/_github_verify.py:290-330 comment accumulation / 497-540 edit accumulation, suspected class: **LOG** — CWE-400). Pagination and byte budgets (`max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`, `max_edit_total_bytes`) are supplied from `config.verify.*` at agent/verify.py:523-525, 585-590 — all config-defined, hence **INACTIVE per D-0**. As-imported (D-0) nothing runs; evaluated per partition instruction, the caps are absent and attacker comment/edit volume drives unbounded fetch+accumulation. (As-written dataclass defaults at config.py:266-270 would cap this; LOG agent to adjudicate the D-0 convention.)

---

## SAFE (NAV-class sinks only)

- **SAFE** (input #8, CWE-22 angle): `results_dir` marker → `stage_report`/`copytree`. Regex `verify_extract.py:88-92` restricts to `[A-Za-z0-9._-]+` around a literal `_VULNHUNT_RESULTS_`; `_RESULTS_DIR_FORBIDDEN` (`..`, `/`, `\`) rejected at verify_extract.py:136-140; sink-side `_contained_run_dir` (verify.py:751-764) re-asserts containment for the run dir. Absolute paths, slash variants, and `..` (incl. `....`) cannot survive; URL-encoding is moot (no decode step). Traversal blocked.
- **SAFE** (input #9, confused deputy CWE-441): additional-repo clones attach the operator scan token only via `inject_token` with `allowed_path_prefixes` (clone.py:98-103 → _url.py:116-119). Prefixes derive from `config.verify.repo_aliases` + `token_path_prefixes` (verify.py:910-912 → verify_resolve.py:103-122); under D-0 these are empty → **empty iterable denies all token attachment** (fail closed, _url.py:104 note). As-written, an attacker hint resolving via host allow-list to a non-alias owner path still receives no token (`_path_is_authorized`, _url.py:63-77). Token host-match (`parsed.hostname.lower() != expected_host.lower()`, _url.py:114) independently blocks cross-host leak. No confused-deputy capability.
- **SAFE** (input #9, security-signal spoofing): no attacker-controlled value is copied into outbound headers; `Authorization: Bearer` carries only the operator token (_github_verify.py:115-120), and comment text reaches the LLM only as neutralized data (verify.py:966-971 boundary substitution).
- **SAFE** (input #11): events/edit payloads flow only to (a) close-timestamp selection for narrative filtering (verify_extract.py:181-237) and (b) `reconstruct_original` oldest-snapshot selection (_body_reconstruct.py:72-92; missing/None diff → DiffApplyError → hard abort, fail closed). No auth decision, identity binding, or routing key is derived from event/edit fields. `commit_id` is parsed (_github_verify.py:366) but never consumed (grep: no readers) — the verify commit comes solely from operator `--commit` (clone.py:205-208 SHA regex). Tamper suppression via attacker-controlled edit visibility is not code-reachable (edit history is GitHub-server-attested GraphQL data; null-diff nodes skipped at _github_verify.py:503 only make detection *more* conservative).
- **SAFE** (input #13, NAV angle): report download binds to operator-config `publish.destination_repo` + operator `reports` token (issues_remote_report.py:211-213); attacker controls only *content* of the selected report (prompt-injection surface — content-reading is the established baseline capability, not a NAV sink). No identity/credential flow influenced by report content.

---

## NO-MATCH

- **NO-MATCH** (input #2): operator-supplied issue URLs; threat model excludes operator-adjacent control. Token destination host, target clone URL, and API base all derive from these operator values (verify.py:188-197, 306-314, 643-647) with no attacker-writable influence path.
- **NO-MATCH** (input #3): operator `--commit`; hex-SHA validated (clone.py:205-208); never derived from attacker data (`--commit` is the only source of the checkout SHA).
- **NO-MATCH** (input #6): operator TOML; supplies guard *configuration* (aliases, hosts, caps) — consumed as trusted policy, no attacker write path. D-0 syntax defect is a correctness bug, already tracked, not a NAV finding.
- **NO-MATCH** (input #7): operator env vars; same trust tier as #6 (env > TOML overlay, config.py:371-373).
- **NO-MATCH** (input #16): broker token JSON is privileged-local (external wrapper-written, token_client.py:96-112); value flows verbatim into `Authorization: Bearer` for GitHub API — no attacker control, no spoofing surface.
- **NO-MATCH** (input #17): OAuth `access_token` response from operator-configured `oauth.token_endpoint` over TLS (auth.py:80-113; `resolve_verify` defaults to system trust); presence-checked (`"access_token" not in body → raise`), expiry handled fail-refresh. No attacker path.

---

## DESIGN-INTENT

- **DESIGN-INTENT** (input #8, CWE-345 marker authenticity): `vulnfix-key`/`vulnhunt-results-dir`/narrative consumed without cryptographic binding to the finding, letting an issue-author point verify at an unrelated published report and skew the verdict. Explicitly documented accepted risk at agent/verify_resolve.py:218-232 and in the partition threat model; not re-litigated. The adjacent *new* capability found (cross-issue verdict-delivery suppression) is reported separately as VULN-001.

---

## Mandatory post-trace audits

**Absent-input / conditional-validation analysis** (all fail closed — no CVB findings):
- Missing/ malformed markers → `MarkerExtractionError` → run abort (verify_extract.py:127-130, verify.py:203-205).
- Missing scan_token → exit 3 before any fetch (verify.py:174-180); missing reports_token → `RemoteReportError` (issues_remote_report.py:199-202).
- Missing broker file → exception after one retry (token_client.py:96-102) — no silent fallback to config tokens when broker mode is set (token_client.py:57-59).
- Empty comments → pre-flight skipped, skill-side R2 net remains (verify.py:869-874; verify_refs.py:154-160).
- Empty `allowed_clone_hosts` → only operator issue host allowed (verify_resolve.py:89-99); empty `token_path_prefixes` → deny-all token attachment (_url.py:116-119). Presence-gated blocks degrade closed in every case examined.
- Multi-auth branch enumeration: single credential path (scan-role bearer) for all GitHub reads/writes; target-clone token is host-scoped by `inject_token`; no weaker-credential branch exists.

**Authorization-helper coverage audit**: N/A structure — CLI with one entry point per mode; all GitHub mutations (post_comment, reopen_issue) route through the same `make_client(scan_token)`; no sibling handlers lacking the credential path. Mass assignment: disposition JSON is schema-validated (`additionalProperties: false`, verdict enum, `issue_comment` minLength 1 — verify_disposition.schema.json) and only finding_id/verdict/issue_comment are consumed (verify.py:1107-1154). Request Body Gate (CWE-915) finds no attacker-deserialized DTO in scope; Resource ID Gate (CWE-639): issue numbers/owner/repo are operator-supplied; the only attacker-chosen selector (`results_dir`) is the documented accepted risk above.
