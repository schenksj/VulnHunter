# SG-5 NAV (Navigation/Auth) Trace Results

- **Partition**: SG-5 — local harness (batch + benchmark)
- **Agent**: NAV class group (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
- **Inputs**: #34–#37 (see `partitions/sg-5_data.md`)
- **Scope**: `harness/local_harness/**` only (`harness/tests/**` excluded)
- **Environment note**: no HTTP/web framework, no sessions, no tokens, no identities anywhere in scope (verified by grep for flask/fastapi/django/route/session/csrf/Authorization/Bearer/password/login — zero code hits; only prose in prompt text and type-maps). The only trust boundary in this partition is **scanned-repo content → harness artifacts**, which is where both NAV candidates live.

---

## Summary of dispositions

| # | Input | Disposition(s) |
|---|---|---|
| 34 | REPO_LIST.txt URLs | NO-MATCH (NAV sinks) · CROSS-CLASS (INJ) ×2 · DESIGN-INTENT (scan-agent grants) |
| 35 | Ground-truth JSON (repo_url + commit_hash) | CANDIDATE VULN-001 (repo-selection leg) · CROSS-CLASS (INJ) ×4 |
| 36 | Scan-log JSONL / judge stdout | CANDIDATE VULN-002 · CROSS-CLASS (LOG) ×2 |
| 37 | Scan README.md (judge input) | CANDIDATE VULN-001 (primary) · CROSS-CLASS (LOG) ×1 |

---

## VULN-001 — Forged scan-results directory trusted as genuine scanner output (scan-skip + judge/report spoofing)

- **Input**: #37 (scan README.md content, 2nd-order attacker-controlled) as primary; #34/#35 (attacker-chosen repo URL / ground-truth `source_code` selecting which repo content gets cloned) as the delivery vehicle
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity); NAV security-signal-spoofing family (CWE-290 — a trust decision is made on an attacker-forgeable signal)
- **Severity**: Medium (integrity-only impact on security evaluation artifacts; see adjustment notes)
- **Location**: `harness/local_harness/scan.py:52-70` (primary sink — `find_results_dir` / `has_valid_results`)

### Mechanism

The harness authenticates "this clone contains genuine scan results" using exactly two forgeable signals: a directory-name substring (`"_VULNHUNT_RESULTS_" in entry`, scan.py:59, 61) and README size (`os.path.getsize(readme) > 100`, scan.py:70). Results directories are created by the scan agent, never by the harness, so no harness-written marker, manifest, or run ID exists to distinguish agent-produced output from a directory the scanned repo simply ships inside itself. A repo owner commits `anything_VULNHUNT_RESULTS_2026-01-01/README.md` (>100 bytes) into their repo; after `clone_at_commit`/`shallow_clone` the planted directory is indistinguishable from real results.

### Data Flow

1. Repo content (attacker-owned, chosen via #34 URL or #35 `source_code`) contains a planted `*_VULNHUNT_RESULTS_*/README.md` — `clone.py:41-117` / `clone.py:120-149` clone it verbatim.
2. `benchmark/run.py:162` — `if not force_rescan and has_valid_results(target["clone_dir"])` → **True** (planted dir passes both forgeable checks, scan.py:59-70). Note this skip check runs BEFORE the cleanup loop at `benchmark/run.py:177-181`, so the planted dir is never removed on a first run.
3. `benchmark/run.py:164-168` — target marked `"status": "scanned"`, `results_dir` = planted dir, state persisted.
4. `benchmark/run.py:266` — `report = read_results_report(results_dir)` reads the planted README (`judge.py:47-53`).
5. `judge.py:69-86` — planted README text interpolated verbatim into the judge LLM prompt → verdicts (`detected` true/false) fully attacker-crafted. E.g., a README claiming "detected all benchmark findings with full data flows" yields a 100% detection scorecard without any scan ever running.
6. Verdicts → `state["judgments"]` (`benchmark/run.py:289-299`) → `tally.py:36-64` detection rate → `BENCHMARK_REPORT.md` (`tally.py:137-220`) → `finding_history.json` (`finding_history.py:29-61`) → miss-analysis prompt-tuning suggestions (`analyze_misses.py:374-386`).
7. **Batch leg**: `batch/run.py:78-79` (`--resume`) skips scanning repos whose planted dir "has valid results"; `batch/utils.py:59-74` (`collect_results`) copies every `*_VULNHUNT_RESULTS_*` dir found in a clone — planted or real — into `to_upload/`, distributing attacker-fabricated reports as genuine VulnHunter output.

### Gates

- **Gate 0 (intended behavior?)**: Not design intent. Resume/skip and results collection are designed to recognize harness/agent-produced artifacts; a scanned repo shipping a decoy results directory is an authenticity assumption the designers did not make. NAV-specific Gate 0 exemption for security-signal spoofing applies: attacker content flowing into a trust signal breaks the trust binding regardless of caller authorization.
- **Gate 1 (reachable?)**: `has_valid_results` production call sites: `benchmark/run.py:162`, `batch/run.py:78`, `scan.py:262` — all on the two shipped CLI entry points (`python -m local_harness.benchmark.run`, `python -m local_harness.batch.run`). Reachable. Default benchmark invocation (no `--force-rescan`) is vulnerable; `--force-rescan`/`--findings` set force-rescan and clean first.
- **Gate 2a (attacker-controlled?)**: Yes. Phase 1 threat model names the scanned-repo owner as an attacker profile; repo content at the pinned commit is entirely owner-controlled. #34/#35 select the repo (bring-your-own corpus may originate from a third party).
- **Gate 2b (sanitization?)**: None effective. Read the verification source: name-substring match + `getsize > 100` (scan.py:59-70). Both properties are trivially satisfiable by an attacker-created directory. No harness-written marker exists to check against (results dirs are created by the agent per the skill workflow — empirically confirmed: this audit's own results dir was agent-created). Sanitizer/sink mismatch: a "validity" heuristic cannot establish authenticity.
- **Gate 3 (new capability?)**: New outcomes beyond the Phase 1 baseline ("arbitrary scan-output content can reach the judge"): (a) the scan is **skipped entirely** — the attacker's report substitutes for a scan at zero cost and with full determinism; (b) benchmark state is marked `scanned` with a `results_dir` the harness never produced; (c) detection-rate scorecard and `BENCHMARK_REPORT.md` content forged; (d) fabricated results collected into `to_upload/` and distributed as product output (`batch/utils.py:68-74`); (e) downstream, `analyze_misses.py` turns forged "misses" into prompt-edit suggestions the operator may apply to the scanner itself.
- **Entry Point**: `python -m local_harness.benchmark.run` (default flags); `python -m local_harness.batch.run scan --resume` + `collect`.
- **Root Cause**: Scan results are authenticated by a directory-name pattern and a README size threshold — both forgeable by the scanned repo's owner — with no producer binding (harness-written marker/manifest) and no provenance check before the results gate scan-skip and judge input selection.
- **Exploitability**: High practicality. Single primitive (commit a directory), no prompt injection required, no race, works on default benchmark invocation. Impact bounded to integrity of evaluation/report artifacts (no confidentiality or availability impact), hence Medium rather than High; the `to_upload` distribution leg and prompt-tuning-steering leg are the strongest downstream effects and both still require operator trust/action.

---

## VULN-002 — Judge output accepted without validation: fabricated verdict keys, omitted findings silently dropped from scoring

- **Input**: #36 (judge subprocess stdout, 2nd-order model output steerable via #37 content)
- **Class**: CWE-20 (Improper Input Validation) / CWE-345; contains a conditional-validation-bypass analog (CWE-306 family): verdicts are recorded only for finding IDs *present* in the judge output — omitted findings skip validation entirely and vanish from scoring (fail-open), instead of erroring (fail-closed)
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/judge.py:131-151` (parse/accept) → `harness/local_harness/benchmark/run.py:286-299` (state write)

### Data Flow

1. Judge LLM stdout (steered by attacker-influenced README content per VULN-001, or by prompt injection through an agent-written README) → `judge.py:122` → `_parse_judge_output` (`judge.py:131-151`): slices first `[` to last `]`, `json.loads`, returns the list **as-is** if it is a list. No check that entries are dicts, that `finding_id` ∈ requested findings, that `detected` ∈ {true,false}, or that every requested finding has an entry.
2. `benchmark/run.py:287` — `fid = judgment["finding_id"]` (KeyError crash on malformed entries — crashes `phase_judge` mid-run) then `benchmark/run.py:289` — `state["judgments"][fid] = {...}` accepts **arbitrary attacker-chosen keys** and any `detected`/`reasoning`/`matched_finding_id` values.
3. Consumers (all second-order readers of the state store, each traced):
   - `tally.py:36-58` — iterates ALL `state["judgments"]` entries: fabricated keys become fabricated report rows; **omitted** findings never enter the tally, so the detection-rate denominator silently shrinks (inflated rate, fail-open).
   - `tally.py:180-185` — attacker-influenced `reasoning` text written verbatim into `BENCHMARK_REPORT.md`.
   - `finding_history.py:29-61` — verdicts appended to history; `get_stable_findings` (`finding_history.py:64-85`) feeds `--skip-stable`, so forged verdicts also steer which findings future runs re-test.
   - `analyze_misses.py:374-386` — forged `detected:false` entries become "misses" that drive the agentic diagnostic (`analyze_misses.py:225-252` embeds attacker-influenced evidence excerpts and scan-log paths into its prompt) whose `suggested_change` output proposes edits to the scanner's own phase prompts — an attacker-steerable path to weakening the scanner with operator approval.

### Gates

- **Gate 0**: Judging is designed to trust the judge LLM's structured verdict; accepting fabricated keys, dropping omitted findings silently, and crashing on malformed entries are not designed behaviors.
- **Gate 1**: `judge_findings_batch` has one production caller (`benchmark/run.py:284`, `phase_judge`, default benchmark flow). Reachable.
- **Gate 2a**: Judge stdout is model output whose steering input (#37 README) is attacker-controlled 2nd-order (per Phase 1: "anyone who controls a scanned repo ... via generated scan output"). Verified.
- **Gate 2b**: No validation between stdout and state write (read `judge.py:131-151`, `benchmark/run.py:286-299`). The bracket-slice parse will even swallow extraneous text around the array. Nothing constrains keys or values.
- **Gate 3**: New capability vs. VULN-001 (different sink, different fix): arbitrary state/report row injection, silent verdict omission (score inflation), judge-loop crash, and steering of `--skip-stable` and miss-analysis prompt-tuning — none of which fixing VULN-001's results-dir authenticity would prevent, since a genuine agent-written README can still carry injected steering text.
- **Entry Point**: `python -m local_harness.benchmark.run` (judge phase).
- **Root Cause**: LLM output is parsed for shape only (is it a JSON list?) and then trusted wholesale as benchmark ground truth — no membership check against requested finding IDs, no schema enforcement, no completeness check (omitted findings fail open).
- **Exploitability**: Requires the judge to be steered (2nd-order via #37), then a single response. Deterministic effect on state/tally/history.

---

## Per-input dispositions

### #34 — REPO_LIST.txt URLs (`batch/utils.py:16-30` → `urls`)

- **NO-MATCH (NAV)**: The URL flows to `repo_name_from_url` (`batch/run.py:27-32`) → `os.path.join(BATCH_CLONE_BASE_DIR, name)` (`batch/run.py:54`) → `shallow_clone` (`clone.py:120-149`) → `scan_targets`/`scan_folder`. No NAV-class construct exists on this path: no session, no identity, no ownership model, no CSRF surface (no HTTP at all). Resource ID Gate result below.
- **CROSS-CLASS (input #34, sink `clone.py:136-139`, suspected class: INJ)**: `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` — url is an unguarded argv element with no `--` separator and no option rejection (the agent-side git boundary has both; harness clone.py has neither, per the Phase 1 boundary note). A url beginning with `-`/`--` is parsed as a git option (`--upload-pack=<cmd>` → command execution under file:// / ssh transports; `--config=<k>=<v>` → persistent config injection in the clone).
- **CROSS-CLASS (input #34, sinks `batch/run.py:54` + `clone.py:125-130`, suspected class: INJ)**: `repo_name_from_url` returns the raw last path segment; a URL ending in `/..` yields name `..`, so `target_dir = BATCH_CLONE_BASE_DIR/..` escapes the base, and with `--re-clone` `shutil.rmtree(target_dir)` (`clone.py:130`) recursively deletes the parent of the clone base; `git clone` (`clone.py:137`) also writes outside the base. Path traversal → arbitrary directory destruction.
- **DESIGN-INTENT (input #34, scan-agent grant path)**: `folder_path` (derived from the URL) reaches `scan_folder`, which spawns the scanner agent with `--allowedTools Read,Write,Edit,Bash,Agent`, `--permission-mode acceptEdits`, and `--add-dir` for the folder, its **parent** (all sibling clones), `SKILLS_DIR`, and `PHASES_DIR` (`scan.py:206-224`). Evaluated as confused-deputy/excessive-privilege (CWE-250/862): Gate 0 — executing code and editing files during scans is the scanner's designed function (skill phases include dependency installation and PoC reproduction; `--readonly` at `batch/run.py:145-147` is the provided opt-out). Gate 3 — the add-dir grants (parent dir, skill/phases dirs) add no capability beyond the already-unconditional `Bash` allowance at `scan.py:210`, so the same outcomes (read sibling repos, edit skill files) are achievable via the designed toolset. Eliminated; noted for Phase 2b awareness as a hardening gap (confining `--add-dir` to the scanned folder and dropping `Write`/`Edit` on `SKILLS_DIR`/`PHASES_DIR` would not change designed function).

### #35 — Ground-truth JSON: source_code URL + commit hash (`benchmark/run.py:49-66` → `clone.py:10-20`)

- **CANDIDATE (input #35, sink `scan.py:52-70`, CWE-345)**: Repo-selection leg of **VULN-001** — the ground truth chooses which owner-controlled repo content (potentially carrying a planted results dir) enters the pipeline. See VULN-001.
- **CROSS-CLASS (input #35, sinks `clone.py:70`, `clone.py:75`, `clone.py:96`, `clone.py:104`, suspected class: INJ)**: `repo_url` and `commit_hash` are placed as unguarded argv elements: `git remote add origin <repo_url>` (:70), `git fetch --depth=1 origin <commit_hash>` (:75), `git clone <repo_url> <target_dir>` (:96), `git checkout <commit_hash>` (:104). Same option-injection family as #34 (no `--` separator, no hex-SHA regex, no option rejection in the harness, unlike the agent-side boundary).
- **SAFE (input #35, Request Body Gate — CWE-915)**: Gate executed in full. (a) Only deserializer of ground-truth finding dicts: `load_all_benchmarks` (`benchmark/run.py:49-66`); `analyze_misses.py:446-454` re-reads the same files read-only. (b) Fields: `finding_id`, `type`, `source_code`, `description` — no role/permission/status/financial/timestamp fields exist on the type. (c/d) No bulk mapper: downstream dicts are built field-by-field (`benchmark/run.py:87-92` target findings; `benchmark/run.py:130-143`, `201-219` state entries; `benchmark/run.py:289-299` judgments) — no catch-all forwarding of the deserialized object into persistence. (e) No cross-endpoint sensitive-field divergence exists. No mass-assignment candidate.
- **Note (not a candidate)**: `is_at_commit` (`clone.py:28-38`) matches only `commit_hash[:8]` via `startswith` — two distinct commits sharing an 8-hex prefix collide on the same `target_dir_name`, so a stale clone at a different commit can be reused. Practical impact is benchmark-internal wrong-content confusion with a 1-in-4-billion prefix space; recorded for completeness, not emitted.

### #36 — Scan-log JSONL events / judge stdout (`scan.py:238-253`; `judge.py:122`)

- **CANDIDATE (input #36, sink `judge.py:131-151` → `benchmark/run.py:286-299`, CWE-20/CWE-345)**: **VULN-002** (judge-output acceptance). See above.
- **CROSS-CLASS (input #36, sink `scan.py:130` → `scan.py:308-317`, suspected class: LOG)**: `is_rate_limit_failure` trusts the log's final `result` event's `api_error_status == 429`; the scan agent (steerable by scanned-repo content, and holding Write/Bash with the log file inside its cwd) can append a forged 429 result event, forcing up to `SCAN_MAX_RETRIES` full re-scans — resource exhaustion / operator cost burn (DoS).
- **CROSS-CLASS (input #36, sink `scan.py:161-169` → `benchmark/run.py:208` → `tally.py:112-126`, suspected class: LOG)**: `extract_cost_from_log` returns attacker-influenced `total_cost_usd` / token / duration fields from the same forgeable event; these are persisted into state and the benchmark report unvalidated (report/audit integrity).
- **NO-MATCH (NAV) for the remaining #36 paths**: event dicts are used for counting (`scan.py:251-253`), status classification (`batch/utils.py:144-154`), and console prints — no auth/identity/ownership decisions.

### #37 — Scan README.md (judge input) (`benchmark/judge.py:47-53` → `results_report`)

- **CANDIDATE (input #37, sinks `scan.py:52-70` + `benchmark/run.py:162-169` + `judge.py:47-53,69-86`, CWE-345)**: Primary input of **VULN-001**. See above.
- **CROSS-CLASS (input #37, sink `tally.py:184-185` (and `analyze_misses.py:248`), suspected class: LOG)**: judge `reasoning` text (steered by README content) is written verbatim into `BENCHMARK_REPORT.md`'s "Missed Findings" section, and evidence excerpts derived from results artifacts are embedded into the analyze-misses diagnostic prompt — report-content injection / second-order prompt injection into the diagnostic agent.

---

## Mandatory audits

### Request Body Gate (CWE-915)
Executed for #35 (the only deserialized structured input). Full field-by-field analysis recorded under #35 above. Result: no unfiltered mapper, no role-restricted fields, no cross-endpoint divergence → no CWE-915 candidate. Inputs #34/#36/#37 are plain strings/lists, not DTOs.

### Resource ID Gate (CWE-639)
Executed for every ID-like input: #34 URL (selects clone target), #35 `repo_url`/`commit_hash`/derived `repo_name` (each evaluated independently per gate (c)), #36/#37 (not IDs).
(a) Ownership verification: no principal model exists — both CLIs are single-user local tools acting on the operator's own filesystem; there is no per-caller authorization to enforce and no cross-principal resource. Per the Missing Auth Assessment, these are self-service initiation paths (caller IS the subject) → not CWE-639 findings.
(b) Credential attached downstream: `git` subprocesses run with the operator's ambient credentials; no user-identity forwarding exists, but likewise no downstream per-caller authorization exists to subvert — the concrete risk of attacker-chosen URLs/argv reaching git is flagged CROSS-CLASS (INJ) above. Observation for Phase 2b: attacker-chosen clone URLs cause git to authenticate to attacker-chosen hosts with ambient operator credentials; no concrete credential-disclosure mechanism is visible in the audited code (SSH auth does not disclose key material; credential helpers are host-scoped), so not emitted as a candidate.
(c) The genuine resource-binding failure in this partition — results artifacts bound to producer only by forgeable name/size signals — is captured as VULN-001.

### Missing Auth Assessment (all-NONE threat model)
`batch.run` (scan/status/collect) and `benchmark.run`: all operate on operator-local files the operator selected; no endpoint reads or mutates resources scoped to a different principal; no bearer-less identifier gates access to another principal's data. Self-service initiation → NOT CWE-306 findings. The one real cross-trust-principal surface (scanned-repo owner → harness artifacts) is VULN-001/VULN-002. The NAV severity floor for unauthenticated network-bound endpoints does not apply (local CLIs, no network interface).

### Absent-input analysis (CVB check)
- #34 absent/empty → `parse_repo_list` returns `[]` → `sys.exit(1)`; missing file → `open()` raises. Fails closed.
- #35 absent `source_code` → KeyError crash; no benchmark files → `sys.exit(1)`. Fails closed.
- #36 judge output absent/unparseable → `detected: None` error judgments (`judge.py:99-121,149-151`) — counted as errors, never as detected. Fails closed, **except** the omission case: a valid array that silently omits requested findings records nothing for them and they vanish from the tally denominator — fail-open, recorded as the CVB-analog component of VULN-002. Absent `api_error_status` → no retry (safe direction).
- #37 absent README → `detected: None` "no README.md" judgments; README ≤100 bytes → `has_valid_results` False → re-scan. Fails closed.
- No companion-input pattern (credential A validated only when companion B present) exists in scope.

### Authorization Helper Coverage (post-trace audit)
Grep for `Can*`/`Has*Permission`/`check*Access`/`require*Role`/`authorize*` and all auth constructs across `harness/local_harness/**`: zero definitions, zero invocations — so there is no sibling differential (no handler skips a helper that siblings invoke). No CORS/login/health exemptions needed. Structural CWE-862 gap: none beyond the all-NONE self-service assessment above.

### Completeness
All four inventory inputs (#34–#37) carry at least one disposition; every store reached (state.json, tally.json, finding_history.json, benchmark_scan.log, results README) had all readers enumerated and traced (benchmark/run.py, tally.py, finding_history.py, analyze_misses.py, batch/utils.py, judge.py, scan.py).
