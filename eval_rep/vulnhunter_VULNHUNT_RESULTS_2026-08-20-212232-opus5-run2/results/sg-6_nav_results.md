# SG-6 — NAV class trace results (harness benchmark, `python -m local_harness.benchmark.run`)

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution.

Threat model row: **G6** — all three auth fields NONE. Baseline attacker capability
(per partition file): *"publish a repository / benchmark ground-truth entry and get it
scanned. Nothing else."* Any capability beyond that is new (Gate 3).

---

## Disposition table

| # | Input | Disposition |
|---|---|---|
| H-10 | `--scan-only` | NO-MATCH (operator flag; phase selector, no authz decision) |
| H-11 | `--judge-only` | NO-MATCH (operator flag) |
| H-12 | `--tally-only` | NO-MATCH (operator flag) |
| H-13a | `--force-rescan` | SAFE-as-input, but see **VULN-001** — its *absence* is the enabling condition (absent-input analysis) |
| H-13b | `--force-rejudge` | NO-MATCH (operator flag) |
| H-14a | `--repos` | NO-MATCH (substring filter, `run.py:383`; operator-supplied, narrows scope only) |
| H-14b | `--findings` | SAFE (`run.py:391-403`) — IDs intersected against the authoritative benchmark set; unknown IDs error out |
| H-15a | `--max-workers` | NO-MATCH (int, thread pool size) |
| H-15b | `--skip-stable` | SAFE-as-input; the *store it reads* is attacker-influenced — see **VULN-001** data flow |
| H-16 | Ground-truth JSON glob → `finding["source_code"]` → `repo_url` | CROSS-CLASS (`clone.py:73,97` `git remote add` / `git clone` argv, suspected class: **INJ**) |
| H-17 | ...→ `repo_name` → `target_dir_name()` → `clone_dir` | CROSS-CLASS (`config.py:CLONE_BASE_DIR` join at `run.py:82`, then `shutil.rmtree` at `clone.py:59,89`, suspected class: **INJ** path traversal) |
| H-18a | ...→ `commit_hash` | CROSS-CLASS (`clone.py:76,105` `git fetch`/`git checkout` argv, suspected class: **INJ**) |
| H-18b | `finding_id`,`type`,`description` → judge prompt | CROSS-CLASS (`judge.py:74-86`, suspected class: **INJ** prompt injection) |
| H-19 | State JSON `results_dir` / `clone_dir` reused as paths | SAFE for NAV — values are server-generated (`find_results_dir()` returns a name confined to `clone_dir`); traversal risk is inherited from H-17, not introduced here. The *content* reached through `results_dir` is covered by VULN-001. |
| H-20 | `finding_history.json` | Second-order store; all readers traced (`get_stable_findings` → `run.py:407-418`). Attacker-influenced writes → **VULN-001** data flow (fold-in, same fix). |
| H-21 | Cloned repo content: dirs matching `_VULNHUNT_RESULTS_` | **CANDIDATE → VULN-001, VULN-002** |
| H-22 | Cloned repo content: `README.md` size gate (`>100` bytes) | **CANDIDATE → VULN-001** (same sink pair; the size gate is the entirety of the "validation") |
| H-23 | `benchmark_scan.log` JSONL `total_cost_usd`,`modelUsage` | SAFE for NAV — model text is JSON-escaped inside CLI stream events (`scan.py:239-250`, one event per line), so the model cannot forge a `type=="result"` line through its output. No authz/trust decision consumes these (report metrics only). |
| H-24 | `api_error_status` → retry decision (`scan.py:131-135`) | SAFE for NAV — same escaping argument; worst case is extra retries (availability), no security signal. |
| H-25 | scanner `README.md` → judge prompt (`judge.py:49-53,74-86`) | CROSS-CLASS (prompt injection, suspected class: **INJ**) **and** CANDIDATE for the *provenance* half → **VULN-001** |
| H-26 | judge JSON → `state["judgments"]` → tally markdown | **CANDIDATE → VULN-003**; markdown-injection half is CROSS-CLASS (`tally.py:184-185`, suspected class: **INJ/LOG**) |

Every assigned input has a disposition.

---

## Absent-input analysis (mandatory)

Inputs gating a security-critical block:

- **`--force-rescan` absent** (the default) → `run.py:162` `has_valid_results(target["clone_dir"])`
  short-circuits the scan. The "was this repo actually scanned by us?" check **fails open**:
  the *scanned repository itself* supplies the evidence that it was scanned. There is no
  `else` that denies. → **Conditional Validation Bypass, VULN-001.** (CVB findings are
  immune to Gate 0 / Gate 3 dismissal; no environment-classification env-var exception applies.)
- **`clean_prior_results()` ordering** — the cleanup that *would* have removed planted
  directories (`run.py:174-177`) runs only over `to_scan`, and the skip at `run.py:162-169`
  returns *before* a target is ever appended to `to_scan`. The defense is unreachable on
  the exploited path. Verified at `run.py:141-180`.
- **`finding["source_code"]` absent** → `KeyError` at `run.py:56`, fails closed. OK.
- **judge `finding_id` absent** → `KeyError` at `run.py:287`, fails closed (crash). OK.

## Missing Auth Assessment (all-NONE threat model)

G6 is a local CLI batch job with no endpoints and no per-principal resources: no CSRF
surface (no HTTP verbs), no IDOR surface (no request-scoped resource IDs bound to a
caller), no session/JWT/cookie handling, no outbound user-identity headers. Ground-truth
finding IDs and repo keys are **not** cross-principal resource identifiers — they select
which benchmark row to process for the single local operator, so the Resource ID Gate
resolves to "no distinct principals" rather than to a CWE-639 candidate. Confirmed no
`Can*`/`Has*Permission`/`check*Access`/`require*Role`/`authorize*` helpers exist anywhere
in `harness/local_harness/` (post-trace authorization-helper coverage audit: zero helpers
defined, so no sibling-handler asymmetry to flag).

The NAV-relevant surface here is instead **trust-signal integrity**: the harness makes
security-relevant determinations ("this repo was scanned", "this scan succeeded", "this
vulnerability was detected") from data the audited-repo attacker controls.

---

## CANDIDATES

### [VULN-001] Scanned repository can forge its own scan results (security signal spoofing / conditional validation bypass)
- **Input**: H-21 + H-22 (`_VULNHUNT_RESULTS_`-named directory and its `README.md`, both repo-controlled); second-order into H-19/H-20/H-25
- **Class**: CWE-290 (Spoofing of a security signal) + CWE-306 (Conditional Validation Bypass)
- **Severity**: **High** — the whole product of this entry point is a security verdict, and an untrusted party controls it end-to-end
- **Location**: `harness/local_harness/benchmark/run.py:162-169`; helper `harness/local_harness/scan.py:52-67`
- **Gate 0 (intended behavior?)**: **Does not apply.** The skip exists to avoid re-doing
  work, but what it skips is the security check itself (whether a scan happened). Per
  phase2_shared.md, "a feature that optionally disables validation is a vulnerability in
  the validation." Also NAV Gate-0 exemption: security-signal spoofing is exempt.
- **Gate 1 (reachable?)**: 4 production call sites of `has_valid_results` —
  `run.py:162`, `scan.py:262`, `batch/run.py:137`, `batch/run.py:138`. No test files. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes. `clone_dir` is a full checkout of an untrusted
  repository (`clone.py:56` / `run.py:110-112`). Per the partition trust key, repo content
  is *"adversarial by definition"*. The attacker commits `anything_VULNHUNT_RESULTS_x/README.md`
  (>100 bytes) at the benchmarked commit. Traced to origin: attacker's git commit → `git fetch`/
  `git checkout` (`clone.py:76-85`) → files on disk → `os.listdir` (`scan.py:56`).
- **Gate 2b (sanitization?)**: The only checks are a **substring match on the directory
  name** (`scan.py:57` `"_VULNHUNT_RESULTS_" in entry`) and a **file-size floor**
  (`scan.py:69-70` `os.path.getsize(readme) > 100`). Neither is a provenance check — no
  manifest, no signature, no comparison against the scanner's own recorded output path,
  no mtime/ownership check. A format/size validator against a trust-decision sink is an
  explicit sanitizer/sink mismatch (phase2_shared.md Gate 2b). The would-be defense
  `clean_prior_results()` (`run.py:174-177`) executes only after this branch has already
  `continue`d — verified unreachable on this path.
- **Gate 3 (new capability?)**: Baseline for G6 is "publish a repo and get it scanned."
  New capabilities obtained: (1) **suppress the scan entirely** — `claude` is never
  invoked for this target (`run.py:169` `continue` before `to_scan.append` at `run.py:180`);
  (2) **author the security report** the judge evaluates — `state["scan_targets"][key]["results_dir"]`
  (`run.py:166`) → `read_results_report()` (`run.py:266`, `judge.py:49-53`) reads the
  planted README; (3) **choose the benchmark verdict** for every finding on that repo
  (`run.py:286-299`); (4) **permanently exclude findings from future runs** — forged
  `detected: true` → `update_history()` (`finding_history.py:45-58`) → `get_stable_findings()`
  → `run.py:407-418` drops those findings from all later runs. No existing code path grants
  any of these. Affirmative outcome: a repository proves itself clean without ever being scanned.
- **Entry Point**: `python -m local_harness.benchmark.run` (default invocation, i.e. without `--force-rescan`)
- **Data Flow**:
  attacker commits `X_VULNHUNT_RESULTS_Y/README.md` in repo
  → `clone_at_commit()` `harness/local_harness/clone.py:76-85`
  → `has_valid_results(clone_dir)` `scan.py:64-70`
  → `find_results_dir()` `scan.py:52-61` (returns first `os.listdir` match — non-deterministic order)
  → `run.py:162-169` marks `status="scanned"`, records planted `results_dir`, `continue`
  → `save_state()` → `state.json`
  → `phase_judge` `run.py:262` reads `results_dir` from state
  → `read_results_report()` `judge.py:49-53`
  → judge prompt `judge.py:74-86` → `subprocess.run(["claude", ...])` `judge.py:95-101`
  → `state["judgments"][fid]` `run.py:289-299`
  → `generate_tally()` `tally.py:35-58` / `write_tally_markdown()` → `BENCHMARK_REPORT.md`
  → `update_history()` `finding_history.py:45-58` → `finding_history.json`
  → `get_stable_findings()` `finding_history.py:64-85` → `run.py:407-418` (finding permanently skipped)
- **Root Cause**: The harness treats the presence of a conventionally-named directory
  *inside the untrusted checkout* as proof that its own scanner produced it. Results
  provenance is never established; the artifact lives in the same directory the adversary
  controls.
- **Exploitability**: Trivial and reliable — two committed files, no timing, no race, no
  privilege. Single request equivalent (one push). Affects every finding for that repo.

### [VULN-002] Planted results directory masks a killed/timed-out scan as successful
- **Input**: H-21 (repo-controlled `_VULNHUNT_RESULTS_` directory)
- **Class**: CWE-290 — security signal spoofing (scan-failure suppression / audit-trail manipulation)
- **Severity**: **Medium**
- **Location**: `harness/local_harness/scan.py:260-263`
- **Gate 0**: Does not apply — the comment at `scan.py:260-261` shows the intent is to
  rescue a *genuine* race (process finished as the timer fired), but the evidence used is
  supplied by the scan target rather than by the harness.
- **Gate 1 (reachable?)**: `scan_folder` called from `scan_folder_with_retry` (`scan.py:308`),
  called from `scan_targets` (`scan.py:344`), called from `run.py:190` and `batch/run.py`.
  Production-reachable.
- **Gate 2a**: Same origin as VULN-001. Additionally reachable *without* a pre-planted
  commit: the scan subprocess runs with `--permission-mode acceptEdits` and `Bash`/`Write`
  allowed, `cwd=folder_path` (`scan.py:207-224`), so a prompt-injected scan agent can
  create the directory at runtime.
- **Gate 2b**: None — `has_valid_results` is the same name-substring + size-floor check;
  see VULN-001 Gate 2b.
- **Gate 3 (new capability?)**: Distinct from VULN-001 and requires a distinct fix
  (VULN-001's fix is in `run.py`'s skip branch; this one is in `scan.py`'s timeout
  handling — fixing either leaves the other). New capability: a repo that stalls or kills
  the scanner still reports `timed_out = False`, so `run.py:194-203` records
  `status="scanned"` instead of `scan_failed`, `scan_failures` in the tally
  (`tally.py:65`) undercounts, and the operator loses the signal that the scan never
  completed. Concretely: the attacker converts a detectable failure into a silent pass.
- **Entry Point**: `python -m local_harness.benchmark.run` (and `local_harness.batch.run`)
- **Data Flow**: repo content / injected scan agent writes `*_VULNHUNT_RESULTS_*/README.md`
  in `folder_path` → `scan.py:262 has_valid_results(folder_path)` → `timed_out = False`
  → `scan.py:266-278` cost path → `ScanResult(returncode, ...)` → `run.py:192-213` state
  → `tally.py:65` `scan_failures`.
- **Root Cause**: Timeout suppression is gated on an artifact inside the scanned tree.
- **Exploitability**: Straightforward; requires the scan to time out or be killed, which
  a hostile repo can induce (large/pathological content).

### [VULN-003] Judge-supplied `finding_id` is trusted as the record identity (judgment record forgery)
- **Input**: H-26 (judge LLM JSON output) — second-order from H-25 / H-22 repo-controlled README
- **Class**: CWE-290 — identity spoofing / attribution taken from an unverified source (record forgery)
- **Severity**: **Medium**
- **Location**: `harness/local_harness/benchmark/run.py:286-299` (specifically `:287`, `:289`)
- **Gate 0**: Not intended behavior — `findings_to_judge` (`run.py:255-260`) is the
  authoritative list the judge was asked about; nothing in the design says the judge may
  introduce new IDs. The code even *expects* the IDs to correspond, as shown by the
  `next(...)` lookup at `run.py:288` — which silently falls back to `{}` instead of rejecting.
- **Gate 1 (reachable?)**: `phase_judge` called unconditionally from `main()` (`run.py:447`)
  on the default path. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly but traceably. Chain:
  repo content → scanner README (or planted README, VULN-001) → judge prompt
  (`judge.py:74-86`) → judge model output. Per the partition trust key, model output is
  *"second-order untrusted: the model reads unauth/repo-controlled text, so its output
  inherits that taint."* Stop condition not reached — no trusted origin intervenes.
- **Gate 2b (sanitization?)**: `_parse_judge_output` (`judge.py:126-146`) only slices
  between the first `[` and last `]` and checks `isinstance(judgments, list)`. No schema
  validation, and critically **no membership check that `fid` is in `findings_to_judge`**
  (contrast `run.py:391-403`, where operator-supplied `--findings` IDs *are* validated
  against the benchmark set — the asymmetry shows the check was expected). Element type is
  not validated either.
- **Gate 3 (new capability?)**: New and distinct from VULN-001 (that one forges the report
  the judge reads; this one forges *which records the verdict is written to*, across
  benchmark files and repos — fixing one does not fix the other). Concretely: one hostile
  repo can emit judgments for finding IDs belonging to **other, unrelated repos**, and
  every such entry is counted by `generate_tally` (`tally.py:35-58` iterates *all* of
  `state["judgments"]`, not the in-scope set), inflating `detected` and `detection_rate`
  and injecting rows into `BENCHMARK_REPORT.md`. `type`/`benchmark_file` fall back to `""`
  (`run.py:295-296`), creating a bogus `"Unknown"` bucket in `by_type` (`tally.py:37`).
- **Entry Point**: `python -m local_harness.benchmark.run` (default path; also `--judge-only`)
- **Data Flow**: repo README → `judge.py:74-86` prompt → `judge.py:95-101` `claude -p`
  → `judge.py:120` `_parse_judge_output` → `judge.py:132-138` `json.loads`
  → `run.py:286` iterate → `run.py:287` `fid = judgment["finding_id"]` (unvalidated)
  → `run.py:289` `state["judgments"][fid] = {...}` → `save_state` → `state.json`
  → `tally.py:35` `for finding_id, judgment in judgments.items()` → `tally.py:60-63`
  counts → `TALLY_FILE` + `BENCHMARK_REPORT.md`.
- **Root Cause**: The identity of the record being written is taken from the untrusted
  model response rather than from the harness's own `findings_to_judge` list.
- **Exploitability**: Requires steering the judge model (prompt injection through the
  report text it is given, which VULN-001 makes fully attacker-authored). Non-deterministic,
  hence Medium rather than High.

---

## CROSS-CLASS referrals (not my class group)

- **CROSS-CLASS (H-16, `harness/local_harness/clone.py:73` and `:97`, suspected class: INJ)** —
  `parse_source_url` (`clone.py:9-20`) does `"/".join(parts[:5])` with **no scheme or host
  validation**, then passes the result as an argv element to `git remote add origin <repo_url>`
  and `git clone <repo_url> <target_dir>`. A ground-truth entry beginning with `--` is
  parsed as a git option (argument injection), and `ext::` is a git transport that executes
  a shell command. Contrast the agent-side sibling, which *does* pin the host
  (`vulnhunter-agent/agent/_url.py:114-119`). Not NAV: no authorization boundary is being
  crossed, the impact is command execution.
- **CROSS-CLASS (H-17, `harness/local_harness/clone.py:59` and `:89`, suspected class: INJ)** —
  `repo_name = parts[4]` → `target_dir_name()` (`clone.py:23-25`) → `os.path.join(CLONE_BASE_DIR, key)`
  (`run.py:82`). `..` in `repo_name` escapes `CLONE_BASE_DIR`, and the resulting path is
  passed to `shutil.rmtree()` at `clone.py:59` and `clone.py:89` — path traversal to
  arbitrary recursive deletion.
- **CROSS-CLASS (H-18a, `harness/local_harness/clone.py:76` and `:105`, suspected class: INJ)** —
  `commit_hash = parts[-1]` reaches `git fetch --depth=1 origin <commit_hash>` and
  `git checkout <commit_hash>` with **no hex validation**, unlike the agent-side sibling at
  `vulnhunter-agent/agent/clone.py:200-208` which explicitly rejects non-hex commits.
- **CROSS-CLASS (H-18b / H-25, `harness/local_harness/benchmark/judge.py:74-86`, suspected class: INJ)** —
  benchmark `description`/`type` and the entire scanner `README.md` are interpolated into
  the judge prompt with no delimiting or escaping. LLM prompt injection. (The *trust*
  consequence of this is captured above as VULN-003; the injection primitive itself is INJ.)
- **CROSS-CLASS (H-26, `harness/local_harness/tally.py:184-185` and `:210-213`, suspected class: INJ/LOG)** —
  model-authored `reasoning`, `finding_id`, `repo`, `type` are written into
  `BENCHMARK_REPORT.md` unescaped, so table/heading structure can be broken out of
  (markdown injection into an operator-facing report).

## SAFE / NO-MATCH notes

- **H-23/H-24 (`scan.py:122-169`)**: the scan log is the `claude --output-format stream-json`
  event stream, one JSON object per line, written by the harness at `scan.py:239-241`.
  Model-authored text is JSON-string-escaped inside an event, so it cannot introduce a new
  physical line carrying a forged `{"type":"result"}`. `_tail_lines` (`scan.py:38-49`) may
  yield a truncated first line, which fails `json.loads` and is skipped (`scan.py:135`,
  `scan.py:167`). No trust decision consumes these values. (Note: a prompt-injected scan
  agent holds `Bash`/`Write` in `folder_path` and could race the harness's open handle on
  `benchmark_scan.log`; the reachable impact of that is report-metric corruption, and the
  results-directory half of the same capability is already filed as VULN-002.)
- **`clean_prior_results` / `clean_incomplete_results` symlink vector**: a repo-controlled
  entry named `*_VULNHUNT_RESULTS_*` that is a symlink to a directory passes
  `os.path.isdir` (which follows symlinks), but `shutil.rmtree` refuses a symlink argument
  (`OSError`), and rmtree does not follow symlinked children. Impact is an unhandled
  exception (availability), not deletion outside the clone. Not a NAV finding.
- **No CSRF / IDOR / confused-deputy surface**: this entry point makes no authenticated
  outbound request on behalf of a user. The two outbound calls are `git` (operator's
  ambient, host-scoped credential helper) and `claude -p` (operator's own API credential);
  neither carries or asserts a third-party user identity, so there is no deputy to confuse
  and no outbound identity or security-signal header to spoof.
