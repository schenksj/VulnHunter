# SG-5 NAV Trace Results (harness batch + benchmark)

Class group: NAV — CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution.
Inputs: #39-43. Entry points: EP-C (batch CLI), EP-D (benchmark CLI + analyze_misses CLI). PRODUCTION marker per partition (CLI entry points, no code-level gate).

## Structural finding (applies to all inputs)

The entire partition surface is local CLI code with **no HTTP layer**: no routes, no request bodies, no sessions, no auth middleware, no per-principal resource model, and no outbound HTTP calls carrying identity/security-signal headers (verified by grep over all 10 in-scope files: zero hits for flask/fastapi/socket/listen/requests/urllib/headers; zero auth/session/csrf/role symbols). The only principal is the local operator (full trust); "attacker" profiles per the partition threat model are content authors (#39 repo contents, #42/#43 file contents) who never invoke the CLI themselves. Consequently there are no NAV-class sinks (no authorization decision points, no identity headers, no DTO field authorization, no CSRF-token validation surface) anywhere in scope. The security-relevant flows that DO exist (attacker-influenced content reaching `git` subprocess arguments, LLM prompts, and `--add-dir` path grants) are CROSS-CLASS (INJ) and flagged below.

---

## Input #39 — REPO_LIST.txt URLs (`batch/run.py:81` → `parse_repo_list`)

**Disposition: NO-MATCH for NAV + CROSS-CLASS (INJ, low priority) + one documented-baseline note.**

Trace: `parse_repo_list()` (batch/utils.py:16-30) → `repo_target_name_from_url` (batch/run.py:73-76) → `_repo_parts_from_url` (batch/run.py:32-64) → `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, target_name)` (batch/run.py:113) → `shallow_clone(url, target_dir, ...)` (clone.py:120-149) → `subprocess.run(["git","clone","--depth","1", url, target_dir], ...)` (clone.py:136-139) → cloned folders → `scan_targets` (scan.py:320-366) → `scan_folder` (scan.py:177-280) → `Popen(["claude","-p", prompt, ...])` (scan.py:206-224).

NAV analysis:
- No authorization decision, identity field, security-signal header, or CSRF surface is reached. The URL influences only (a) the git clone argument, (b) the on-disk target directory name, (c) indirectly which content gets scanned.
- Path-safety of the derived directory name is well-enforced: `_repo_parts_from_url` restricts scheme to {http,https,ssh,git}, hostname to github.com/www.github.com (scp-style `git@github.com:` also host-checked), exactly two path components, each matching `[A-Za-z0-9._-]+` and rejected if in {"", ".", ".."} (batch/run.py:59-63). No traversal via target name.
- Resource ID Gate (CWE-639): the URL selects *which repo to clone and scan* — a work-item selector, not an authorization scope. There is exactly one principal (the operator) and no object-level ownership model to bypass. No IDOR.
- The scanned repo content flowing into a Bash-enabled `claude` session (scan.py:210 `"--allowedTools","Read","Write","Edit","Bash","Agent"`) is the partition's documented Gate 3 baseline ("the Bash-enabled sandbox is by design here") — not re-litigated by NAV.

CROSS-CLASS flags for the INJ agent:
1. **CROSS-CLASS (input #39, clone.py:137, suspected class: INJ)** — operator-curated URL string passed as a positional argument to `git clone` (list-form, no shell). Validation (github.com host + component regex) blocks `ext::` and traversal-style transports; residual vectors (URL-parser confusion such as backslash-in-authority, credentials-in-URL) appear low-value because the URL is written by the full-trust operator and cloned content is attacker-influenced regardless of host. INJ agent to make the final call.
2. Note (not a flag): `--add-dir os.path.dirname(folder_path)` (scan.py:214) widens the scan session's grant to the sibling-repos directory (`repos_being_scanned/`); moot for access control given `Bash` is unconditionally allowed (scan.py:210) — same documented baseline.

---

## Input #40 — batch CLI flags (`batch/run.py:194-211`)

**Disposition: SAFE (NAV).**

Trace: `--re-clone`/`--resume` → `shallow_clone` re-clone branch (clone.py:129-130), `clean_incomplete_results`/`has_valid_results` gating (batch/run.py:132-143, scan.py:73-93); `--max-workers` → `ThreadPoolExecutor` (scan.py:339); `--readonly` → boolean threaded to `scan_folder` → appended prompt text only (scan.py:197-201); `--upload-dir` → `collect_results` → `os.makedirs`/`shutil.rmtree(dst)`/`copytree` (batch/utils.py:33-74, rmtree targets are always `*_VULNHUNT_RESULTS_*`-named dirs under the operator-chosen destination).

- Gate 2a (attacker-controlled?): No — these are local CLI argv from the operator, the single full-trust principal (threat model: "local CLI user (full trust)"). No remote or content-derived influence reaches these flags.
- No NAV-class sink: flags gate workflow phases (resume/skip, parallelism, destination), not authentication, authorization, session validation, or CSRF checks.
- Observation passed to INJ agent (soft control, operator-controlled input, documented baseline): `--readonly` only appends a prompt instruction (scan.py:197-201); the tool allowlist at scan.py:210 unconditionally includes `Bash`/`Write`/`Edit` regardless of `readonly`. The "read-only" property is requested, not enforced — relevant to prompt-injection resistance of the scan session, not to NAV.

---

## Input #41 — benchmark CLI flags (`benchmark/run.py:348-365`)

**Disposition: SAFE (NAV).**

Trace: `--scan-only`/`--judge-only`/`--tally-only` → phase selection (benchmark/run.py:430-445); `--force-rescan`/`--force-rejudge` → skip-logic overrides (benchmark/run.py:156, 239, 258); `--repos` → substring filter on target keys (benchmark/run.py:382-386); `--findings` → `filter_targets_by_findings` + forces rescan/rejudge (benchmark/run.py:337-344, 388-403); `--max-workers` → `ThreadPoolExecutor`; `--skip-stable` → `get_stable_findings` filter (benchmark/run.py:405-419, finding_history.py:64-85).

- Gate 2a: No — local operator argv, full trust. No content-derived value reaches any flag.
- No NAV-class sink: all flags select which benchmark targets/phases run. They do not gate any authentication, authorization, session, or CSRF check (none exist). `--skip-stable` reads `finding_history.json` (a store whose writers are traced under #42) and only reduces benchmark coverage — a coverage/workflow concern, not a security boundary.

---

## Input #42 — benchmark ground truth (JSON files in `benchmark/ground_truth/`, judge.py:92 prompt)

**Disposition: NO-MATCH for NAV + CROSS-CLASS (INJ, two flags). Request Body Gate and Resource ID Gate executed — no mass assignment, no IDOR.**

Trace: `load_all_benchmarks()` (benchmark/run.py:49-66) json-loads `*.json` from BENCHMARK_DIR → `parse_source_url(finding["source_code"])` (clone.py:10-20) → `_repo_url/_repo_name/_commit_hash` → `deduplicate_targets` (benchmark/run.py:69-93) → `phase_clone` → `clone_at_commit(repo_url, commit_hash, clone_dir)` → git subprocesses (clone.py:41-117) → `phase_scan`/`phase_judge` → `judge_findings_batch(report, findings)` (judge.py:56-123) builds `prompt` embedding `results_report` (scan README, derived from scanned repo content) and `findings_text` (ground-truth descriptions) → `subprocess.run(["claude","-p", prompt, ...])` (judge.py:92-98) → `_parse_judge_output` → `state["judgments"][fid]` (benchmark/run.py:286-302) → `phase_tally` (tally.py) → reports → `update_history` → `finding_history.json`.

Mandatory gates executed:
- **Request Body Gate (CWE-915):** The findings JSON is deserialized at exactly one site (`load_all_benchmarks`). Consumers extract fixed keys (`finding_id`, `type`, `description`, `source_code`) and write to `state["judgments"]` via explicit fixed-key dict construction (benchmark/run.py:289-299) — no catch-all field copy, no `**finding` spread into a privileged model, no role-restricted fields, no higher-trust/lower-trust endpoint pair over the same type (the only other reader of the same files, `analyze_misses.py:_get_finding_description`, extracts `description` only). One numeric-key merge exists (`**({f"scan_{k}": v ...})`, benchmark/run.py:208/218) but it prefix-namespaces every imported key and the source is the CLI-generated cost event, not a request body. **No mass assignment.**
- **Resource ID Gate (CWE-639):** `finding_id` selects which work items are judged/filtered; `target key` selects a clone directory. Neither selects an authorization scope, and there is no second principal whose ownership could be violated. **No IDOR.** (The unvalidated `source_code`-derived *paths* are a different problem — flagged CROSS-CLASS below.)

CROSS-CLASS flags for the INJ agent:
1. **CROSS-CLASS (input #42, clone.py:70/75/96/104, suspected class: INJ — git argument/URL injection).** `parse_source_url` performs **zero validation** — no host, scheme, or character checks (unlike the batch path's `_repo_parts_from_url`). `repo_url = "/".join(parts[:5])` and `commit_hash = parts[-1]` flow directly into `git remote add origin <repo_url>` (clone.py:70), `git fetch --depth=1 origin <commit_hash>` (clone.py:75), `git clone <repo_url>` (clone.py:96), and `git checkout <commit_hash>` (clone.py:104). A ground-truth `source_code` of `ext::<command>...` (git transport helper executes arbitrary commands) or a `--`-prefixed commit_hash (option injection, e.g. `--upload-pack=`) reaches command execution. Directory-name safety is incidentally OK on POSIX (`repo_name`/`commit_hash` cannot contain `/` after the split). Attacker profile per partition: file content (#42) is attacker-controlled.
2. **CROSS-CLASS (input #42, judge.py:74-97, suspected class: INJ — prompt injection / benchmark integrity).** The judge prompt embeds the scan README (authored by a Bash-enabled session over attacker-influenced repo content) plus ground-truth descriptions, and the judge `claude -p` invocation (judge.py:92-98) passes **no `--allowedTools` and no `--permission-mode`**. A repo author can plant instructions in scan output that steer the judge's verdict (mark misses detected, fabricate judgment entries — `_parse_judge_output` stores any `finding_id` the model emits, and `generate_tally` counts every entry in `state["judgments"]`, so fabricated `detected:true` rows inflate the detection rate). Evaluation-signal integrity issue, not a NAV auth issue.

---

## Input #43 — analyze_misses state (`--finding`, `--state-file`, analyze_misses.py:356-360; file at `benchmark/analyze_misses.py`)

**Disposition: NO-MATCH for NAV + CROSS-CLASS (INJ). Resource ID Gate executed.**

Trace: `main()` (analyze_misses.py:354-443) json-loads `args.state_file` (attacker-influenced content per partition threat model) → misses built from `state["judgments"]` with `repo_name`, `scan_target`, and `results_dir = state["scan_targets"].get(judgment["scan_target"], {}).get("results_dir")` (analyze_misses.py:384-385, **no path validation**) → `locate_loss_phase(results_dir, ...)` reads `phase2b_output.md`, `results/*`, `phase1_output.md` under it (analyze_misses.py:142-195) → excerpts become `evidence` → `repo_dir = os.path.dirname(miss["results_dir"])` (analyze_misses.py:416) → `invoke_diagnostic` → `build_diagnostic_prompt` embeds description + evidence → `subprocess.run(["claude","-p", prompt, ..., "--allowedTools","Read","Bash(grep:*)","Bash(wc:*)","Bash(ls:*)","Bash(find:*)","Bash(head:*)","Bash(tail:*)","Bash(cat:*)", "--permission-mode","acceptEdits", "--add-dir", repo_dir, "--add-dir", results_dir, ...])` (analyze_misses.py:262-279) → output written to `miss_analysis.json` / `MISS_ANALYSIS.md`.

Mandatory gates executed:
- **Resource ID Gate (CWE-639):** `scan_target` is a store key mapping to `results_dir` — used with no validation. But there is no ownership model (single principal, local CLI); the harm of the unvalidated path is arbitrary-directory file access, i.e. a path-handling/traversal issue, not an authorization bypass between principals. Flagged CROSS-CLASS (INJ) rather than IDOR.
- `--finding` / `--state-file` flags themselves: local operator argv (full trust), selecting a filter and a file path — no NAV sink.

CROSS-CLASS flag for the INJ agent:
1. **CROSS-CLASS (input #43, analyze_misses.py:384-385 → 416 → 271-273, suspected class: INJ — arbitrary path grant / file read via attacker-influenced state).** An attacker who can influence `state.json` (threat model profile c; note the scan session itself runs with unrestricted `Bash` and can write anywhere the operator can, including the state file) controls `results_dir`: it is used unvalidated as (a) a read root for `locate_loss_phase` file reads, (b) `repo_dir = dirname(results_dir)` granted to the diagnostic `claude` session via `--add-dir` (analyze_misses.py:271-272), whose `Bash(cat:*)`/`Read` tools can then read arbitrary files under any chosen directory, with content flowing into the diagnostic prompt/response and the local report. Additionally the ground-truth `description` and file excerpts are embedded verbatim in the prompt (analyze_misses.py:233-252) — prompt injection into a credentialed agent session (INJ).

---

## Mandatory post-trace audits

### Absent-input analysis (Conditional Validation Bypass)

Checked every conditional gating a security-critical block:
- `if not urls: sys.exit(1)` (batch/run.py:82-84) and `if not folders: sys.exit(1)` (batch/run.py:127-129) — **fail closed**.
- `load_state` on corrupt JSON → "starting fresh" (benchmark/run.py:99-104) and `load_history` likewise (finding_history.py:19-22) — fail-open, but the loss is prior scan/judgment *status*, re-triggering work; no authentication, authorization, or session property is skipped. Not CVB.
- `if readonly:` (scan.py:197) — appends prompt text only; the tool allowlist (scan.py:206-216) is built unconditionally with `Bash`/`Write`/`Edit` regardless. The flag is a soft behavioral request, not an enforced control, and it is set by the full-trust operator (not attacker-omittable input). The bypass-enabling threat (repo content steering the session) is the partition's documented Bash-enabled baseline. Recorded as an observation for INJ, not a CVB.
- `if fid not in state["judgments"] or force_rejudge` (benchmark/run.py:239, 258), `if target_state.get("status") != "scanned"` (benchmark/run.py:236), `if not miss["results_dir"]` (analyze_misses.py:405) — all gate *work performed*, not security checks. Absence → skip/defer, never an authz grant.
- **No CVB candidates.** No input in this partition gates an authentication, session-validation, CSRF, or rate-limit block — none exist.

### Authentication branch enumeration

N/A — no endpoints, no authentication methods, no branching on credentials. All entry points are local CLIs behind OS process invocation.

### Authorization helper coverage (CWE-862 structural check)

Grep over the partition found zero authorization helper symbols (`Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize*`) and zero route/middleware registrations — there are no handlers to compare. The NAV severity floor for "unauthenticated management endpoint bound to a network-exposed interface" does not apply: there is no network interface (verified by grep: no socket/listen/HTTP server in scope). Local CLI invocation by the single operator is the design (Gate 0).

### Store-boundary second-order flows (all readers exhausted)

- `state.json` → readers: `load_state` (benchmark/run.py:96-104), analyze_misses main (analyze_misses.py:369). All traced: phase gating (workflow), tally (fixed-key reads), history update (fixed-key reads), and the analyze_misses `results_dir` path flow (flagged CROSS-CLASS above).
- `finding_history.json` → reader: `get_stable_findings` (finding_history.py:64-85) → `--skip-stable` filter only. Writers are judgments (LLM output over attacker-influenced scan READMEs); worst case is benchmark-coverage manipulation (a finding marked stable-detected is skipped in later runs) — evaluation integrity, tied to the #42 judge-injection flag; not a NAV security boundary.
- Scan logs (`batch_scan.log`/`benchmark_scan.log`) → readers: `extract_cost_from_log`, `is_rate_limit_failure` (scan.py:117-174), `scan_status` (batch/utils.py:99-196). Log lines are CLI-emitted JSON events; model text is embedded (JSON-escaped) inside event fields and cannot forge whole-line events; consumers use `.get()` with type-narrow semantics. Retry/429 logic and cost reporting only. No NAV sink.
- Results `README.md` → readers: `has_valid_results` (size check), `read_results_report` (judge.py:47-53) → judge prompt (flagged under #42). Exhausted.

### Completeness check

| # | Disposition |
|---|---|
| 39 | NO-MATCH (NAV) + CROSS-CLASS (INJ) clone.py:137 + baseline note |
| 40 | SAFE — operator full-trust argv; no NAV sinks; soft-`--readonly` note for INJ |
| 41 | SAFE — operator full-trust argv; no NAV sinks |
| 42 | NO-MATCH (NAV); Body+Resource ID gates executed, clean + CROSS-CLASS (INJ) clone.py:70/75/96/104 and judge.py:74-97 |
| 43 | NO-MATCH (NAV); Resource ID Gate executed + CROSS-CLASS (INJ) analyze_misses.py:384-385/416/271-273 |

All 5 inputs resolved. Zero NAV-class CANDIDATEs: the partition contains no HTTP surface, no principal/ownership model, no identity or security-signal headers, and no request-body field authorization — the NAV attack surface is structurally absent. Four CROSS-CLASS (INJ) flags recorded for the INJ agent's evaluation.
