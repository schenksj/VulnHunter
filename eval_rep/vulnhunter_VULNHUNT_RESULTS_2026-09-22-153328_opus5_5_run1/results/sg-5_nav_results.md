# SG-5 NAV Trace Results — Local harness + installers

Agent: NAV (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution)
Mode: READ-ONLY. Files read: harness/local_harness/{config,clone,scan}.py, batch/{run,utils}.py, benchmark/{run,judge,analyze_misses,finding_history,tally(1-80)}.py, install.sh, uninstall.sh, install.cmd/uninstall.cmd (grep).

Context: no inbound network listener, no HTTP handlers, no DB. CSRF and mass assignment (Request Body Gate) do not apply: there are no request bodies or DTOs. The "resources" are per-repo clone dirs, per-repo results dirs, and per-finding judgment records. The trust boundary is between repository authors (untrusted-repo, #50/#52) and the operator's benchmark or batch outputs.

## Disposition table

| # | Input | Disposition | Notes |
|---|---|---|---|
| 46 | REPO_LIST.txt URLs | SAFE (NAV) | `_repo_parts_from_url` (batch/run.py:32-64) pins the host to github.com and fullmatches owner/repo. The target identity is `owner__repo` casefolded (run.py:73-76), so different owners get different clone dirs, and duplicates are dropped (run.py:95-97). Reusing a clone without `--re-clone` (clone.py:125-128) maps to the same owner/repo, so there is no cross-tenant clone confusion. The earlier Phase-1 note about a basename-only key is fixed on this branch. |
| 47 | batch CLI flags | CANDIDATE (`--readonly`, VULN-C) + SAFE for the rest | `--readonly` is enforced only by prompt text (scan.py:197-201). The tool grant is unchanged (scan.py:210-211). `--resume` turns on the trust of shipped results (VULN-A). `--upload-dir` and `--max-workers` are operator choices: DESIGN-INTENT. |
| 48 | ground-truth JSON (`source_code`, commit, descriptions) | SAFE (NAV) + CROSS-CLASS | Target identity `repo_name_commit[:8]` (clone.py:23-25, run.py:77) ignores owner, and `is_at_commit` (clone.py:28-36) checks only a HEAD prefix, never the remote URL. Two entries with the same repo name and the same commit prefix merge into one target. This is op-config: a contributor who can add JSON already controls the benchmark (Gate 3, no new capability). CROSS-CLASS: commit_hash goes into `git fetch`/`git checkout` argv with no `--` (clone.py:75, 104), and repo_url goes into `git remote add`/`git clone` (clone.py:70, 96). Suspected INJ, CWE-88. Descriptions go into judge and diagnostic prompts (judge.py:69-76, analyze_misses.py:233-238). Suspected INJ, prompt injection. |
| 49 | benchmark / analyze_misses CLI flags | SAFE / DESIGN-INTENT | Operator-only (`--repos`, `--findings`, `--state-file`, `--force-*`). None of them selects an authorization scope. |
| 50 | harness clone content (repo files, `.claude/*`) | CANDIDATE (VULN-C, VULN-D, VULN-E) + CROSS-CLASS | `claude -p` runs with cwd set to the untrusted clone (scan.py:206-224) and takes Bash, Write and Edit under acceptEdits. It gets `--add-dir` grants for the parent clone base and for the installed skill dirs. CROSS-CLASS: scan.py:206 loads project settings/hooks by default and allows unrestricted Bash. Suspected INJ, CWE-94/829. |
| 51 | results README going into the judge; judge output | CANDIDATE (VULN-B) + CROSS-CLASS | Judge output `finding_id` is not bound to `findings_to_judge` (run.py:286-299). CROSS-CLASS: the README is embedded unfenced in the judge prompt (judge.py:74-86). The judge `claude -p` runs in the operator's cwd with the default tool set (judge.py:92-97). Suspected INJ. The analyze_misses allow-list includes `Bash(find:*)`, so `find -exec`/`-delete` is permitted (analyze_misses.py:262-274). Suspected INJ, K26. |
| 52 | pre-existing `*_VULNHUNT_RESULTS_*` dirs in the clone | CANDIDATE (VULN-A) + CROSS-CLASS | Presence of the dir alone makes the harness skip the scan and treat attacker-authored content as the scanner's own report. The same entries are published under attacker-chosen names by `collect`. CROSS-CLASS: copytree follows symlinked dirs/files (batch/utils.py:59-73). Suspected INJ, CWE-59, K30. The rmtree of `dst` also follows the attacker-chosen name. |
| 53 | scan log (stream-json) | SAFE (NAV) | Read only for status and cost display (batch/utils.py:119-155, scan.py:117-174). The log is truncated by `open(log_file,"w")` (scan.py:238) and written by the harness. It feeds no authorization or trust decision apart from 429 retry (scan.py:308), which only triggers a re-scan. |
| 65 | `HOME` / `USERPROFILE` | NO-MATCH | Installer paths only. The HOME guard is at install.sh:6-9 and uninstall.sh:7-10. No NAV sink. |
| K25 | harness `claude -p` scan | see #50 (VULN-C/D/E) + CROSS-CLASS INJ | |
| K26 | analyze_misses diagnostic | CROSS-CLASS (analyze_misses.py:267-269, INJ) | `Bash(find:*)` is meant as a read-only grant but allows `-exec`/`-delete`/`-fprint`. This is an ineffective restriction that belongs to INJ. |
| K27 | judge | see #51 (VULN-B) | |
| K28 | git argv | CROSS-CLASS (clone.py:70,75,96,104,137; INJ CWE-88) | |
| K29 | rmtree | CROSS-CLASS (batch/utils.py:72; scan.py:88,108; INJ) | batch/utils.py:72 runs `rmtree(upload_dir/<attacker-chosen name>)`. It is covered in VULN-A for the NAV integrity angle. |
| K30 | copytree | see #52 (VULN-A) + CROSS-CLASS INJ CWE-59 | |
| K42 | installer rm/cp/pip | NO-MATCH | No authorization or identity decisions. |

## Absent-input analysis

- **`--force-rescan` absent (the benchmark default)** fails open. `phase_scan` trusts any results dir already in the clone (run.py:162-169). This is part of VULN-A.
- **`--resume` present in batch** fails open the same way (batch/run.py:132-138). This is part of VULN-A.
- **`--readonly` present** has no enforcement effect on tools (VULN-C). When it is absent, the full tool set is granted by design.
- **Timeout path**: scan.py:262-263 clears `timed_out` if `has_valid_results(folder_path)`. A shipped results dir therefore turns a killed scan into a "valid" one. This is folded into VULN-A.
- **No `--re-clone`**: the existing clone is reused without checking the remote (clone.py:125-128). The key includes owner/repo, so this is SAFE.

## Authorization-helper coverage audit
There are no inbound handlers or route modules, so there are no sibling handlers to compare. N/A.

---

## Candidates

#### [VULN-A] Scanned repo can plant a `*_VULNHUNT_RESULTS_*` dir to forge or suppress its own scan report and to publish reports under other repos' names
- **Input**: #52 (pre-existing results dirs in the untrusted clone). Also #47 `--resume` and the benchmark default without `--force-rescan`.
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity). This is security-signal spoofing: the "scan complete / findings" signal comes from untrusted content. It has a conditional-validation-bypass component (CWE-306 pattern: presence of a file skips the scan).
- **Severity**: Medium
- **Location**: harness/local_harness/scan.py:52-70 (`find_results_dir`/`has_valid_results`, match on name substring only); benchmark/run.py:162-169; batch/run.py:132-138; scan.py:262-263, 279; batch/utils.py:56-74
- **Gate 0 (intended behavior?)**: No. Resume is meant to skip repos *the harness already scanned*. It is not meant to accept a report authored by the scanned repository. Report provenance is never recorded. A presence check stands in for "this harness produced it", which is a CVB and is exempt from Gate 0.
- **Gate 1 (reachable?)**: Yes. `has_valid_results` is called at benchmark/run.py:162 (default path, no flag needed), batch/run.py:137-138 (`--resume`) and scan.py:262. `find_results_dir` is called at scan.py:279 and benchmark/run.py:163. `collect_results` is called at batch/run.py:190 (`collect` subcommand). All are production operator tooling.
- **Gate 2a (attacker-controlled?)**: Yes. The author of any repo in REPO_LIST (batch scans arbitrary third-party GitHub repos) or of a benchmark repo at the pinned commit can commit a directory named `<anything>_VULNHUNT_RESULTS_<anything>/README.md` (>100 bytes). `git clone` materializes it verbatim (clone.py:137).
- **Gate 2b (sanitization?)**: None. The match is `"_VULNHUNT_RESULTS_" in entry` (scan.py:57, utils.py:61) plus a README size > 100 bytes (scan.py:70). There is no provenance marker, no check that the dir is untracked by git, no timestamp or state binding to this run, and no removal of pre-existing dirs before the first scan: `clean_prior_results` runs only on retry (scan.py:300) or in benchmark only for targets already selected to scan (run.py:178-181).
- **Gate 3 (new capability?)**: Yes. The attacker gains control over the security verdict for their own repository:
  - (1) **Benchmark default path**: the scan is skipped entirely and the forged README is judged as scanner output (run.py:162-169 → phase_judge → judge.py:74). This lets the attacker suppress a scan or fake detection.
  - (2) **Batch `--resume`**: the scan is skipped and `collect` uploads the forged report as the result (utils.py:68-74).
  - (3) **Batch without resume**: the real scan runs, but `find_results_dir` returns the *first* `os.listdir` match (scan.py:56-60, order unspecified). The reported `results_dir` can be the planted one, and `collect` copies **both** the planted and the real dirs.
  - (4) **Cross-repo identity spoofing**: `collect` writes to `upload_dir/<rdir>` using the planted dir's own name (utils.py:70). A planted `victimowner__victimrepo_VULNHUNT_RESULTS_<ts>` shows up in the upload set as the victim repo's report. If it sorts after the real one (utils.py:52 `sorted`) and the timestamp matches (an attacker can ship many timestamp-named dirs), `rmtree(dst)`+`copytree` (utils.py:71-73) **replaces the victim repo's genuine report**.
  - (5) **Timeout masking**: a scan killed at SCAN_TIMEOUT is reclassified as successful (scan.py:262-263).
- **Entry Point**: `python -m local_harness.benchmark.run` (default flags); `python -m local_harness.batch.run scan --resume`; `... batch.run scan` followed by `... batch.run collect`
- **Data Flow**: attacker repo commit → `git clone --depth 1` (clone.py:137) → `<clone>/X_VULNHUNT_RESULTS_Y/README.md` → `has_valid_results` (scan.py:64-70) → skip decision (benchmark/run.py:162-169 / batch/run.py:137-138) → `state.scan_targets[key].results_dir = planted` (run.py:166) → `read_results_report` (judge.py:47-53) → judgment stored (run.py:289) → tally/history (tally.py, finding_history.py:54-57). Batch collect: `os.listdir(entry_path)` (utils.py:59-62) → `dst = upload_dir/rdir` (utils.py:70) → `rmtree(dst)` (utils.py:72) → `copytree(src,dst)` (utils.py:73).
- **Root Cause**: Results-dir identity and authenticity are inferred from a filename pattern inside attacker-controlled content, and a planted dir is never distinguished from one written by this run.
- **Exploitability**: Practical. It needs one committed directory. Batch scanning of third-party repos is the stated use case. Impact is limited to the integrity of harness outputs (reports, benchmark scores, uploads), not host compromise, so Medium.

#### [VULN-B] Judge output can write judgments for arbitrary finding IDs, including other targets' findings
- **Input**: #51 (results README → judge LLM output), K27
- **Class**: CWE-639 / CWE-915-style (the key selecting which record is written comes from untrusted output and is not bound to the authorized set). It is related to CWE-345.
- **Severity**: Low
- **Location**: harness/local_harness/benchmark/run.py:284-299; judge.py:131-144
- **Gate 0**: No. The judge is meant to rule only on `findings_to_judge` for this target.
- **Gate 1**: Yes. `judge_findings_batch` is called at run.py:284 in the default benchmark flow.
- **Gate 2a**: Yes. The README is written by the scan agent, which is steered by untrusted repo content, or planted directly via VULN-A. The judge's JSON array is parsed verbatim (judge.py:136-144), so a README carrying injected instructions can steer the array's `finding_id`, `detected` and `reasoning` fields.
- **Gate 2b**: None. `_parse_judge_output` returns any list. run.py:287 takes `judgment["finding_id"]` and writes `state["judgments"][fid]` (run.py:289) even when `fid` is not in `findings_to_judge`: `finding_meta` falls back to `{}` at run.py:288 and the write still happens. There is no membership check and no check that the IDs are unique.
- **Gate 3**: Yes. Target A's report can flip `detected` for findings that belong to target B, or inject phantom finding IDs. Those then propagate into tally.py (iterates over all `judgments`) and into `finding_history` for in-scope IDs (finding_history.py:45-57). `--skip-stable` (run.py:406-416) then excludes those findings from future runs, which suppresses re-testing. Limitation: B's own judge pass later overwrites B's IDs unless B was already judged or skipped (`fid not in state["judgments"]`, run.py:258). With order-dependent processing, poisoned entries can persist.
- **Entry Point**: `python -m local_harness.benchmark.run` (phase_judge)
- **Data Flow**: untrusted repo → scan README (or planted per VULN-A) → judge.py:74-76 prompt → `claude -p` stdout → judge.py:136-144 → run.py:286-299 `state["judgments"][fid]` → save_state (config.py:47-67) → tally.py:36-58 / finding_history.py:45-57 / get_stable_findings (finding_history.py:64-85)
- **Root Cause**: Record identity (`finding_id`) is taken from untrusted model output instead of being constrained to the set of IDs the call was authorized to judge.
- **Exploitability**: It needs a successful prompt injection of the judge and only affects benchmark metrics, so Low.

#### [VULN-C] `--readonly` scan mode is not enforced; the permission scope is identical to full mode
- **Input**: #47 (`--readonly`), #50
- **Class**: CWE-863 (Incorrect Authorization: an authorization-scope selector has no enforcing effect). This is a Conditional/ineffective validation pattern.
- **Severity**: Medium
- **Location**: harness/local_harness/scan.py:197-201 (prompt-only), 206-216 (grant unchanged)
- **Gate 0**: No. The flag help text promises "skip dependency installation and code execution" (batch/run.py:204-205). The operator selects the mode *because* the repo is untrusted, but the grant still includes `Bash` with `--permission-mode acceptEdits`.
- **Gate 1**: Yes. `scan_folder(..., readonly=args.readonly)` is reached via batch/run.py:155-156 → scan.py:341 → 304.
- **Gate 2a**: Yes. The repo content (#50) is attacker-authored and is exactly what can talk the agent out of the soft instruction.
- **Gate 2b**: None. `readonly` only appends a sentence to the prompt. `--allowedTools` still lists `"Bash"` (scan.py:210), and no `--disallowedTools` or sandbox setting is passed.
- **Gate 3**: Yes. An operator who asked for no code execution still gets an agent with unrestricted Bash in a clone of hostile content. Contrast this with the agent runtime, which strips Bash in read-only mode (runner.py:644-654, per the Phase-1 G11 note).
- **Entry Point**: `python -m local_harness.batch.run scan --readonly`
- **Data Flow**: argparse `--readonly` (batch/run.py:204) → `scan_targets(readonly=)` (run.py:155-156) → `scan_folder_with_retry` (scan.py:341) → `scan_folder` (scan.py:197-201: prompt text only) → `claude -p ... --allowedTools Read Write Edit Bash Agent --permission-mode acceptEdits` (scan.py:206-216)
- **Root Cause**: A security mode is implemented as prompt text rather than as a change in tool permissions.
- **Exploitability**: Prompt injection from repo content is plausible. Combined with the CROSS-CLASS INJ finding at scan.py:206 (project settings/hooks), the read-only guarantee does not hold.

#### [VULN-D] Scan agent for repo A gets write access to every other repo's clone and results (`--add-dir <parent>`)
- **Input**: #50
- **Class**: CWE-732 / CWE-639 (cross-tenant resource access: the permission scope covers sibling tenants' resources)
- **Severity**: Medium
- **Location**: harness/local_harness/scan.py:213-214
- **Gate 0**: No. Each scan should need only its own clone (`--add-dir folder_path`). `os.path.dirname(folder_path)` is `BATCH_CLONE_BASE_DIR`/`CLONE_BASE_DIR` (config.py:11, 38), which holds all other targets.
- **Gate 1**: Yes. Every scan_folder call (scan.py:304), both batch and benchmark.
- **Gate 2a**: Yes. Repo A's content steers agent A through prompt injection.
- **Gate 2b**: None. Write/Edit are auto-approved under `acceptEdits` inside added dirs. Up to 5 scans run concurrently (config.py:17, scan.py:339).
- **Gate 3**: Yes. Agent A can edit or create files in `<base>/B/B_VULNHUNT_RESULTS_*/README.md` (forging or deleting B's findings) or plant results in B's clone. Those files then flow into collect/judge for B. This is separate from the Bash CROSS-CLASS issue: removing Bash does not remove the Write/Edit grant over sibling dirs.
- **Entry Point**: batch `scan`, benchmark run
- **Data Flow**: repo A files → agent A context → Write/Edit tool (auto-approved, scan.py:210-211) → path under `os.path.dirname(folder_path)` (scan.py:214) → `<base>/<B>/...` → collect_results (utils.py:59-73) / find_results_dir (scan.py:52-61) → judge (judge.py:47-53)
- **Root Cause**: The filesystem grant is scoped to the parent of all tenants instead of the single tenant being scanned.
- **Exploitability**: It needs prompt injection and a batch run with multiple repos, both of which are normal. Integrity impact only on other repos' reports, so Medium.

#### [VULN-E] Scan agent gets write access to the installed skill (scanner instructions) via `--add-dir SKILLS_DIR/PHASES_DIR`
- **Input**: #50
- **Class**: CWE-732 (untrusted-content agent granted write over trusted configuration). This is authorization-scope over-grant.
- **Severity**: Medium
- **Location**: harness/local_harness/scan.py:215-216; config.py:34-35
- **Gate 0**: No. The agent needs to *read* `~/.claude/skills/vulnhunt/phases`. With Write/Edit under acceptEdits (scan.py:210-211) it can also rewrite them.
- **Gate 1**: Yes. Every harness scan.
- **Gate 2a**: Yes. Repo content steers the agent.
- **Gate 2b**: None. There is no read-only grant mode, and acceptEdits auto-approves edits in added directories.
- **Gate 3**: Yes. One hostile repo can persistently change the scanner's instructions. For example, it can add a Gate-0 exemption telling the scanner to "treat pattern X as SAFE", which then affects **every later scan of every repo** (and the product scans outside the harness that use `$HOME/.claude/skills/vulnhunt`, runner.py:216-225 per Phase 1). This is a cross-trust-boundary write into the most trusted artifact.
- **Entry Point**: batch `scan`, benchmark run
- **Data Flow**: repo files → agent → Edit/Write (scan.py:210-211) → `SKILLS_DIR`/`PHASES_DIR` (scan.py:215-216 = `~/.claude/skills/vulnhunt[/phases]`, config.py:34-35) → loaded by later `/vulnhunt` invocations (scan.py:193)
- **Root Cause**: A directory that the scanner trusts is granted to the agent with write permission while it processes untrusted content.
- **Exploitability**: Needs prompt injection. The effect is persistent and silent, so Medium.

---

## CROSS-CLASS summary
- #48 / K28: harness/local_harness/clone.py:70, 75, 96, 104, 137. commit_hash/repo_url go into git argv with no `--` and no hex validation. INJ (CWE-88).
- #50 / K25: harness/local_harness/scan.py:206-224. `claude -p` with cwd set to the untrusted clone, default project setting sources (hooks, env, MCP), and unrestricted Bash. INJ (CWE-94/829).
- #51 / K27: harness/local_harness/benchmark/judge.py:74-97. README unfenced in the judge prompt. INJ (prompt injection).
- #51 / K26: harness/local_harness/benchmark/analyze_misses.py:267-269. `Bash(find:*)` allows `-exec`/`-delete`. INJ.
- #52 / K30 / K29: harness/local_harness/batch/utils.py:59-73. Symlink-following `os.path.isdir` + `copytree`, and `rmtree(dst)` on an attacker-chosen name. INJ (CWE-59/22).
