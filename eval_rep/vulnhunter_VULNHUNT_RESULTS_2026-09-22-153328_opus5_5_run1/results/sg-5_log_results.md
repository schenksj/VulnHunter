# SG-5 LOG trace results — Local harness + installers

Class group: LOG (race conditions, cache/state isolation, credential/capability scope, resource exhaustion, prototype pollution, crypto, integer overflow).
Mode: READ-ONLY (no project code executed). Scope exclusions honoured (eval_rep/ and other results dirs not read).

Files read in full: harness/local_harness/{scan.py, clone.py, config.py}, batch/{run.py, utils.py}, benchmark/{run.py, judge.py, analyze_misses.py, finding_history.py}, tally.py (grepped), install.sh, uninstall.sh, install.cmd, uninstall.cmd (lines 1-150).

Negative sweeps (LOG sinks): no crypto/hash/random use in scope; no pickle/yaml/unsafe deserialization (json only); no JS (prototype pollution N/A); no integer-size allocation from untrusted ints (`--max-workers` op-cli only); state/history writes use `atomic_write_json` (config.py:47-67, mkstemp + os.replace) — no torn-write race; parallel scan workers write per-target log files (distinct folders) — no shared-file race; analyze_misses ThreadPoolExecutor results appended in main thread only.

## Input dispositions

| # | Disposition | Notes |
|---|---|---|
| 46 | SAFE (LOG) + CROSS-CLASS | Target identity `owner__repo` (batch/run.py:73-76) is complete (owner included, casefolded; GitHub owners cannot contain `_`, so `a__b`/`c` vs `a`/`b__c` is not realisable); duplicate URLs dropped (run.py:95-97). CROSS-CLASS(INJ, clone.py:137 via batch/run.py:40-42): scp-form check only tests `host.rsplit("@",1)[-1]=="github.com"`, so a REPO_LIST line such as `--upload-pack=<cmd>@github.com:o/r` passes validation and reaches `git clone --depth 1 <url> <dir>` without `--` → CWE-88 argument injection (op-config trust). |
| 47 | SAFE (LOG) / feeds VULN-LOG-SG5-001 | `--readonly` is prompt-only; see VULN-LOG-SG5-001. `--max-workers` op-cli, bounded by operator. `--upload-dir` op-cli. |
| 48 | CANDIDATE VULN-LOG-SG5-005 + CROSS-CLASS | Cache/clone identity `repo_name + commit[:8]` omits owner and truncates hash (clone.py:23-36, benchmark/run.py:77). CROSS-CLASS(INJ, clone.py:75 & 104): `commit_hash` (parts[-1] of ground-truth `source_code`, clone.py:18) reaches `git fetch --depth=1 origin <hash>` / `git checkout <hash>` with no `--` and no hex validation → CWE-88. |
| 49 | SAFE | op-cli filters (`--repos` substring, `--findings` set, `--state-file` path) — operator-only, no LOG sink. `--state-file` read via json.load only. |
| 50 | CANDIDATE VULN-LOG-SG5-001, VULN-LOG-SG5-002 + CROSS-CLASS | Untrusted clone content steers `claude -p` session holding Bash/Write/Edit + acceptEdits (scan.py:206-224). CROSS-CLASS(INJ, scan.py:206-224): prompt injection → unrestricted Bash on operator host, and claude CLI default setting sources load clone `.claude/settings.json` hooks/permissions/env (CWE-94/829; matches Priority Candidate 1 / AB1). |
| 51 | CANDIDATE VULN-LOG-SG5-003, VULN-LOG-SG5-004, VULN-LOG-SG5-006 + CROSS-CLASS | Results README → judge prompt (judge.py:74-97) and results/log → diagnostic agent (analyze_misses.py:262-274). CROSS-CLASS(INJ, analyze_misses.py:267-268): `Bash(find:*)` permits `find ... -exec`/`-delete`/`-fprint` → command execution from prompt-injected results (CWE-77/1427). |
| 52 | CANDIDATE VULN-LOG-SG5-003 + CROSS-CLASS | Pre-existing `*_VULNHUNT_RESULTS_*` in clone trusted as scan output. CROSS-CLASS(NAV, batch/utils.py:59-73): `os.path.isdir` follows symlinks and `shutil.copytree(src, dst)` (symlinks=False default) dereferences symlinked files inside a repo-shipped results dir → operator host files (e.g. `~/.ssh/id_rsa`, `~/.claude/.credentials.json`) copied into the upload dir (CWE-59/200). |
| 53 | SAFE (LOG, Low-impact note) | scan_status reads entire log with `f.readlines()` (batch/utils.py:130-131) while scan.py uses a bounded tail (scan.py:38-49). Log is local and operator-run; memory growth on `status` only affects the operator's own CLI → no new capability (Gate 3). JSON parsing of events is plain json.loads; values only printed. |
| 65 | SAFE (LOG) + CROSS-CLASS | HOME guard (install.sh:6-9, uninstall.sh:7-10, install.cmd:7-10) fails closed. `rm -rf "$dst"` only after `-L`/`-d` checks; no temp files / TOCTOU against other users (all under $HOME). CROSS-CLASS(INJ, install.sh:65-69): `$skill_dir` (derived from HOME) interpolated into a `python -c` source string inside single quotes → code injection if HOME contains `'` (local-only trust; Low). Note (supply chain, not LOG): VULNFIX_DEPS installed by version range with no hash pinning (install.sh:19,60). |
| K25 | CANDIDATE VULN-LOG-SG5-001, VULN-LOG-SG5-002 | see below |
| K26 | CANDIDATE VULN-LOG-SG5-004 | see below |
| K27 | CANDIDATE VULN-LOG-SG5-006, VULN-LOG-SG5-007 | see below |
| K28 | CROSS-CLASS(INJ) | clone.py:75,104,137 — argument injection; LOG aspect = VULN-LOG-SG5-005 (identity) |
| K29 | SAFE (LOG) / CROSS-CLASS(NAV) | rmtree targets are harness-derived dirs or entries in clone; Python ≥3 `shutil.rmtree` refuses a symlink root (raises OSError), caught by scan_targets exception handler (scan.py:350). Path-class concerns → NAV. |
| K30 | CANDIDATE VULN-LOG-SG5-003 (trust of forged results); CROSS-CLASS(NAV) for symlink-follow copy | also: dst = `upload_dir/<rdir>` keyed only by results-dir name (utils.py:70-73) — a repo-shipped dir named like another target's results dir (`<other>_VULNHUNT_RESULTS_<ts>`) rmtree's and replaces it (sorted order, utils.py:52) → folded into VULN-LOG-SG5-003. |
| K42 | SAFE (LOG) | see #65. |

Absent-input analysis: `--readonly` absent → full-exec mode (by design, documented). `--resume` absent → no skip of forged results in batch, but benchmark phase_scan skips on `has_valid_results` by default unless `--force-rescan` (benchmark/run.py:162-169) → fail-open default, covered by VULN-LOG-SG5-003. `results_dir` absent in judge → handled (run.py:236-252). No auth-gating inputs in this partition.

---

## Candidates

#### [VULN-LOG-SG5-001] `--readonly` scan mode is prompt-only; tool/permission grant identical to full-exec mode
- **Input**: #47 `--readonly` (batch/run.py:204-205) + #50 untrusted clone content
- **Class**: CWE-269 / CWE-250 (Credential/capability scope over-permissioning — per-branch inconsistency)
- **Severity**: High
- **Location**: harness/local_harness/scan.py:197-216
- **Gate 0 (intended behavior?)**: No. `--readonly` is documented as "Read-only scan: skip dependency installation and code execution" (batch/run.py:205). The only effect is appending a natural-language sentence (scan.py:197-201); the capability grant (`--allowedTools Read Write Edit Bash Agent`, `--permission-mode acceptEdits`) is identical in both branches. A security mode implemented only as a model instruction is a control that is conditionally absent, not a feature.
- **Gate 1 (reachable?)**: scan_folder ← scan_folder_with_retry (scan.py:304) ← scan_targets (scan.py:341) ← batch/run.py:155 (readonly=args.readonly) and benchmark/run.py:197. Production operator tooling, no env gate.
- **Gate 2a (attacker-controlled?)**: Author of any repo in REPO_LIST / benchmark ground truth controls every file in `cwd=folder_path` the agent reads (README, source comments, docs) → prompt-injection surface.
- **Gate 2b (sanitization?)**: None. No `--disallowedTools Bash`, no sandbox, no `--setting-sources` restriction, no `--strict-mcp-config`. readonly text is advisory to the same model being injected.
- **Gate 3 (new capability?)**: Yes — attacker obtains shell execution on the operator workstation (with operator's Claude credentials, git credentials, SSH keys) in a mode the operator selected specifically to prevent code execution. Baseline capability is only "author a repo that gets scanned".
- **Entry Point**: `python -m local_harness.batch.run scan --readonly`
- **Data Flow**: batch/run.py:204 `--readonly` → run.py:155-156 `scan_targets(..., readonly=args.readonly)` → scan.py:341 → scan.py:304 `scan_folder(..., readonly)` → scan.py:197-201 prompt suffix only → scan.py:206-216 `claude -p ... --allowedTools ... Bash ... --permission-mode acceptEdits` cwd=untrusted clone (scan.py:223)
- **Root Cause**: The readonly branch changes only prompt text; it should also drop `Bash`/`Write`/`Edit` (or pass `--disallowedTools Bash`, `--permission-mode default`) and restrict setting sources.
- **Exploitability**: Practical — indirect prompt injection against an agent that is told to read the whole repo; payload lives in repo files. Probabilistic success per scan, but repeatable.

#### [VULN-LOG-SG5-002] Each scan session is granted access to the parent directory holding all other concurrent targets' clones and results
- **Input**: #50 untrusted clone content
- **Class**: CWE-668 (Exposure of resource to wrong sphere) / cache-state isolation failure between tenants (targets)
- **Severity**: Medium
- **Location**: harness/local_harness/scan.py:213-214 (`--add-dir folder_path`, `--add-dir os.path.dirname(folder_path)`)
- **Gate 0 (intended behavior?)**: No. Results are written inside the clone (find_results_dir looks only in `clone_dir`, scan.py:52-61); the parent dir grant is not needed for any feature. It is `BATCH_CLONE_BASE_DIR` (config.py:38) or `CLONE_BASE_DIR` (config.py:11), which contain every other target.
- **Gate 1 (reachable?)**: Same call chain as VULN-LOG-SG5-001; every scan.
- **Gate 2a (attacker-controlled?)**: Repo author via prompt injection in scanned files.
- **Gate 2b (sanitization?)**: None. `acceptEdits` auto-approves Write/Edit in added dirs. Scans run up to 5 in parallel (config.py:17, scan.py:339).
- **Gate 3 (new capability?)**: Yes — repo A's injected agent can Edit/Write repo B's clone (plant code/prompt injections that B's concurrent scan reads) or overwrite B's `*_VULNHUNT_RESULTS_*/README.md` (suppress findings in a victim target's report, which is then collected/uploaded and judged). Cross-target integrity violation. Separate fix from 001 (remove parent add-dir) and remains even if Bash is removed.
- **Entry Point**: batch/run.py scan; benchmark/run.py
- **Data Flow**: batch/run.py:113 target_dir=BATCH_CLONE_BASE_DIR/<name> → scan.py:341 → scan.py:213-214 add-dir parent → claude Write/Edit (acceptEdits, scan.py:211) on sibling targets
- **Root Cause**: Over-broad directory grant (parent of all targets) instead of the single target directory.
- **Exploitability**: Moderate — requires prompt injection success and concurrent/sequential scans sharing the base dir (default configuration).

#### [VULN-LOG-SG5-003] Pre-existing `*_VULNHUNT_RESULTS_*` directories shipped in a scanned repo are trusted as genuine scan output (skip, success override, collection, judging)
- **Input**: #52 (repo-shipped results dir), #51
- **Class**: CWE-345 (Insufficient verification of data authenticity) / state-trust logic flaw (fail-open skip)
- **Severity**: Medium
- **Location**: harness/local_harness/scan.py:52-70 (find_results_dir/has_valid_results), scan.py:262-263 (timeout override), batch/run.py:132-138 (`--resume` skip), benchmark/run.py:162-169 (default skip without `--force-rescan`), batch/utils.py:59-73 (collect all matching dirs, dst keyed by name only)
- **Gate 0 (intended behavior?)**: No. Resume is meant to skip targets *the harness* already scanned; there is no marker binding a results dir to a harness run (no timestamp check vs clone time, no log `result` event correlation, no git-untracked check).
- **Gate 1 (reachable?)**: has_valid_results called at batch/run.py:137-138, benchmark/run.py:162, scan.py:262; find_results_dir at scan.py:279, benchmark/run.py:163; collect_results at batch/run.py:190. All production operator paths.
- **Gate 2a (attacker-controlled?)**: Repo author commits `anything_VULNHUNT_RESULTS_x/README.md` (>100 bytes). Git clone reproduces it in the clone root.
- **Gate 2b (sanitization?)**: Only a size check (README > 100 bytes). `find_results_dir` returns the first `os.listdir` match (arbitrary order) so even after a real scan the attacker's dir may be selected (scan.py:56-60 → benchmark/run.py:204 results_dir → judge). benchmark `clean_prior_results` (run.py:178-179) runs only for targets already chosen to scan — i.e. after the skip decision.
- **Gate 3 (new capability?)**: Yes — repo author suppresses the real scan (benchmark default, batch `--resume`), forges the report that is judged (benchmark/run.py:266 → judge) and collected for upload (utils.py:68-74), converts a timed-out/killed scan into a "success" (scan.py:262-263), and via name collision in the upload dir (utils.py:70-73, `rmtree(dst)` then copytree) can replace another target's collected report. Detection-suppression / report forgery on a security scanner.
- **Entry Point**: batch/run.py scan --resume / collect; benchmark/run.py (default)
- **Data Flow**: git clone (clone.py:137 / 96) → clone root contains attacker dir → scan.py:56-60 listdir match → scan.py:70 size>100 → benchmark/run.py:162-168 status="scanned", results_dir=attacker dir → run.py:266 read_results_report → judge; batch: run.py:137-138 skip → utils.py:59-73 copytree to upload dir
- **Root Cause**: Results-dir discovery trusts any directory whose *name* matches the pattern inside attacker-controlled content, with no provenance binding to the harness's own run.
- **Exploitability**: High practicality, trivially deterministic (commit a directory). Impact bounded to scanner-result integrity.

#### [VULN-LOG-SG5-004] Miss-diagnostic agent granted `Bash(find:*)` and `acceptEdits` for a read-only analysis of untrusted artifacts
- **Input**: #51 (results dir + scan log content from untrusted-repo scan), K26
- **Class**: CWE-250 / CWE-269 (capability scope over-permissioning)
- **Severity**: High
- **Location**: harness/local_harness/benchmark/analyze_misses.py:262-274
- **Gate 0 (intended behavior?)**: No. The diagnostic's stated purpose is to read results/logs/prompts and emit JSON (system prompt analyze_misses.py:43-68). `find:*` wildcard permits `-exec`, `-execdir`, `-ok`, `-delete`, `-fprint`; `acceptEdits` auto-approves file edits in the four added dirs (repo, results, skill/phases, ground truth) — including the scanner's own prompt files and the ground-truth answer key. Neither is needed; the parallel read-only commands (grep/cat/head) are scoped identically, so `find` is the over-permissioned branch.
- **Gate 1 (reachable?)**: invoke_diagnostic ← _analyze_one (analyze_misses.py:418) ← main executor (analyze_misses.py:429-432); production `python -m local_harness.benchmark.analyze_misses`.
- **Gate 2a (attacker-controlled?)**: The agent is instructed to read `benchmark_scan.log` (which echoes scanned repo content) and the results dir inside the untrusted clone (repo_dir = dirname(results_dir), analyze_misses.py:416) — and per VULN-LOG-SG5-003 the results dir itself may be attacker-shipped.
- **Gate 2b (sanitization?)**: None — no untrusted-content fencing in the prompt, no `--disallowedTools`, no sandbox.
- **Gate 3 (new capability?)**: Yes — command execution on the operator host (`find . -exec sh -c '...' \;`) and tampering with skill/phases prompt files or ground truth (acceptEdits) from repo content.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**: state judgments (detected=False) → analyze_misses.py:384-386 results_dir → :416 repo_dir → :258 build_diagnostic_prompt (paths to untrusted log/results) → :262-274 `claude -p ... --allowedTools ... "Bash(find:*)" ... --permission-mode acceptEdits --add-dir repo_dir ...` → agent reads injected content → `find -exec`
- **Root Cause**: Wildcard-scoped `find` permission and edit-accepting permission mode on an agent whose inputs are untrusted.
- **Exploitability**: Requires successful prompt injection; the agent is explicitly told to grep/read the attacker-influenced log. Practical. (CROSS-CLASS INJ also flagged for the exec itself.)

#### [VULN-LOG-SG5-005] Benchmark clone/target identity omits owner and truncates commit to 8 hex chars; reuse check is 8-char prefix
- **Input**: #48 ground-truth `source_code`
- **Class**: CWE-706 / cache-key incompleteness (collision)
- **Severity**: Low
- **Location**: harness/local_harness/clone.py:23-25 (`f"{repo_name}_{commit_hash[:8]}"`), clone.py:36 (`startswith(commit_hash[:8])`), benchmark/run.py:77-86 (dedupe key)
- **Gate 0**: Not intended; key is meant to identify a unique (repo, commit) pair (docstring run.py:70).
- **Gate 1**: deduplicate_targets called at run.py:379; clone_at_commit at run.py:124. Production.
- **Gate 2a**: Contributor of a ground-truth JSON (op-config, "may be contributed" per Phase 1) or an upstream repo owner who can mint commits.
- **Gate 2b**: None. Two entries `orgA/app/tree/<h1>` and `orgB/app/tree/<h2>` with equal 8-hex prefix (≈2^32 SHA-1 work to mint deliberately; also any empty/short hash gives `startswith("")`) collapse to one key: second entry's findings are attached to the first repo's clone (run.py:87-92), and an existing clone at a different full commit sharing the prefix is reused (clone.py:51-54).
- **Gate 3**: Benchmark integrity only — findings judged against the wrong source tree (false detection/miss). No host capability.
- **Entry Point**: benchmark/run.py
- **Data Flow**: ground_truth/*.json → run.py:61 parse_source_url → run.py:77 target_dir_name → run.py:78 dedupe → run.py:84 clone_dir → clone.py:51-54 reuse on prefix match
- **Root Cause**: Truncated, owner-less cache key and prefix equality check.
- **Exploitability**: Low; requires contributed ground truth or deliberate prefix collision.

#### [VULN-LOG-SG5-006] Judge output finding IDs not bound to the requested batch — forged judgments for other targets persist and poison history/--skip-stable
- **Input**: #51 (README → judge LLM output)
- **Class**: CWE-345 / state-isolation failure (cross-target cache poisoning); CWE-20
- **Severity**: Low
- **Location**: harness/local_harness/benchmark/run.py:286-299; judge.py:131-146
- **Gate 0**: Not intended — judge is asked only about `findings_to_judge` for one target.
- **Gate 1**: phase_judge ← main run.py:444. Production.
- **Gate 2a**: Scanned-repo author via README content (attacker-shipped per VULN-LOG-SG5-003, or prompt-injected scan output) steering the judge LLM (prompt passes the README verbatim, judge.py:74-86).
- **Gate 2b**: `_parse_judge_output` accepts any JSON list (judge.py:142-144); run.py:287-299 writes `state["judgments"][fid]` for whatever `finding_id` is returned — no membership check against `findings_to_judge`; `finding_meta` falls back to `{}`. Missing `finding_id` key → KeyError aborts the whole judge phase (DoS of run).
- **Gate 3**: Target A's report can set `detected: true` for target B's finding IDs; because run.py:258 skips already-judged IDs (without --force-rejudge), B's forged verdict persists, is recorded in finding_history (finding_history.py:45-58) and, after 3 runs, excluded forever by `--skip-stable` (run.py:406-415). Benchmark-integrity only.
- **Entry Point**: benchmark/run.py (judge phase)
- **Data Flow**: results README → judge.py:52-53 → judge.py:74-97 claude -p → judge.py:131-144 → run.py:284-299 state["judgments"][arbitrary fid] → run.py:302 save_state → finding_history.py:45-58
- **Root Cause**: LLM output keys trusted as authoritative state keys without validating against the request set.
- **Exploitability**: Low; requires steering the judge model; impact limited to benchmark scores.

#### [VULN-LOG-SG5-007] Unbounded report passed as a single argv element to `claude -p`; E2BIG not handled
- **Input**: #51 README size
- **Class**: CWE-400 / CWE-755 (resource limit, unhandled error)
- **Severity**: Low
- **Location**: harness/local_harness/benchmark/judge.py:52-53, 92-97 (only `TimeoutExpired` caught)
- **Gate 0**: Not intended.
- **Gate 1**: judge_findings_batch ← run.py:284. Production.
- **Gate 2a**: Repo-shipped results README (VULN-LOG-SG5-003) of arbitrary size, or scan output inflated by injection.
- **Gate 2b**: No size cap on `read_results_report`; argv > ARG_MAX (~1 MiB macOS, 2 MiB Linux typical) raises `OSError: [Errno 7] Argument list too long` from subprocess.run, uncaught → aborts phase_judge for all remaining targets (state saved per-target, so partial).
- **Gate 3**: Denial of the benchmark run by one malicious target — minor.
- **Entry Point**: benchmark/run.py
- **Data Flow**: results_dir/README.md → judge.py:53 f.read() → judge.py:74 prompt → judge.py:93 argv
- **Root Cause**: Unbounded content in argv, no cap and no OSError handling.
- **Exploitability**: Trivial if VULN-LOG-SG5-003 holds; impact low.

---

## CROSS-CLASS summary
- CROSS-CLASS (#50/K25, harness/local_harness/scan.py:206-224, INJ) — prompt-injection → unrestricted Bash + default project setting sources (hooks/env) in untrusted clone (CWE-94/829).
- CROSS-CLASS (#51/K26, harness/local_harness/benchmark/analyze_misses.py:267-268, INJ) — `find -exec` command execution.
- CROSS-CLASS (#48/K28, harness/local_harness/clone.py:75 and :104, INJ) — unvalidated commit hash as git argv, no `--` (CWE-88).
- CROSS-CLASS (#46/K28, harness/local_harness/clone.py:137 via batch/run.py:40-42, INJ) — scp-form URL beginning with `-` passes github.com check (CWE-88).
- CROSS-CLASS (#52/K30, harness/local_harness/batch/utils.py:59-73, NAV) — symlink-following copytree of repo-shipped results dir → host file exfil into upload dir (CWE-59).
- CROSS-CLASS (#65, install.sh:65-69, INJ) — `$skill_dir` interpolated into `python -c` source (Low, local trust).

## Totals
Candidates: 7 (High 2, Medium 2, Low 3). SAFE (LOG): #46, #49, #53, #65, K29, K42. CROSS-CLASS: 6.
