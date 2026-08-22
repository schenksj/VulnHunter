# SG-3 (LOG) Trace Results — harness/local_harness

> Class group: LOG (race conditions, cache isolation, credential scope, resource exhaustion,
> prototype pollution, crypto issues, integer overflow, logic flaws, prompt injection).
> Mode: READ-ONLY / static. Verdicts cite file:line guards actually present in the audited code.
> Python pin: `harness/pyproject.toml:9` → `requires-python = ">=3.12"` (load-bearing for rmtree verdicts).

## Inventory dispositions

| # | Input | Disposition | Sink / note |
|---|---|---|---|
| 33 | benchmark `source_code_url` → `repo_url`,`commit_hash`,`repo_name`,`clone_dir` | **CANDIDATE** (LOG) | scan.py:206-216 — claude agent over-permissioning + prompt injection → RCE |
| 33 | (same) | **CANDIDATE** (LOG, CWE-400) | clone.py:75,95,103,136 — unbounded clone size (disk exhaustion) |
| 33 | (same) | **CANDIDATE** (LOG) | judge.py:92-98 — judge prompt injection via untrusted README |
| 33 | (same) | **CANDIDATE** (LOG) | analyze_misses.py:262-280 — diagnostic prompt injection |
| 33 | (same) | **CANDIDATE** (LOG, Low) | scan.py:88,108 — unhandled OSError DoS (planted top-level symlink) |
| 33 | (same) | **SAFE** (LOG deletion vector) | scan.py:88,108 — rmtree symlink-following mitigated on Py>=3.12 |
| 33 | (same) | **SAFE** (LOG CWE-22 name) | clone.py:25 / benchmark/run.py:84 — target dir name is single-segment+suffix, cannot be `..`/contain `/` |
| 33 | (same) | **CROSS-CLASS (INJ, CWE-88)** | clone.py:74,95,103,136 — git argv, no `--` separator, no SHA regex |
| 34 | batch repo list → URLs | **CANDIDATE** (LOG) | scan.py:206-216 — same flagship sink, reached via batch scan_targets |
| 34 | (same) | **CANDIDATE** (LOG, CWE-59) | batch/utils.py:72-73 — copytree follows symlink → arbitrary file disclosure |
| 34 | (same) | **CANDIDATE** (LOG, CWE-400) | clone.py:136 — unbounded shallow-clone size |
| 34 | (same) | **CANDIDATE** (LOG, Low) | scan.py:88 — clean_incomplete_results unhandled OSError DoS |
| 34 | (same) | **CROSS-CLASS (INJ, CWE-88)** | clone.py:136 — `git clone url`, no `--` |
| 34 | (same) | **CROSS-CLASS (NAV, CWE-22)** | batch/run.py:54 / utils repo_name_from_url — `..` repo name escapes clone base |
| 35 | ground-truth / state JSON files | **NO-MATCH** (LOG) | state holds paths only; content local-trust; json.load is safe deserialization; the attacker-controlled README/evidence traces to #33/#34 repo content, not #35 |
| 36 | harness env constants (model, timeouts) | **DESIGN-INTENT** | config.py:17-32 constants; timeouts are resource *bounds* (mitigations), not attacker-controlled inputs |

## Absent-input / CVB analysis
N/A. The harness is a CLI (no auth/session/CSRF/rate-limit inputs gating security checks). The only
security-relevant "absent" case is `SCAN_TIMEOUT` (#36) being unset → no kill timer → unbounded scan
runtime; but #36 is operator env config, not an attacker-omittable request input, and is already
covered by the CWE-400 clone-exhaustion candidate. No Conditional-Validation-Bypass findings.

---

## Candidates

### [VULN-SG3-01] Scanned-repo prompt injection into auto-approved claude agent (Bash/Write/Edit) with parent-dir over-scope → host RCE
- **Input**: #33 (benchmark `source_code_url` → cloned repo content) and #34 (batch URL → cloned repo content)
- **Class**: CWE-88-adjacent / prompt injection (logic flaw) + CWE-1285/250 credential-scope over-permissioning + cache/state isolation failure
- **Severity**: High+
- **Location**: `harness/local_harness/scan.py:206-216` (`scan_folder`)
- **Gate 0 (intended behavior?)**: NOT eliminated. Scanning untrusted repos with a claude agent is the harness's purpose, but (a) granting `--permission-mode acceptEdits` (zero confirmation) with `--allowedTools Read Write Edit Bash Agent` over *untrusted attacker-authored content*, and (b) `--add-dir os.path.dirname(folder_path)` (the PARENT of the clone dir = `benchmark_repos/` or `repos_being_scanned/`, containing ALL sibling clones + benchmark state) are not necessary for a static vulnhunt scan and cross an isolation boundary. This is a credential/scope failure, not a feature working as designed.
- **Gate 1 (reachable?)**: Production. `scan_folder` ← `scan_folder_with_retry` (scan.py:304) ← `scan_targets` (scan.py:341) ← `benchmark/run.py:197` (phase_scan) and `batch/run.py:96` (cmd_scan). Partition flags PRODUCTION; `pyproject.toml` "dev-only" is a description string, not an env gate.
- **Gate 2a (attacker-controlled?)**: Yes. Per threat model, the harness scans arbitrary/untrusted repos; repo content is attacker-authored. The agent runs with `cwd=folder_path` (scan.py:223) and Read over the repo, so its context (file contents) is attacker-controlled → prompt injection. The `folder_path` is also interpolated into the prompt (scan.py:193) but is a path string, not free text.
- **Gate 2b (sanitization?)**: None. No sanitization of scanned repo content; `acceptEdits` (scan.py:211) bypasses all human confirmation for Bash/Write/Edit/Agent tool calls. No guard restricts the agent to its own repo (the `--add-dir os.path.dirname(folder_path)` actively widens scope). Defense-in-depth (e.g. the vulnhunt skill's own instructions) does not neutralize attacker instructions in repo files.
- **Gate 3 (new capability?)**: New capability = arbitrary command/file execution on the operator's host. A malicious repo in the benchmark/batch list injects instructions the auto-approved agent follows (run `Bash`, `Write`/`Edit` files). The attacker otherwise has no path to execute code on the operator's machine. The parent-dir grant additionally enables cross-repo read/write of sibling clones and benchmark state. Not eliminable.
- **Entry Point**: `python -m local_harness.benchmark.run` (phase_scan) and `python -m local_harness.batch.run scan`
- **Data Flow**: #33 `source_code_url` → `parse_source_url` (clone.py:10) → `target_dir_name` (clone.py:25) → `clone_dir` (benchmark/run.py:84) → `clone_at_commit` (clone.py:41) → `phase_scan` (run.py:147) → `scan_targets` (run.py:197) → `scan_folder(folder_path)` (scan.py:177) → `subprocess.Popen(["claude","-p",prompt,"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode","acceptEdits","--add-dir",folder_path,"--add-dir",os.path.dirname(folder_path),...], cwd=folder_path)` (scan.py:206-224). #34: `parse_repo_list` (utils.py:16) → `shallow_clone` (run.py:55) → `scan_targets` → same sink.
- **Root Cause**: The harness auto-approves (`acceptEdits`) an agentic LLM endowed with Bash/Write/Edit/Agent and pointed at attacker-controlled repo content, and additionally grants it filesystem scope over the parent directory containing every sibling clone. A prompt-injected agent executes arbitrary commands on the host with zero confirmation.
- **Exploitability**: High. Any public repo placed in the benchmark ground-truth list or batch REPO_LIST.txt is attacker-authored. A payload file (README, source comment, or any file the agent Reads) issues instructions the agent follows under `acceptEdits`. Bash grants direct OS command execution; `--add-dir parent` widens blast radius to sibling clones + state. Operator runs the harness against untrusted repos by design, so the precondition is the intended usage.

### [VULN-SG3-02] copytree follows attacker-planted symlink → arbitrary file disclosure into upload dir
- **Input**: #34 (batch repo list → cloned repos; entries under `BATCH_CLONE_BASE_DIR`)
- **Class**: CWE-59 (Improper Link Resolution) / symlink-following — LOG (race/link-following)
- **Severity**: Medium
- **Location**: `harness/local_harness/batch/utils.py:72-73` (`collect_results`)
- **Gate 0**: NOT eliminated. Collecting results for upload is intended, but copying file contents from a symlink that escapes the clone is not.
- **Gate 1**: Production. `collect_results` ← `cmd_collect` (batch/run.py:129) ← `main` `collect` subcommand. Also called by operators post-scan.
- **Gate 2a**: Attacker-controlled. `results_dirs` is built from `os.listdir(entry_path)` (utils.py:60) where `entry_path` is a cloned attacker repo; `os.path.isdir(...)` (utils.py:61) follows symlinks, so a git-stored symlink named `*_VULNHUNT_RESULTS_*` pointing to an arbitrary operator directory (e.g. `~/.ssh`, project source) is selected. Git materializes symlinks on clone on macOS/Linux.
- **Gate 2b**: None. `shutil.copytree(src, dst)` (utils.py:73) with default `symlinks=False` follows the symlink: `os.scandir(src)` follows the link, listing the target dir's contents, and `copy2` copies target file contents into `dst` (under `BATCH_UPLOAD_DIR`/`to_upload`). No symlink check. (`rmtree(dst)` at utils.py:72 only fires when `dst` already exists and is bounded to `upload_dir` since `rdir` is a filesystem-safe single name — no path-traversal there.)
- **Gate 3**: New capability = arbitrary file/directory disclosure. Operator files are copied into `to_upload/`, a directory explicitly meant to be uploaded/exfiltrated. The attacker otherwise has no read path to the operator's host filesystem. Not eliminable.
- **Entry Point**: `python -m local_harness.batch.run collect`
- **Data Flow**: #34 URL → `shallow_clone` (clone.py:120) writes attacker tree (incl. symlink `x_VULNHUNT_RESULTS_y -> /target`) → `collect_results` (utils.py:33) → `os.listdir(entry_path)` (utils.py:60) → `os.path.isdir` follows symlink (utils.py:61) → `src=os.path.join(entry_path,rdir)` (utils.py:69) → `shutil.copytree(src,dst)` (utils.py:73) follows symlink, copies target contents into `to_upload/`.
- **Root Cause**: `collect_results` trusts directory-entry names from an untrusted clone and calls `shutil.copytree` without resolving/rejecting symlinks; `os.path.isdir` follows links at selection time.
- **Exploitability**: Medium. Requires the attacker repo to be in the batch list and the operator to run `collect`; disclosure is silent and lands in a dir meant for upload.

### [VULN-SG3-03] Resource exhaustion via unbounded clone size (no disk cap)
- **Input**: #33 (benchmark `source_code_url`) and #34 (batch URLs)
- **Class**: CWE-400 (Resource Exhaustion) — LOG
- **Severity**: Medium
- **Location**: `harness/local_harness/clone.py:74-76` (fetch), `clone.py:95-97` (full clone), `clone.py:103-105` (checkout), `clone.py:136-137` (shallow clone)
- **Gate 0**: NOT eliminated. Cloning is intended, but no size/disk-quota bound is enforced.
- **Gate 1**: Production. `clone_at_commit` ← `benchmark/run.py:124`; `shallow_clone` ← `batch/run.py:55`.
- **Gate 2a**: Attacker-controlled repo content/size. An attacker repo can ship multi-GB blobs (git allows large objects); `--depth=1` fetches all HEAD blobs regardless of size.
- **Gate 2b**: Partial, ineffective for the vector. `CLONE_TIMEOUT=300` (config.py:20) and `shallow_clone` `timeout=120` (clone.py:138) bound *time*, not *bytes*. A fast link pulls many GB within 300s. No `--no-checkout`/size guard/disk quota. `scan_targets` caps *parallelism* (`MAX_SCAN_WORKERS=5`, config.py:17), not aggregate disk.
- **Gate 3**: New capability = disk-exhaustion DoS on the operator's machine (and, via 5 parallel workers, 5× amplification). Attacker otherwise has no disk-fill path to the operator host. Not eliminable.
- **Entry Point**: benchmark clone phase / `batch run scan` clone phase
- **Data Flow**: #33/#34 URL → `clone_at_commit`/`shallow_clone` → `subprocess.run(["git","clone"|"fetch",...], timeout=CLONE_TIMEOUT)` (clone.py:75/95/136) with no size/quota argument.
- **Root Cause**: Clone sinks enforce a wall-clock timeout but no disk-size cap; attacker-controlled repos can be arbitrarily large.
- **Exploitability**: Medium. Requires the repo in the benchmark/batch list; effect is host-wide disk exhaustion.

### [VULN-SG3-04] Judge prompt injection via untrusted scanner README
- **Input**: #33/#34 (scanned repo content → scanner-generated README in results dir)
- **Class**: Prompt injection (logic flaw) — LOG
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/judge.py:92-98` (`judge_findings_batch`)
- **Gate 0**: NOT eliminated. Judging is intended, but the judge prompt is built by directly interpolating untrusted scanner output with no guardrails.
- **Gate 1**: Production. `judge_findings_batch` ← `phase_judge` (benchmark/run.py:284).
- **Gate 2a**: `results_report` = `read_results_report(results_dir)` (judge.py:47-53), the scanner's `README.md`. That README is generated by the scan agent over an attacker repo (VULN-SG3-01) and/or directly plantable as a file in the attacker repo named to match a results dir. Attacker-influenced.
- **Gate 2b**: None. `prompt = f"## Scanner Results Report\n\n{results_report}\n---\n## Benchmark Findings...\n{findings_text}..."` (judge.py:74-86) interpolates `results_report` verbatim. No isolation of untrusted content, no structural separation. (Note: judge is spawned WITHOUT `--allowedTools`/`acceptEdits` (judge.py:92-98) → no host side-effects; impact bounded to the judge's JSON verdict.)
- **Gate 3**: New capability = integrity corruption of the benchmark scorecard. The judge returns attacker-steered `detected`/`confidence`/`reasoning` for each finding → false positives (claiming detection of un-fixed vulns) or false negatives (hiding real ones), poisoning the detection-rate metric and the `state["judgments"]` persisted at run.py:289-302. Not otherwise achievable. Not eliminable.
- **Entry Point**: `python -m local_harness.benchmark.run` (phase_judge)
- **Data Flow**: #33/#34 repo content → scan agent writes `README.md` into `*_VULNHUNT_RESULTS_*` → `read_results_report` (judge.py:47) → `results_report` interpolated into `prompt` (judge.py:74) → `subprocess.run(["claude","-p",prompt,...])` (judge.py:92).
- **Root Cause**: Untrusted scanner output is interpolated verbatim into the judge LLM prompt with no sandboxing; the judge follows injected instructions when emitting its verdict JSON.
- **Exploitability**: Medium. Bounded to benchmark-result integrity (no host exec), but silently corrupts the accuracy metric.

### [VULN-SG3-05] Diagnostic prompt injection via untrusted scanner artifacts (acceptEdits + read-only Bash over untrusted dirs)
- **Input**: #33/#34 (scanner artifacts: `phase2b_output.md`, results files, `benchmark_scan.log`)
- **Class**: Prompt injection (logic flaw) — LOG
- **Severity**: Low-Medium
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:262-280` (`invoke_diagnostic`)
- **Gate 0**: NOT eliminated. Diagnosing misses is intended; interpolating untrusted artifact excerpts into an auto-approved agent is not.
- **Gate 1**: Production. `invoke_diagnostic` ← `_analyze_one` (analyze_misses.py:418) ← `main` ThreadPoolExecutor (line 429).
- **Gate 2a**: `evidence` is built from `phase2b_output.md` / results files / scan log (analyze_misses.py:142-195), all scanner artifacts over the attacker repo → attacker-influenced. Interpolated as `evidence[:500]` into the prompt (line 248).
- **Gate 2b**: Partial. `--allowedTools Read Bash(grep/wc/ls/find/head/tail/cat)` (lines 267-268) are read-only; `--permission-mode acceptEdits` (line 269) is largely moot with no Write/Edit tool granted. `--add-dir repo_dir` (untrusted clone) + `--add-dir results_dir` (line 270-271). No prompt-isolation of `evidence`.
- **Gate 3**: New capability = skewed diagnostic JSON (`MISS_ANALYSIS.md`/`miss_analysis.json` pollution) and, via prompt-injected `Bash(grep/find/cat/...)` over the untrusted `repo_dir`/`results_dir`, potential guided read of files the agent is scoped to (already broadly Read-access). No host write capability. Bounded impact → Low-Medium.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**: #33/#34 repo → scan artifacts (`phase2b_output.md`, results/*, `benchmark_scan.log`) → `locate_loss_phase` (line 142) returns `evidence` → `build_diagnostic_prompt` interpolates `evidence[:500]` (line 248) → `subprocess.run(cmd)` (line 278).
- **Root Cause**: Untrusted scanner artifact excerpts are interpolated into a diagnostic agent's prompt; the agent's JSON output (which feeds prompt-tuning suggestions) is steerable by the attacker.
- **Exploitability**: Low-Medium. No host exec; corrupts the miss-analysis report only.

### [VULN-SG3-06] Unhandled OSError on planted top-level symlink aborts scan/batch (availability DoS)
- **Input**: #33 (benchmark clone → `clean_prior_results`) and #34 (batch clone → `clean_incomplete_results`)
- **Class**: CWE-754 (Improper Check for Exceptional Conditions) / availability — LOG (missing error check on security-critical path)
- **Severity**: Low
- **Location**: `harness/local_harness/scan.py:88` (`clean_incomplete_results`) and `scan.py:108` (`clean_prior_results`)
- **Gate 0**: NOT eliminated. Cleaning stale results is intended; crashing the entire run on one malformed entry is not.
- **Gate 1**: Production. `clean_prior_results` ← `benchmark/run.py:179`; `clean_incomplete_results` ← `batch/run.py:75`; also `scan.py:300`.
- **Gate 2a**: Attacker controls repo tree. An attacker repo can contain a top-level symlink entry named `*_VULNHUNT_RESULTS_*` (git stores symlinks).
- **Gate 2b**: See VULN-SG3-SAFE note below — on the pinned Python >=3.12, `shutil.rmtree` guards a top-level symlink by raising `OSError` ("Cannot call rmtree on a symbolic link") rather than following it. The loops at scan.py:81-89 and scan.py:104-113 call `shutil.rmtree(full_path)` (88, 108) with **no try/except**, so the OSError propagates: out of `clean_*` → out of `benchmark/run.py:178-181` `for target in to_scan` (no try/except) and `batch/run.py:74-77` `for f in folders` (no try/except) → the whole scan/batch aborts. One planted symlink kills processing of all remaining targets.
- **Gate 3**: New capability = availability DoS of the entire benchmark/batch run from a single attacker repo, with the operator unable to recover without manual cleanup. Not otherwise achievable. Not eliminable.
- **Entry Point**: `python -m local_harness.benchmark.run` / `python -m local_harness.batch.run scan`
- **Data Flow**: #33/#34 repo → clone materializes a top-level symlink `x_VULNHUNT_RESULTS_y` → `clean_prior_results`/`clean_incomplete_results` iterates `os.listdir(clone_dir)` (scan.py:81/104) → matches `"_VULNHUNT_RESULTS_" in entry` → `os.path.isdir(full_path)` True (follows link) → `shutil.rmtree(full_path)` (88/108) raises `OSError` → unhandled → run aborts.
- **Root Cause**: `rmtree` is called over attacker-controlled directory entries with no exception handling; the Py3.12 top-level-symlink guard converts a planted symlink into a crash rather than a silent delete.
- **Exploitability**: Low. Trivial to plant, but effect is run-abort (no data disclosure/deletion here).

---

## SAFE / NO-MATCH justification (LOG-class sinks only)

### SAFE — scan.py:88,108 symlink-to-dir *deletion* vector
The recon flagged `shutil.rmtree(full_path)` over `os.listdir(clone_dir)` entries (attacker-controlled
names) as a symlink-to-dir rmtree arbitrary-deletion hazard. On the runtime pinned by
`harness/pyproject.toml:9` (`requires-python = ">=3.12"`), CPython `shutil.rmtree`:
- guards a **top-level** symlink by raising `OSError` (does not follow) — so a planted
  `*_VULNHUNT_RESULTS_*` symlink entry is not deleted-through; and
- for **internal** entries uses `os.scandir` with `is_dir(follow_symlinks=False)`, unlinking symlinks
  rather than recursing into their targets — so a real dir containing a planted internal symlink does
  not have the symlink's target deleted.
Net: the arbitrary-file-deletion vector is mitigated on the pinned Python. (Residual: the top-level
case raises an unhandled OSError → tracked as Low candidate VULN-SG3-06, not a deletion.)

### SAFE — clone.py:25 / benchmark/run.py:84 path-traversal via dir name (NAV vector, noted for completeness)
`target_dir_name(repo_name, commit_hash)` returns `f"{repo_name}_{commit_hash[:8]}"`. `repo_name`
(`parts[4]`) and `commit_hash` (`parts[-1]`) are each single URL path segments (cannot contain `/`);
the `_hash` suffix means the result cannot be `..`. So the benchmark clone-dir name is filesystem-safe
and not a CWE-22 vector. (The batch path via `repo_name_from_url` can yield `..` — flagged
CROSS-CLASS NAV.)

### NO-MATCH — #35 (state/ground-truth JSON)
`load_state` (benchmark/run.py:96) and `finding_history` reads do `json.load` on local-trust files.
`json` is safe deserialization (no object reconstruction). The state only holds paths
(`results_dir`/`clone_dir`); the attacker-controlled *content* that reaches LOG prompt-injection sinks
(scanner README, evidence) originates from #33/#34 repo content, not from #35. #35 is not
independently attacker-controlled per the threat model.

### DESIGN-INTENT — #36 (harness env constants)
`config.py:17-32` (MODEL, SCAN_TIMEOUT, CLONE_TIMEOUT, retry config, MAX_SCAN_WORKERS) are operator
config constants, not attacker-controlled inputs. `CLONE_TIMEOUT`/`SCAN_TIMEOUT`/`MAX_SCAN_WORKERS`
are resource *bounds* that mitigate (imperfectly — see VULN-SG3-03) rather than enable exhaustion.

## Cross-class flags (reached by #33/#34, not LOG)
- **CROSS-CLASS (INJ, CWE-88)** — #33: `clone.py:74` (`git fetch origin commit_hash`), `clone.py:95`
  (`git clone repo_url`), `clone.py:103` (`git checkout commit_hash`); #34: `clone.py:136`
  (`git clone url`). No `--` separator, no SHA regex, no option-rejection (contrast agent-side
  `clone.py` per threat model) → `--upload-pack=`/`--config` argument injection on `repo_url`/`commit_hash`/`url`.
- **CROSS-CLASS (NAV, CWE-22)** — #34: `batch/run.py:54` / `utils repo_name_from_url` (batch/utils.py
  via run.py:27-32): `repo_name_from_url` returns `url.rstrip("/").split("/")[-1]` which can be `..`
  for a URL ending `/..`; `os.path.join(BATCH_CLONE_BASE_DIR, "..")` escapes the clone base →
  `shallow_clone` clones into the parent (REPO_ROOT). (Benchmark #33 dir name is SAFE — see above.)
