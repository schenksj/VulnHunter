# SG-5 — LOG class trace results (harness batch scan)

Repo root: `/Users/schenksj/tmp/x/vulnhunter`
Class group: LOG (race, cache/state isolation, credential scope, resource exhaustion,
prototype pollution, crypto, integer overflow).

## Disposition table

| # | Input | Disposition |
|---|---|---|
| H-1 | CLI `command` (scan/status/collect) | NO-MATCH — argparse-constrained subparser name; no LOG sink |
| H-2 | `--re-clone` | SAFE — bool; drives `shutil.rmtree(target_dir)` (`clone.py:130`) on a path built only from the validated `owner__repo` name (`run.py:76,113`) |
| H-3 | `--resume` | SAFE — bool gate only; the rmtree it enables is covered by VULN-L03 (repo-controlled name, not this flag) |
| H-4 | `--max-workers` | SAFE — operator-supplied (threat model: "Attacker does NOT control … every CLI flag, H-1..H-15"); `ThreadPoolExecutor` rejects <=0 itself |
| H-5 | `--readonly` | SAFE — bool appended to prompt text (`scan.py:197-201`), no LOG sink |
| H-6 | `--upload-dir` | SAFE (LOG) as an *operator* input, but it is the destination of VULN-L01; see that finding |
| H-7 | `REPO_LIST.txt` line → `url` | SAFE — `_repo_parts_from_url` (`run.py:32-64`) rejects non-github.com hosts, non-http/https/ssh/git schemes, `-`-leading values, and any component outside `[A-Za-z0-9._-]+`; `url` then goes to a **list** argv `git clone` (`clone.py:136-139`), no shell. Unbounded line count → VULN-L05 |
| H-8 | `target_name` | SAFE — `f"{owner.casefold()}__{repo.casefold()}"` from the validated components (`run.py:73-76`); dedup at `run.py:95-98` |
| H-9 | `BATCH_REPO_LIST_FILE` | NO-MATCH — module constant (`config.py:39`), not attacker-reachable |
| H-21 | Cloned-repo dirs matching `_VULNHUNT_RESULTS_` | **CANDIDATE** ×3 → VULN-L01, VULN-L02, VULN-L03 |
| H-22 | Cloned-repo `README.md` size gate | **CANDIDATE** → VULN-L02 (the `>100` byte gate is the whole authenticity check) |
| H-23 | `benchmark_scan.log` JSONL (`total_cost_usd`, `modelUsage`, `api_error_status`) | **CANDIDATE** → VULN-L04 (unvalidated types) |
| H-24 | last log line (`scan_status`) | **CANDIDATE** → VULN-L05 (unbounded `readlines()`) |
| H-25 | scanner `README.md` → judge prompt | CROSS-CLASS (#H-25, `benchmark/judge.py:47-53,74-86`, suspected class: **INJ** — repo/model-controlled markdown interpolated verbatim into the judge prompt; prompt injection) |
| H-26 | judge JSON → state → tally markdown | CROSS-CLASS (#H-26, `benchmark/judge.py:130-146`, suspected class: **INJ**) + partial LOG note in VULN-L04 (no schema validation on `_parse_judge_output`; `tally.py:212-214` indexes `s['input_tokens']` etc. unguarded) |

**Absent-input analysis.** `main()` (`run.py:213-220`): when no subcommand is given the code
synthesizes `args.command = "scan"` with all flags defaulted false — fail-closed (no privileged
default). `collect_results`/`scan_status` treat a missing `clone_base` as "nothing to do"
(`utils.py:43,109`). No security check is skipped on input absence. No CVB finding.

---

## Candidates

### [VULN-L01] Cloned repo can exfiltrate arbitrary host files through `collect` via symlinked results dirs
- **Input**: #H-21 (repo-controlled directory entries matching `_VULNHUNT_RESULTS_`), destination #H-6
- **Class**: CWE-59 (link following) → CWE-538 (file/credential exposure to an external upload dir)
- **Severity**: **High** — unauthenticated repo author reads any file the harness user can read (`~/.aws/credentials`, `~/.claude/*`, SSH keys) and gets it staged for upload
- **Location**: `harness/local_harness/batch/utils.py:59-73`
- **Gate 0**: Not intended. `collect_results` is designed to gather *the scanner's own output*; copying host files outside the clone is not a feature of it.
- **Gate 1**: Reachable — `cmd_collect` (`run.py:190`) ← `main()` (`run.py:227`), production entry point `python -m local_harness.batch.run collect`. 1 production call site, no test guard.
- **Gate 2a**: Attacker-controlled. `entry_path` is a clone of a `REPO_LIST.txt` repo; `d`/`rdir` are `os.listdir` entries of that clone, i.e. filenames the repo author committed. Threat model G1/G5 attacker = "anyone who authors a repository that gets scanned … controls every byte of file content, every filename".
- **Gate 2b**: No sanitization. The only filter is the substring test `"_VULNHUNT_RESULTS_" in d` (`utils.py:61`). `os.path.isdir()` **follows symlinks**, so a committed symlink named e.g. `x_VULNHUNT_RESULTS_y -> /Users/<op>/.aws` passes the test. `shutil.copytree(src, dst)` is called with the default `symlinks=False`, which **dereferences** links and copies target *contents*, so nested symlinks inside a genuine results dir are dereferenced too. No `os.path.realpath` containment check, no `symlinks=True`, no `dirs_exist_ok`/`ignore` filter anywhere in the file.
- **Gate 3 (new capability)**: The G1/G5 baseline is "publish a repository and get it scanned. Nothing else. They cannot … write outside the clone or influence the operator's tokens." This gives the attacker **read of arbitrary host files outside the clone**, materialized into `to_upload/` — a directory whose entire purpose (`BATCH_UPLOAD_DIR`, `config.py:40`) is to be shipped off-box. That is a capability the baseline explicitly denies.
- **Entry Point**: `python -m local_harness.batch.run collect [--upload-dir DIR]`
- **Data Flow**: attacker repo commits symlink/dir named `*_VULNHUNT_RESULTS_*` → `git clone --depth 1` (`clone.py:136-139`) → `os.listdir(clone_base)` (`utils.py:52`) → `os.listdir(entry_path)` + `os.path.isdir` symlink-following filter (`utils.py:59-62`) → `src = entry_path/rdir` (`utils.py:69`) → `shutil.copytree(src, dst)` dereferencing symlinks (`utils.py:73`) → `to_upload/<rdir>`
- **Root Cause**: Result collection trusts directory names and link targets inside an explicitly untrusted clone, and copies with symlink dereferencing enabled.
- **Exploitability**: High. One committed symlink; no timing, no race, no second request. Fires the first time the operator runs `collect`.

### [VULN-L02] Scanned repo can forge its own scan results (`--resume` skip + collected as genuine)
- **Input**: #H-21 + #H-22 (planted `_VULNHUNT_RESULTS_` dir containing a `README.md` > 100 bytes)
- **Class**: CWE-345 (insufficient verification of data authenticity) / state-isolation failure
- **Severity**: **High** — audit/result-integrity manipulation: attacker suppresses the scan of their own repo and substitutes attacker-written findings
- **Location**: `harness/local_harness/scan.py:52-70` (`find_results_dir`, `has_valid_results`); consumed at `run.py:137-138` and `utils.py:59-74`
- **Gate 0**: Not intended. The harness's designed purpose is to *produce* results for a repo; accepting results the scanned repo itself authored is not a feature, and there is no code that distinguishes the two.
- **Gate 1**: Reachable — `has_valid_results` has 3 production call sites (`run.py:137`, `run.py:138`, `scan.py:262`), plus `find_results_dir` at `scan.py:279`.
- **Gate 2a**: Attacker-controlled — the entire contents of the clone, including any directory name and any `README.md`, are committed by the repo author (G1/G5).
- **Gate 2b**: No authenticity check exists. `has_valid_results` validates **only** `os.path.isfile(readme) and os.path.getsize(readme) > 100` (`scan.py:69-70`). No provenance marker, no signature, no cross-check against `batch_scan.log`, no timestamp/ownership check. `find_results_dir` returns the **first** `os.listdir` match (`scan.py:56-60`) — arbitrary order — so a planted directory can shadow a genuine one even when a real scan ran.
- **Gate 3 (new capability)**: Baseline is "get your repo scanned". This yields (a) **the repo is never scanned at all** under `--resume` (`run.py:137-138` filters it out of `folders`), and (b) the attacker's own markdown is copied to `to_upload/` by `collect_results` (`utils.py:68-74`) and, in the benchmark path, fed to the judge as if it were scanner output (`benchmark/judge.py:47-53`). Suppressing findings and substituting content is not in the baseline — the threat model states the contract does **not** grant them "suppressing a finding from being filed".
- **Entry Point**: `python -m local_harness.batch.run scan --resume`, then `... collect`
- **Data Flow**: attacker commits `FAKE_VULNHUNT_RESULTS_2026/README.md` (>100 B) → clone (`clone.py:136`) → `clean_incomplete_results` keeps it, README passes size gate (`scan.py:86-88`) → `has_valid_results` True (`scan.py:70`) → `folders` filtered (`run.py:138`) → repo never scanned → `collect_results` copies the forged dir (`utils.py:73`)
- **Root Cause**: "Did we scan this?" is inferred from filesystem state inside the untrusted artifact itself, using a 100-byte size heuristic as the only integrity test.
- **Exploitability**: High. Two committed files. `--resume` is the documented flag for re-running a batch.

### [VULN-L03] Repo-controlled `rmtree`/`os.remove` targets: unhandled `OSError` and log destruction
- **Input**: #H-21
- **Class**: CWE-59 / CWE-400 (availability — batch aborts) ; missing error handling on a security-relevant cleanup path
- **Severity**: **Low**
- **Location**: `harness/local_harness/scan.py:81-93` (`clean_incomplete_results`), `scan.py:104-114` (`clean_prior_results`)
- **Gate 0**: Not intended — cleanup is meant to remove *the harness's own* incomplete output.
- **Gate 1**: Reachable — `clean_incomplete_results` ← `run.py:134`; `clean_prior_results` ← `scan.py:300` (retry path). Both production.
- **Gate 2a**: Attacker-controlled directory names inside the clone (G1/G5).
- **Gate 2b**: None. `os.path.isdir(full_path)` (`scan.py:84`) follows symlinks; `shutil.rmtree` on a symlink raises `OSError("Cannot call rmtree on a symbolic link")`, which is **not caught** in `cmd_scan` (`run.py:132-136`) — the whole batch run dies. Nothing calls `realpath` or `os.path.islink` here.
- **Gate 2b (second path)**: `scan.py:90-92` deletes `clone_dir/<log_filename>` whenever *any* results dir failed the README gate — a repo that plants one undersized `*_VULNHUNT_RESULTS_*` dir causes its own scan log to be deleted on every `--resume`.
- **Gate 3**: Attacker gains denial of the operator's batch run and destruction of the log evidence for their own repo — beyond the "get scanned, nothing else" baseline, though impact is bounded (no data leaves the host; recoverable by re-running).
- **Entry Point**: `python -m local_harness.batch.run scan --resume`
- **Data Flow**: committed symlink `a_VULNHUNT_RESULTS_b -> /tmp` → clone → `os.listdir` (`scan.py:81`) → `isdir` True (`scan.py:84`) → README missing → `shutil.rmtree(full_path)` (`scan.py:88`) → uncaught `OSError` → `cmd_scan` aborts
- **Root Cause**: Cleanup routines act on unvalidated, symlink-followable paths inside the untrusted clone with no exception handling at the caller.
- **Exploitability**: Trivially triggered; low impact.

### [VULN-L04] Unvalidated types from model/repo-controlled JSONL crash the batch summary and status
- **Input**: #H-23 (`total_cost_usd`, `modelUsage`, `duration_ms`, `api_error_status`), #H-26 (judge JSON)
- **Class**: CWE-20 → CWE-400 (uncaught exception / availability)
- **Severity**: **Low**
- **Location**: `harness/local_harness/scan.py:156-169`, `harness/local_harness/batch/run.py:172-175`, `harness/local_harness/batch/utils.py:149,184`
- **Gate 0**: Not intended — these are meant to be numeric telemetry fields.
- **Gate 1**: Reachable — `extract_cost_from_log` ← `scan.py:269`, `utils.py:150`; the format strings ← `run.py:174`, `utils.py:184-185`. All production.
- **Gate 2a**: Attacker-controlled *indirectly*. The log is the raw stdout of the scanned repo's agent (`scan.py:239-243`) and lives at `folder_path/batch_scan.log` — a directory the agent itself is granted write access to (`scan.py:210,213`, `--permission-mode acceptEdits`). Trust level "model" per the partition: second-order untrusted.
- **Gate 2b**: None. `event.get("total_cost_usd", 0)` (`scan.py:162`) is stored with no `isinstance` check; `sum(m.get("inputTokens", 0) for m in model_usage.values())` (`scan.py:157-160`) assumes `modelUsage` is a dict of dicts — a JSON string or list raises `AttributeError`/`TypeError`; `ev.get("duration_ms", 0) / 1000` (`utils.py:149`) and `f"${cost:.2f}"` (`run.py:174`) raise `TypeError` on a string. `_parse_judge_output` (`benchmark/judge.py:130-146`) validates only `isinstance(judgments, list)` — element shape is unchecked, and `tally.py:212-214` then indexes `s['input_tokens']` unguarded.
- **Gate 3**: Attacker aborts the operator's summary/status/tally after a multi-hour batch. Bounded — no code execution, no data disclosure. Reported for completeness; a schema check at `scan.py:161` is the fix.
- **Entry Point**: `python -m local_harness.batch.run scan` / `status`
- **Data Flow**: agent emits `{"type":"result","total_cost_usd":"x"}` → `scan.py:243` writes to log → `extract_cost_from_log` (`scan.py:162`) → `r.cost_data` → `run.py:172-174` `f"{cost:.2f}"` → `TypeError`
- **Exploitability**: Easy to trigger, low impact.

### [VULN-L05] Unbounded reads/allocation in `scan_status` and unbounded batch size
- **Input**: #H-24 (whole log file), #H-7 (repo-list line count)
- **Class**: CWE-400 (uncontrolled resource consumption)
- **Severity**: **Low**
- **Location**: `harness/local_harness/batch/utils.py:130` (`f.readlines()`), `utils.py:24-30` (`parse_repo_list`)
- **Gate 0**: Not intended — the function only needs the final line.
- **Gate 1**: Reachable — `scan_status` ← `run.py:185`; `parse_repo_list` ← `run.py:81`.
- **Gate 2a**: Log volume is model/repo-controlled (a scanned repo can steer the agent into emitting arbitrarily many events over the 6-hour `SCAN_TIMEOUT`). The repo list is marked "untrusted list" in this partition's inventory.
- **Gate 2b**: None. `utils.py:130` does `lines = f.readlines()` — the **entire** multi-GB JSONL into memory — purely to read `lines[-1]` (`utils.py:137`). The sibling code in `scan.py:38-49` already implements the correct bounded `_tail_lines(path, max_bytes=65536)` and is simply not used here. `parse_repo_list` has no line cap and `cmd_scan` no clone-count cap; the only bound is `shallow_clone`'s 120 s per-clone timeout (`clone.py:139`), which caps size per repo but not repo count.
- **Gate 3**: Memory exhaustion / OOM of the operator's `status` command. Bounded availability impact only. Reported as Low; the fix is a one-line swap to `_tail_lines`.
- **Entry Point**: `python -m local_harness.batch.run status`
- **Data Flow**: agent emits high-volume JSONL → `scan.py:243` → `batch_scan.log` → `open(log_path)` + `readlines()` (`utils.py:130`) → whole file resident
- **Exploitability**: Requires a long/verbose scan; easy for a repo author to induce.

### [VULN-L06] Concurrent scan targets share a writable parent directory — no isolation between untrusted repos
- **Input**: #H-4 (`--max-workers`) enabling parallelism over #H-21 (repo-controlled content)
- **Class**: CWE-668 (exposure of resource to wrong sphere) / cache-and-state isolation failure, with a read-modify-write race between the writer and the readers
- **Severity**: **High** — one untrusted repo's agent can write into every other concurrently-scanned repo's clone and results
- **Location**: `harness/local_harness/scan.py:206-224` (specifically `:214` `"--add-dir", os.path.dirname(folder_path)`), exploited under `scan.py:339-343`
- **Gate 0**: Not intended. `--add-dir folder_path` (`scan.py:213`) is the intended grant — the agent must read/write the repo it is scanning. Granting the **parent**, which holds every *other* target, is not required by any code path in this file: nothing the scan writes lives above `folder_path` (log at `scan.py:186`, results found at `scan.py:56-60`, both inside the clone). This is over-scoping of an agent's capability, not a feature.
- **Gate 1**: Reachable — `scan_folder` ← `scan_folder_with_retry` (`scan.py:304`) ← `scan_targets` (`scan.py:341`) ← `run.py:155`. Production, and `MAX_SCAN_WORKERS = 5` (`config.py:17`) means parallel-by-default.
- **Gate 2a**: Attacker-controlled — the agent's behaviour is steered by the untrusted repo's own file content (prompt injection into a `/vulnhunt` scan is the ordinary case here; trust level "repo-controlled" + "model").
- **Gate 2b**: None. The subprocess runs with `--allowedTools Read Write Edit Bash Agent` and `--permission-mode acceptEdits` (`scan.py:210-211`) — i.e. no interactive gate — and `--add-dir os.path.dirname(folder_path)` = `BATCH_CLONE_BASE_DIR` (`config.py:38`), the directory holding **all** sibling clones (`run.py:113`). There is no container, no per-target user, no `--sandbox`, and no manifest in the repo enforcing isolation. The `--readonly` flag (`scan.py:197-201`) is *prompt text only* — it is not a tool restriction and does not remove Write/Bash.
- **Gate 3 (new capability)**: The G1/G5 baseline is explicitly "publish a repository and get it scanned. Nothing else. They cannot … write outside the clone." Repo A's agent can (i) plant a `*_VULNHUNT_RESULTS_*` directory in repo B's clone, chaining directly into VULN-L02 so that **B's findings are suppressed and replaced by A's text**, (ii) truncate or rewrite B's `batch_scan.log` while `scan.py:238-243` is streaming into it (read-modify-write race — the parent holds the fd open in `"w"` mode and never re-validates), and (iii) modify B's source before B is scanned. Cross-target result forgery and evidence tampering are outside the baseline.
- **Entry Point**: `python -m local_harness.batch.run scan` (default `--max-workers 5`)
- **Data Flow**: malicious repo A content → agent A launched with `--add-dir <parent>` (`scan.py:214`) → A writes `<parent>/<owner__repo_B>/X_VULNHUNT_RESULTS_Y/README.md` → `has_valid_results(B)` True (`scan.py:70`) → B skipped on resume (`run.py:138`) / forged dir collected (`utils.py:73`)
- **Root Cause**: All parallel scan targets share one writable directory sphere; the agent's directory grant is one level broader than the target it is scanning.
- **Exploitability**: Requires the operator to batch-scan more than one repo at a time (the default and the module's entire purpose) and the agent to be steerable by scanned content. No timing precision needed — the window is the whole multi-hour scan.

---

## Cross-class referrals
- **CROSS-CLASS (#H-25, `harness/local_harness/benchmark/judge.py:47-53` and `:74-86`, suspected class: INJ)** — repo/model-controlled `README.md` read at `judge.py:47-53` and interpolated verbatim into the judge prompt at `:74-86`; no delimiting or escaping. Prompt injection into the grader.
- **CROSS-CLASS (#H-26, `harness/local_harness/benchmark/judge.py:130-146`, suspected class: INJ)** — judge output parsed with `text.find("[")`/`rfind("]")` and accepted on `isinstance(list)` alone; the model chooses `detected`/`matched_finding_id` which flow to state and `tally.py`.
- **CROSS-CLASS (#H-21, `harness/local_harness/batch/utils.py:73`, suspected class: NAV)** — if NAV is auditing path containment, note that `collect_results` performs no `realpath` containment check on `src` before `copytree`; recorded here as VULN-L01 under the link-following/credential-exposure reading.

## Notes on classes with no findings
- **Crypto**: no cipher, hash, KDF, TLS-verification, or RNG call exists in `batch/run.py`, `batch/utils.py`, `clone.py`, `scan.py`, or `config.py`. No hardcoded secret. No `verify=False` / `rejectUnauthorized`.
- **Deserialization**: only `json.loads` (`utils.py:139`, `scan.py:128,155`, `judge.py:135`) — no `pickle`, `yaml.load`, or `eval`. Safe by construction.
- **Prototype pollution**: N/A, Python.
- **Integer overflow**: N/A, Python arbitrary-precision ints; no allocation size or array index derived from the traced inputs.
- **ReDoS**: the only regexes are `_GITHUB_COMPONENT_RE = [A-Za-z0-9._-]+` (`run.py:29`) — single character class, no nested quantifier, no alternation overlap — and substring `in` tests. No catastrophic backtracking.
- **Rate-limit scope bypass**: the 429 retry logic (`scan.py:283-317`, `judge.py:90-121`) is a client-side backoff, not a security counter; no attacker-rotatable identifier binds it.
