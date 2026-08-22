# SG-3 — LOG class trace results (harness batch scan)

**Agent:** LOG (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow)
**Entry point:** EP-3 — `python -m local_harness.batch.run {scan,status,collect}`
**Scope:** `harness/local_harness/batch/run.py`, `batch/utils.py`, `clone.py`, `scan.py`, `config.py`
**Mode:** read-only static analysis (Grep/Read only; no project code executed)

---

## Disposition table

| # | Input | Disposition |
|---|---|---|
| 41 | `urls` from `REPO_LIST.txt` (U) | **CANDIDATE** VULN-004 (name-collision) · **CROSS-CLASS** (INJ `clone.py:137`, NAV `run.py:54`) |
| 42 | `name = url.rstrip("/").split("/")[-1]` (U) | **CANDIDATE** VULN-004 · **CROSS-CLASS** (NAV `clone.py:130`) |
| 43 | `--re-clone --resume --max-workers --readonly --upload-dir` (P) | **DESIGN-INTENT** (see notes) |
| 49 | child JSONL `event`/`cost_data` (M), `scan.py:117-174` | **CANDIDATE** VULN-006 |
| 50 | child JSONL `ev` last line (M), `batch/utils.py:130-153` | **CANDIDATE** VULN-005, VULN-006 |
| 55 | dir names in cloned repo (U), `scan.py:52-61,73-114` | **CANDIDATE** VULN-002, VULN-003 |
| 56 | dir names under scan root (U), `batch/utils.py:52-73` | **CANDIDATE** VULN-001 |

Crypto sinks: **none present** in this file scope (no cipher/hash/KDF/RNG/TLS-verify call sites; `config.py` holds only literal timeouts and paths). Prototype pollution: N/A (Python). Integer overflow: N/A (Python arbitrary-precision ints) — the arithmetic on model-controlled numerics is a **type-confusion** issue instead, folded into VULN-006.

---

## Candidates

### [VULN-001] `collect_results` dereferences attacker-planted symlinks, copying operator files/credentials into the upload staging dir
- **Input**: #56 — directory names under the scan root (`*_VULNHUNT_RESULTS_*`) originating inside an untrusted cloned repo
- **Class**: CWE-59 (Link Following) → CWE-538 / CWE-522 (sensitive file / credential exposure)
- **Severity**: **High**
- **Location**: `harness/local_harness/batch/utils.py:61` (`os.path.isdir` follows the link), `:73` (`shutil.copytree(src, dst)`)
- **Gate 0 (intended behavior?)**: No. `collect_results` is intended to gather *scan output* produced by the harness. Copying arbitrary files from outside the clone tree is not a feature of the collector; the docstring says "Collect all VULNHUNT_RESULTS folders".
- **Gate 1 (reachable?)**: Yes. `collect_results` ← `batch/run.py:131 cmd_collect` ← `main()` subcommand `collect` (`run.py:150,167`). 1 production call site, no dev guard.
- **Gate 2a (attacker-controlled?)**: Yes. `clone_base` = `BATCH_CLONE_BASE_DIR` (`config.py:38`) = `repos_being_scanned/`. Its subdirectories are `git clone --depth 1` checkouts of REPO_LIST URLs (`run.py:52-60` → `clone.py:137`). Git faithfully materializes symlink blobs with arbitrary targets, including absolute paths, so AP-A (repository-content attacker) fully controls both the entry name and the link target.
- **Gate 2b (sanitization?)**: None. The only filter is the substring test `"_VULNHUNT_RESULTS_" in d` (`utils.py:56,61`). There is no `os.path.islink` check, no `os.path.realpath` containment check, and `symlinks=` is left at its default. Verified empirically against the stdlib in use (`.../python3.9/shutil.py`):
  - `copytree` (line 554-555) calls `os.scandir(src)` **directly on `src`**, so a `src` that is itself a symlink-to-directory is silently traversed.
  - `_copytree` (lines 476-493) with `symlinks=False` reads the link and then **copies the target's contents** — recursing via `copytree` for a directory target (489-491) or `copy_function` for a file target (493).
  So the defense is absent, not merely mismatched.
- **Gate 3 (new capability?)**: Yes. AP-A's baseline is "can publish repository content the operator chooses to scan." That baseline does not include reading files outside the clone. Concretely, a repo containing `x_VULNHUNT_RESULTS_y/leak -> /Users/<op>/.claude` (or `~/.ssh`, `~/.aws`, `~/.config/gh/hosts.yml`) causes `to_upload/x_VULNHUNT_RESULTS_y/leak/**` to be populated with the operator's Anthropic/GitHub credentials — in a directory whose entire stated purpose (`BATCH_UPLOAD_DIR`, `config.py:40`; "Collect results for upload", `run.py:150`) is onward publication. No existing path gives AP-A read access to the operator's home.
- **Entry Point**: `python -m local_harness.batch.run collect`
- **Data Flow**: attacker repo tree (symlink blob) → `git clone --depth 1` `clone.py:136-139` → `repos_being_scanned/<name>/x_VULNHUNT_RESULTS_y` → `os.listdir(clone_base)` `utils.py:52` → `os.listdir(entry_path)` + `os.path.isdir` (follows link) `utils.py:60-61` → `src` `utils.py:69` → `shutil.copytree(src, dst)` `utils.py:73` → `to_upload/<rdir>/**`
- **Root Cause**: The collector treats directory entries inside an untrusted clone as trusted harness output and copies them with symlink dereferencing enabled.
- **Exploitability**: High. Single commit; no race, no timing, no user interaction beyond the operator running the normal `collect` step. Works on macOS/Linux where `core.symlinks` defaults to true.

---

### [VULN-002] Attacker-planted `*_VULNHUNT_RESULTS_*` directory suppresses the scan and substitutes attacker-authored report content
- **Input**: #55 — directory names inside the cloned untrusted repo
- **Class**: CWE-807 (reliance on untrusted input in a security decision) / CWE-345 (insufficient verification of data authenticity)
- **Severity**: **High**
- **Location**: `harness/local_harness/scan.py:56-61` (`find_results_dir`), `scan.py:64-70` (`has_valid_results`), consumed at `batch/run.py:78-79`
- **Gate 0 (intended behavior?)**: No. `--resume` is intended to skip repos *this harness already scanned*. Letting the scanned artifact itself assert "already scanned" is a validation flaw, not a feature. Gate 0 explicitly does not apply to a security check being conditionally skipped — here the security *control itself* (the vulnerability scan) is skipped.
- **Gate 1 (reachable?)**: Yes. `has_valid_results` ← `batch/run.py:78,79`, `scan.py:262`, `benchmark/run.py:162`. `find_results_dir` ← `scan.py:66,279`, `benchmark/run.py:163`. All production.
- **Gate 2a (attacker-controlled?)**: Yes. `clone_dir` is the attacker's cloned repo; both the directory name and `README.md` are ordinary tracked files under AP-A control.
- **Gate 2b (sanitization?)**: The only validation is `os.path.isfile(readme) and os.path.getsize(readme) > 100` (`scan.py:70`). That is a size check, not an authenticity check — no provenance marker, no manifest signature, no check that the directory was created by this run (e.g. mtime > scan start, or a nonce recorded by the harness). Note the ordering under `--resume`: `clean_incomplete_results` (`run.py:75`) rmtree's only results dirs *lacking* a >100-byte README, so a planted directory **with** a padded README survives the cleanup and is then accepted by `has_valid_results`.
- **Gate 3 (new capability?)**: Yes, two distinct ones. (1) **Scan evasion**: with `--resume`, `run.py:78-81` moves the repo to `skipped` and prints "Skipping N repo(s) with existing results" — the malicious repo is never analyzed while the batch reports success. (2) **Report poisoning**: with or without `--resume`, `find_results_dir` returns the **first** `os.listdir` match (unordered, `scan.py:56-60`), so `ScanResult.results_dir` (`scan.py:279`) may point at the planted directory, and `collect_results` copies **every** matching directory (`utils.py:59-73`) into `to_upload/` — attacker-authored text is staged as this tool's security findings. Neither is available at AP-A's baseline.
- **Entry Point**: `python -m local_harness.batch.run scan --resume` (evasion) / `... collect` (poisoning)
- **Data Flow**: attacker repo commits `fake_VULNHUNT_RESULTS_2026/README.md` (>100 bytes) → `clone.py:136-139` → `run.py:75 clean_incomplete_results` (survives, README valid) → `run.py:78 has_valid_results` → `scan.py:66 find_results_dir` → `scan.py:70` size check passes → `run.py:79` repo dropped from `folders` → never passed to `scan_targets` (`run.py:96`); separately → `utils.py:59-73` → `to_upload/`
- **Root Cause**: The harness discovers its own prior output by globbing inside the untrusted tree it is about to scan, with no provenance binding between the harness run and the artifact.
- **Exploitability**: High for report poisoning (no flags required). Evasion requires the operator to pass `--resume`, which is the documented resume workflow (`run.py:141-142`).

---

### [VULN-003] `clean_incomplete_results` aborts the entire batch when an untrusted clone contains a `*_VULNHUNT_RESULTS_*` symlink (rmtree raises)
- **Input**: #55 — directory names inside the cloned untrusted repo
- **Class**: CWE-400 / CWE-248 (uncaught exception → denial of service), reached via CWE-59
- **Severity**: **Medium**
- **Location**: `harness/local_harness/scan.py:88` (`shutil.rmtree(full_path)`), triggered from `batch/run.py:75`
- **Gate 0 (intended behavior?)**: No. Deleting an incomplete result dir is intended; aborting the whole run on one malformed entry is not.
- **Gate 1 (reachable?)**: Yes. `clean_incomplete_results` ← `batch/run.py:75` (under `--resume`). Sibling `clean_prior_results` (`scan.py:108`) has the identical pattern and is reached from `scan.py:300` (429 retry) and `benchmark/run.py:179`.
- **Gate 2a (attacker-controlled?)**: Yes. AP-A commits a symlink named e.g. `a_VULNHUNT_RESULTS_b` pointing at any existing directory (`/tmp`, `.git`, `/`).
- **Gate 2b (sanitization?)**: None. `scan.py:84` uses `os.path.isdir(full_path)`, which **follows** the symlink and returns True; `scan.py:87` then finds no `README.md` (or one ≤100 bytes) and calls `rmtree` on the link. Verified against the stdlib in use (`.../python3.9/shutil.py:723-728` fd path and `:732-740` fallback path): `rmtree` raises `OSError("Cannot call rmtree on a symbolic link")`. Neither `ignore_errors` nor `onerror` is supplied, and `run.py:74-77` has no `try/except`, so the exception propagates out of `cmd_scan` and terminates the process.
- **Gate 3 (new capability?)**: Yes. One malicious repo anywhere in `REPO_LIST.txt` prevents **every other repo in the batch** from being scanned — the abort happens at `run.py:75`, before `scan_targets` is ever called (`run.py:96`). AP-A's baseline (publish repo content) does not include halting analysis of unrelated third-party repos.
- **Entry Point**: `python -m local_harness.batch.run scan --resume`
- **Data Flow**: attacker symlink blob → `clone.py:136-139` → `run.py:75` → `scan.py:81 os.listdir` → `scan.py:82` substring match → `scan.py:84 os.path.isdir` (follows) → `scan.py:87` README check fails → `scan.py:88 shutil.rmtree` → uncaught `OSError` → process exit
- **Root Cause**: `os.path.isdir` (link-following) is used as the guard for `rmtree` (link-rejecting), and no exception handling wraps the cleanup loop.
- **Exploitability**: High reliability, bounded impact (availability only). Note the same `os.path.isdir`/`rmtree` mismatch at `scan.py:107-108`.

---

### [VULN-004] Repo directory name derived from the URL's last path segment — collision causes silent scan skip, clone overwrite, and concurrent scans of one directory
- **Input**: #41 (`urls`) → #42 (`name = url.rstrip("/").split("/")[-1]`)
- **Class**: CWE-706 (incorrect resolution using unreliable name) → CWE-362 (race condition) / cache-key collision
- **Severity**: **Medium**
- **Location**: `harness/local_harness/batch/run.py:27-32` (derivation), `:53-60` (collision), `:90-97` (duplicate targets), `scan.py:238,341` (concurrent use)
- **Gate 0 (intended behavior?)**: No. Every URL in `REPO_LIST.txt` is meant to be cloned and scanned once (`run.py:42` prints "Found N repos to process"); collapsing two entries onto one directory silently violates that.
- **Gate 1 (reachable?)**: Yes. `repo_name_from_url` ← `run.py:53`, the default `scan` path (`run.py:156-164` makes `scan` the default command).
- **Gate 2a (attacker-controlled?)**: Yes — #41/#42 are trust **U** per the partition inventory. The last path segment is chosen by whoever names the repository (AP-A) or by whoever adds the line.
- **Gate 2b (sanitization?)**: None. `repo_name_from_url` (`run.py:29-32`) strips a trailing `/` and a `.git` suffix; there is no uniqueness check, no host component in the name, and no character validation. `https://github.com/org/repo`, `https://github.com/org/repo.git`, `https://github.com/org/repo/`, and `https://evil.example/anyone/repo` all map to the single directory `repos_being_scanned/repo`.
- **Gate 3 (new capability?)**: Yes — three concrete invariant violations, none available at baseline:
  1. **Silent skip.** Without `--re-clone`, the second URL hits `os.path.isdir(target_dir)` at `clone.py:125-128`, prints "Reusing existing clone", and returns success. The second repo is *never fetched* but is counted in the success tally (`run.py:108-119`).
  2. **Clone displacement.** With `--re-clone`, `clone.py:129-130` rmtree's the first repo and clones the second over it, so the first repo is never scanned yet is reported.
  3. **Concurrent scans of one directory.** Because `folders` (`run.py:60`) accumulates the same `target_dir` twice, `targets` (`run.py:90-93`) contains two entries with identical `clone_dir` **and identical `key`**. `scan_targets` submits both to the `ThreadPoolExecutor` (`scan.py:339-343`, default `MAX_SCAN_WORKERS = 5`, `config.py:17`), so two threads run `scan_folder` on the same path simultaneously: both open the same `batch_scan.log` with mode `"w"` (`scan.py:238`), truncating and interleaving each other's JSONL; both spawn `claude` with `cwd=folder_path` (`scan.py:206-224`) writing results dirs into the same tree; and on a 429 retry one thread's `clean_prior_results` (`scan.py:300`) rmtree's results the other thread is still producing. The duplicate `key` also corrupts progress accounting — `completed_keys` is a `set` (`scan.py:335,349`), so `pending` (`scan.py:359`) reports the target as finished while a second scan is still running.
- **Entry Point**: `python -m local_harness.batch.run scan [--re-clone]`
- **Data Flow**: `REPO_LIST.txt` → `utils.py:25-29 parse_repo_list` → `run.py:52` → `run.py:29 repo_name_from_url` → `run.py:54 os.path.join(BATCH_CLONE_BASE_DIR, name)` → `clone.py:125-130 shallow_clone` → `run.py:60 folders` → `run.py:90-93 targets` → `scan.py:341 executor.submit` → `scan.py:238` shared log / `scan.py:206` shared cwd
- **Root Cause**: The clone directory acts as a cache key for "have I already fetched this repo", but it is derived from only the final URL path segment — a delimiter-less truncation that discards the host and owner, so distinct URLs collide.
- **Exploitability**: Deterministic for the skip/displacement effects (no race needed). The concurrent-scan effects require the default `--max-workers ≥ 2`, which is the shipped default.

---

### [VULN-005] `scan_status` loads an unbounded, model-influenced scan log fully into memory
- **Input**: #50 — child-process JSONL log content (trust **M**)
- **Class**: CWE-400 (uncontrolled resource consumption)
- **Severity**: **Low**
- **Location**: `harness/local_harness/batch/utils.py:130-131` (`f.readlines()`)
- **Gate 0 (intended behavior?)**: No — only the final line is used (`utils.py:137`), so reading the whole file serves no feature.
- **Gate 1 (reachable?)**: Yes. `scan_status` ← `batch/run.py:126 cmd_status` ← `main()` subcommand `status` (`run.py:148,166`).
- **Gate 2a (attacker-controlled?)**: Yes, indirectly. `scan_folder` writes every non-empty child line to the log (`scan.py:238-243`) for up to `SCAN_TIMEOUT = 21600` seconds (`config.py:18`); the child is the LLM-driven scanner operating on AP-A's repository content, so both the volume and the content of the log are attacker-influenced.
- **Gate 2b (sanitization?)**: None. Contrast `scan.py:38-49 _tail_lines`, added specifically because "Scan logs are JSONL and can grow large over a multi-hour scan" and used by `is_rate_limit_failure` (`scan.py:121`) and `extract_cost_from_log` (`scan.py:148`). `utils.py:130` was not converted, and it runs this way for **every** directory under `repos_being_scanned/` (`utils.py:118`).
- **Gate 3 (new capability?)**: The operator's `status` command OOMs / thrashes. This is availability-only and self-inflicted on the operator's own box; reported at Low.
- **Entry Point**: `python -m local_harness.batch.run status`
- **Data Flow**: attacker repo content → `claude` child stdout → `scan.py:243 log.write` → `repos_being_scanned/<name>/batch_scan.log` → `utils.py:125-131 open().readlines()`
- **Root Cause**: Whole-file read where only the last line is needed; the bounded-tail helper that already exists in the codebase was not used here.
- **Exploitability**: Low — requires driving the log to memory-exhausting size within the scan timeout.

---

### [VULN-006] Unvalidated model-controlled JSONL fields drive completion status, cost accounting, and unguarded arithmetic/formatting
- **Input**: #49 (`event`, `cost_data`, `scan.py:117-174`), #50 (`ev`, `batch/utils.py:130-153`)
- **Class**: CWE-20 (improper input validation) → CWE-248 (uncaught exception) / CWE-345 (falsified status)
- **Severity**: **Medium**
- **Location**: `harness/local_harness/batch/utils.py:144-154`, `scan.py:129-130,155-169`, `scan.py:270`, `run.py:113-114`
- **Gate 0 (intended behavior?)**: No. Parsing the child's telemetry is intended; treating an unvalidated field as authoritative proof of scan completion is not.
- **Gate 1 (reachable?)**: Yes. `extract_cost_from_log` ← `scan.py:269`, `utils.py:150`, `benchmark/run.py:322`. `is_rate_limit_failure` ← `scan.py:308`. `scan_status` ← `run.py:126`.
- **Gate 2a (attacker-controlled?)**: Trust **M** per the partition inventory — the child `claude` process is launched with `--allowedTools Read Write Edit Bash Agent` and `--permission-mode acceptEdits` (`scan.py:207-216`) against AP-A's repository, and every line it emits on the merged stdout/stderr stream (`scan.py:221`) is written verbatim to the log (`scan.py:243`).
- **Gate 2b (sanitization?)**: None beyond `json.loads`. No schema validation, no type checks, no bounds checks on any field. Specifically:
  - `utils.py:144-147`: `ev.get("type") == "result"` and `ev.get("is_error")` are the sole determinants of complete-vs-errored.
  - `utils.py:149`: `ev.get("duration_ms", 0) / 1000` — a string value raises `TypeError`, uncaught (the `try` at `:138` catches only `json.JSONDecodeError`), aborting `status`.
  - `scan.py:156-160`: `model_usage.values()` and `m.get(...)` — a non-dict `modelUsage` raises `AttributeError`, which the surrounding handlers (`json.JSONDecodeError` at `:170`, `IOError/OSError` at `:172`) do not catch. From `scan.py:269` it escapes into the future and is swallowed by `scan_targets`' broad `except Exception` (`scan.py:350`), recording a **successful scan as `returncode -1`**; from `utils.py:150` it is uncaught and aborts `status`.
  - `scan.py:270` / `run.py:113-114`: `f"${cost_data['total_cost_usd']:.2f}"` and `total_cost += cost` assume a numeric; a string raises `ValueError`/`TypeError`.
- **Gate 3 (new capability?)**: Yes. Because `scan_status` keys entirely off the **last** log line (`utils.py:137`), a single appended `{"type":"result","is_error":false,"duration_ms":1,"total_cost_usd":0}` makes a killed, errored, or never-completed scan report as **COMPLETE** (`utils.py:144-151,180-186`) — the operator's only progress/verification view is falsified. Symmetrically, `is_rate_limit_failure` (`scan.py:130`) and the retry loop (`scan.py:308-317`) can be steered, and the type-confusion paths convert successful scans into reported failures or abort the run. Falsifying the harness's own completion record is not part of AP-A's baseline.
- **Entry Point**: `python -m local_harness.batch.run scan` / `status`
- **Data Flow**: attacker repo content → `claude` child (prompt-injectable, Bash-enabled) → stdout/stderr merged `scan.py:221` → `scan.py:243 log.write` → `utils.py:139 json.loads` / `scan.py:128,154 json.loads` → status classification `utils.py:144-154`, cost math `scan.py:156-169`, `run.py:113-114`
- **Root Cause**: Child telemetry is consumed as a trusted control channel with no schema or type validation, and the "is the scan done?" decision rests on a single self-asserted field.
- **Exploitability**: Medium — depends on the child emitting an attacker-chosen line onto the parsed stream, which the inventory already establishes as model-influenced (trust M).

---

## SAFE / DESIGN-INTENT / no-finding notes

- **#43 `--max-workers` (P)** — `type=int` with no floor/ceiling (`run.py:143-144`) flows to `ThreadPoolExecutor(max_workers=...)` (`scan.py:339`), each worker spawning a `claude` subprocess (`scan.py:206`). A large value is a thread/process-exhaustion vector, but Gate 2a fails: the flag is supplied by AP-C, who has the same privilege as running the binary and can already exhaust local resources directly. **DESIGN-INTENT.**
- **#43 `--upload-dir` (P)** — reaches `os.makedirs` (`utils.py:47`) and `shutil.rmtree(dst)` (`utils.py:72`). Operator-controlled destination; overriding the output directory is the flag's stated purpose (`run.py:151-152`). **DESIGN-INTENT.** (The *contents* copied there are VULN-001.)
- **`rdir` → `os.path.join(upload_dir, rdir)` (`utils.py:70`)** — `rdir` comes from `os.listdir`, so it is always a single path component and cannot traverse. **SAFE** for traversal; the symlink dereference on `src` is VULN-001.
- **Unbounded `urls` list (`utils.py:24-30`)** — no cap on REPO_LIST entries, but concurrency is bounded by `max_workers` (`scan.py:339`) and the file is operator-maintained. Not a meaningful DoS vector beyond operator self-harm. **SAFE.**
- **`_tail_lines` (`scan.py:38-49`)** — correctly bounded at 65536 bytes with a seek-to-end window. **SAFE** (this is the pattern `utils.py:130` should have used).
- **`atomic_write_json` (`config.py:47-67`)** — `mkstemp` in the destination directory plus `os.replace` is a correct atomic swap with proper cleanup on `BaseException`. No TOCTOU. **SAFE.** Note it is not used by any code in this partition's scope.
- **Integer overflow (CWE-190)** — no candidates: Python integers are arbitrary-precision, and the only user-influenced arithmetic (`duration_ms/1000`, `total_cost` accumulation, `backoff` multiplication at `scan.py:298`, which is capped by `SCAN_RETRY_MAX_BACKOFF`) cannot overflow. The real defect on those paths is type confusion (VULN-006).
- **Cryptographic issues** — no cipher, hash, KDF, RNG, or TLS-verification call sites exist anywhere in `batch/run.py`, `batch/utils.py`, `clone.py`, `scan.py`, or `config.py`. No hardcoded secrets. **NO-MATCH.**
- **Prototype pollution (CWE-1321)** — JavaScript-only class; component is pure Python. **N/A.**
- **Credential scope / policy generation** — this component issues no tokens, policies, or scoped credentials. The only credential-adjacent finding is exposure of the operator's existing credential *files* (VULN-001). **NO-MATCH** otherwise.
- **Absent-input analysis** — `REPO_LIST.txt` missing → `open()` at `utils.py:25` raises `FileNotFoundError` (fail-closed, no scan proceeds). Omitting `--resume` skips `clean_incomplete_results` (`run.py:73-75`), which *weakens* nothing security-relevant on its own but is the precondition variant discussed in VULN-002. Omitting a subcommand defaults to `scan` with all flags false (`run.py:156-161`) — fail-closed. No conditional-validation-bypass candidate found.

---

## CROSS-CLASS referrals

- **CROSS-CLASS (#41, `harness/local_harness/clone.py:137`, suspected class: INJ — CWE-88 argument injection)**
  `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` places the raw REPO_LIST URL in `git` argv with **no `--` separator** and **no leading-dash rejection**. `vulnhunter-agent/agent/clone.py:21,31` documents and implements exactly that guard; `harness/local_harness/clone.py` has neither. A URL such as `--upload-pack=/path/to/cmd` or `-c protocol.ext.allow=always` is interpreted as a git option. Same pattern at `clone.py:96` (`git clone repo_url target_dir`) and `clone.py:70` (`git remote add origin repo_url`).
- **CROSS-CLASS (#42, `harness/local_harness/batch/run.py:54` → `clone.py:130`, suspected class: NAV — CWE-22 path traversal to `rmtree`)**
  `name` is used unvalidated in `os.path.join(BATCH_CLONE_BASE_DIR, name)`. A URL whose last segment is `..` yields `repos_being_scanned/..`; an empty last segment (URL ending in `//`, since only one trailing `/` is stripped at `run.py:29`) yields `repos_being_scanned/` itself. With `--re-clone`, `clone.py:125-130` calls `shutil.rmtree(target_dir)` on that path, and `clone.py:132` calls `os.makedirs(os.path.dirname(target_dir))`. Destructive deletion outside the intended scan root.
- **CROSS-CLASS (#55/#56, `harness/local_harness/scan.py:88`, `batch/utils.py:73`, suspected class: NAV — CWE-59)**
  The symlink-following defects in VULN-001 and VULN-003 also read as path-resolution failures; NAV may reach the same `file:line` from the traversal angle. Flagged for orchestrator dedup.
- **CROSS-CLASS (#49/#50, `harness/local_harness/scan.py:192-201,206-216`, suspected class: INJ — prompt injection / CWE-94)**
  `folder_path` is interpolated into the `/vulnhunt {folder_path}` prompt and the child runs with `--allowedTools ... Bash Agent --permission-mode acceptEdits` over attacker-controlled repository content. The prompt-injection surface that makes #49/#50 model-controlled is itself an INJ-class concern and is the upstream root cause of VULN-006.
