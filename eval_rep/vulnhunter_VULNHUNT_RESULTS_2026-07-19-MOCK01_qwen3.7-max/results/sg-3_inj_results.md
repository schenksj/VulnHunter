# Partition SG-3 — INJ (Injection) Results

## Trace Summary

| Input # | Disposition | Classification |
|---|---|---|
| 36 | NO-MATCH | Hardcoded config constant, not user data reaching a sink |
| 37 | SAFE + CROSS-CLASS(NAV) | Type-constrained args; --upload-dir reaches path operation sinks |
| 44 | DESIGN-INTENT | folder_path passed to claude CLI is the tool's intended function |
| 50 | SAFE | URLs reach git clone via list-form subprocess (no shell injection) |

---

## Detailed Dispositions

### Input #36: CONFIG constant (BATCH_REPO_LIST_FILE — config.py:39)

**Disposition: NO-MATCH**

This is a hardcoded string constant (`os.path.join(HARNESS_DIR, "batch", "REPO_LIST.txt")`) defined in `config.py:39`. It is not user-controlled data; it is the default file path used by `parse_repo_list()` at `batch/utils.py:16-30`. The operator's input (file CONTENT) is covered by Input #50.

No user data from this input reaches any INJ-class sink.

---

### Input #37: CLI args — argparse (batch/run.py:134-154)

**Disposition: SAFE (type-constrained args) + CROSS-CLASS(NAV) for --upload-dir**

#### Trace: Type-constrained parameters (SAFE)

- `re_clone` (bool, default False): Flows to `shallow_clone(url, target_dir, re_clone=args.re_clone)` at `run.py:55`. Controls whether existing directories are removed before cloning (`clone.py:126-129`). Boolean flag; type-constrained. No INJ sink reached.

- `resume` (bool, default False): Flows to `clean_incomplete_results()` check at `run.py:73`. Controls conditional logic only. No INJ sink reached.

- `max_workers` (int, default `MAX_SCAN_WORKERS`): Flows to `ThreadPoolExecutor(max_workers=...)` at `scan.py:339`. Integer arithmetic only. No INJ sink reached.

- `readonly` (bool, default False): Flows through `scan_targets` → `scan_folder_with_retry` → `scan_folder(folder_path, readonly=readonly)` at `run.py:96-97`. At `scan.py:197-201`, when `True`, additional text is appended to the prompt string. The prompt is passed to `claude -p` via list-form argv at `scan.py:206`. Boolean flag controlling prompt content; the prompt is passed as a single string argument to a list-form subprocess. No INJ sink — the prompt is tool input, not shell code. (See Input #44 for full prompt analysis.)

#### Trace: --upload-dir (CROSS-CLASS — NAV, CWE-22 path traversal)

`args.upload_dir` (string, default None) flows through:
1. `cmd_collect(args)` at `run.py:129` → `collect_results(upload_dir=args.upload_dir)` at `run.py:131`
2. `collect_results(clone_base=None, upload_dir=None)` at `batch/utils.py:33`
3. `upload_dir = BATCH_UPLOAD_DIR` if None (config constant) — `utils.py:41`
4. **Sink F9**: `shutil.rmtree(dst)` at `utils.py:72` where `dst = os.path.join(upload_dir, rdir)` — destructive delete
5. **Sink F9**: `shutil.copytree(src, dst)` at `utils.py:73` where `dst = os.path.join(upload_dir, rdir)`
6. `os.makedirs(upload_dir, exist_ok=True)` at `utils.py:47`

The operator-supplied `--upload-dir` value reaches `shutil.rmtree()` and `shutil.copytree()` without path validation. A malicious `--upload-dir` containing `../` sequences would write outside the intended directory or delete arbitrary existing content. No path traversal guard exists.

**CROSS-CLASS**: input #37, sinks at `batch/utils.py:72-73`, suspected class: **NAV (CWE-22, path traversal)**

**Gate 0 note for --upload-dir**: The parameter exists for the operator to control output location. Controlling where results are collected IS the tool's intended function. However, the absence of path validation (`../` traversal) means the operator can write/delete outside the intended directory, which exceeds the parameter's design intent. CROSS-CLASS is appropriate — the vulnerability exists but belongs to NAV class (path traversal to arbitrary filesystem locations).

---

### Input #44: folder_path (scan.py:177 — scan_folder parameter)

**Disposition: DESIGN-INTENT**

The `folder_path` flows to:

1. **Prompt text construction** at `scan.py:192-193`:
   ```python
   prompt = f"/vulnhunt {folder_path}\n\nIMPORTANT: ..."
   ```
   The prompt (with folder_path interpolated) is passed to `claude -p` via list-form argv at `scan.py:206-207`. This is NOT `eval()` or `Function()` — it's a string passed as a tool parameter to the `claude` CLI process.

2. **--add-dir argument** at `scan.py:213`:
   ```python
   "--add-dir", folder_path,
   ```
   Passed as a list-form positional argument. No shell injection vector.

3. **cwd parameter** at `scan.py:223`:
   ```python
   cwd=folder_path,
   ```
   Standard subprocess working directory. No injection vector.

4. **Log file path** at `scan.py:186,238`:
   ```python
   log_file = os.path.join(folder_path, "benchmark_scan.log")
   with open(log_file, "w") as log:
   ```
   Sink F6. The folder_path is used as a base directory for the log file. This is the tool's intended function — writing scan logs to the cloned repo directory.

5. **Label derivation** at `scan.py:183`:
   ```python
   label = os.path.basename(folder_path)
   ```
   Used for print statements only (stdout).

**Data flow origin**: `folder_path` originates from `repo_name_from_url(url)` at `run.py:53`, which extracts the last URL segment via `url.rstrip("/").split("/")[-1]`. This becomes a subdirectory under `BATCH_CLONE_BASE_DIR` at `run.py:54`. The folder_path is the path to a cloned repository directory.

**Gate 0 (DESIGN-INTENT applies)**: The purpose of `scan_folder()` is to run the `claude /vulnhunt` CLI tool on a specific directory. Passing the folder_path to `claude -p` as the scan target is the application's core designed purpose. If this input were removed, the application would lose its ability to scan any specific repository. This is an intentional feature parameter, not an attack vector.

**No INJ-class sink** reached: The prompt string goes to `claude -p` via list-form argv (not `eval`, `exec`, `compile`, or other code evaluation sinks from CWE-94). File operations at scan.py:186,238 (sink F6) use the folder_path as a base directory for writing log data — not injecting content into file paths (the filename "benchmark_scan.log" is constant).

---

### Input #50: REPO_LIST.txt URLs (batch/utils.py:25)

**Disposition: SAFE**

Each non-blank, non-comment line from REPO_LIST.txt becomes a URL string in the list returned by `parse_repo_list()`.

**Trace to INJ sink S9 (subprocess.Popen):**
1. `parse_repo_list()` at `batch/utils.py:16-30` reads URLs
2. `cmd_scan()` at `batch/run.py:37` gets `urls = parse_repo_list()`
3. `shallow_clone(url, target_dir)` at `batch/run.py:55`
4. `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` at `clone.py:136-138`

**Analysis**: All subprocess calls use **list-form argv** — each element is a separate argument. No `shell=True`. No `os.system()`, no `sh -c` wrapper. This completely prevents shell metacharacter injection (CWE-78/94 shell-level).

**CWE-88 (argument injection) check for git clone:**
- The harness `clone.py:136` does NOT have a `--` end-of-options separator before the URL positional, and does NOT have a `_reject_option_like()` guard. (The agent's clone.py at `vulnhunter-agent/agent/clone.py:108-109` HAS both: `--` separator and `_reject_option_like(effective_url, "clone URL")`.)
- If a URL in REPO_LIST.txt starts with `--` (e.g., `--upload-pack='touch /tmp/pwned'`), some git versions might interpret it as an option rather than a URL.
- However, the **threat model here is local operator** who writes REPO_LIST.txt. This is a CLI tool for local use; the operator has equivalent direct shell access on the machine. The missing `--` separator is a defense-in-depth gap, not a reportable INJ finding under the local trust model.

**Conclusion**: URL data reaches `subprocess.run()` (INJ sink S9) via list-form argv without shell injection vector. CWE-88 defense is weaker than agent version but the trust model (local operator) and list-form argv keep this SAFE at the INJ class level.

**Gate 0 (additional note)**: REPO_LIST.txt is a list of repository URLs that the tool is designed to clone and scan. The operator providing URLs (even malicious ones) to their own local tool is using the tool as designed — cloning and scanning repos is its purpose.

---

## Absent-Input Analysis

| Input | Security-critical gate? | Fail-closed/fail-open? | CVB candidate? |
|---|---|---|---|
| 36 | No (config constant) | N/A | No |
| 37 | `--readonly`, `--resume` | Both default to `False` (fail-closed = feature disabled) | No — these are feature toggles, not security checks |
| 44 | No (folder_path is always present from cloned repos) | N/A | No |
| 50 | No (file read required; empty file → no action) | N/A | No |

No Conditional Validation Bypass (CVB) candidates identified. None of the inputs gate authentication, authorization, session validation, CSRF, or rate limiting checks — all are feature parameters for a local CLI tool.

---

## Summary

Total inputs analyzed: 4
- **CANDIDATE**: 0
- **SAFE**: 2 (#37 type-constrained args, #50 list-form subprocess)
- **DESIGN-INTENT**: 1 (#44 folder_path → claude CLI prompt)
- **NO-MATCH**: 1 (#36 hardcoded config constant)
- **CROSS-CLASS**: 1 (#37 `--upload-dir` → NAV CWE-22 path traversal at `utils.py:72-73`)

Notable observation: The harness `clone.py` lacks the CWE-88 `--` separator and `_reject_option_like()` defenses present in the agent's `clone.py`. Under the local-op trust model, this is not flagged as a vulnerability but represents a defense-in-depth gap.
