# SG-3 — INJ trace results (harness batch scan)

**Partition:** SG-3 · **Class group:** INJ · **Entry point:** EP-3 `python -m local_harness.batch.run {scan,status,collect}`
**Mode:** read-only static analysis (Grep/Read only; no project code executed).
**Files audited:** `harness/local_harness/batch/run.py`, `harness/local_harness/batch/utils.py`, `harness/local_harness/clone.py`, `harness/local_harness/scan.py`, `harness/local_harness/config.py`

## Disposition summary

| # | Source | Disposition | Sink |
|---|---|---|---|
| 41 | `REPO_LIST.txt` URLs (`batch/utils.py:16-30`) | **CANDIDATE** → VULN-301 | `clone.py:137` `git clone` argv (CWE-88) |
| 41 | (second flow) | **CANDIDATE** → VULN-302 (via #42) | `clone.py:130`, `scan.py:88,108` |
| 42 | `repo_name_from_url` (`batch/run.py:27-32`) | **CANDIDATE** → VULN-302 | `shutil.rmtree` / scan-root escape (CWE-22) |
| 43 | CLI flags (`batch/run.py:139-151`) | **DESIGN-INTENT** | see below |
| 49 | child JSONL `event`/`cost_data` (`scan.py:117-174`) | **CROSS-CLASS (LOG)** | `scan.py:243`, `scan.py:276` |
| 50 | child JSONL `ev` (`batch/utils.py:130-153`) | **CROSS-CLASS (LOG)** | `batch/utils.py:171,185` |
| 55 | dir names in clone (`scan.py:52-61,73-114`) | **SAFE** (INJ) + **CROSS-CLASS (LOG)** | `scan.py:88,108` |
| 56 | dir names under scan root (`batch/utils.py:52-73`) | **CANDIDATE** → VULN-303 | `batch/utils.py:73` `shutil.copytree` (CWE-59/22) |

---

## Candidates

#### [VULN-301] Option injection into `git clone` argv from repo-list URL
- **Input**: #41 — URL line read from `harness/local_harness/batch/REPO_LIST.txt` (trust **U**, AP-A)
- **Class**: CWE-88: Argument Injection (argv option injection)
- **Severity**: Medium
- **Location**: `harness/local_harness/clone.py:136-139`
- **Gate 0 (intended behavior?)**: Passing a *URL* to `git clone` is the feature. Passing a value git parses as an *option* is not — the sibling implementation `vulnhunter-agent/agent/clone.py:31-41` (`_reject_option_like`) exists specifically to refuse this, with a comment naming CWE-88. The harness path has no equivalent guard, so this is a missing control, not a design choice.
- **Gate 1 (reachable?)**: Production. `shallow_clone` imported at `batch/run.py:18`, called at `batch/run.py:55` inside `cmd_scan`, which is the default subcommand (`batch/run.py:156-164`). Non-test call site count: 1.
- **Gate 2a (attacker-controlled?)**: Yes. `parse_repo_list` (`batch/utils.py:25-30`) does `line.strip()` and skips blanks/`#` comments. No scheme, host, or shape validation. Value flows `urls` → `batch/run.py:52` `for url in urls` → `batch/run.py:55` `shallow_clone(url, ...)` → `clone.py:137` argv element 4.
- **Gate 2b (sanitization?)**: **None.** Read the full chain: no `startswith("-")` check, no `urlparse` scheme allowlist, and **no `--` end-of-options separator** in the argv `["git", "clone", "--depth", "1", url, target_dir]`. `subprocess.run` is called without `shell=True`, so this is not shell injection — but git itself parses element 4 as an option when it begins with `-`.
- **Gate 3 (new capability?)**: Baseline (per `_common.md`) is "can publish repo content the operator scans." The attacker additionally gains control of a `git clone` *option*: e.g. `--upload-pack=<cmd>`, `--config=<key>=<value>`, `--template=<dir>` (template dirs supply hooks). This is git-behavior control the baseline does not include. Exploitation is constrained because only one attacker-controlled argv position exists per invocation and the positional `target_dir` is a non-existent local path, which limits reaching a full RCE in a single line; multiple lines in `REPO_LIST.txt` produce independent `git` invocations, not a shared argv. Rated Medium rather than High+ on that constraint alone — not on any assumed external defense.
- **Entry Point**: `python -m local_harness.batch.run scan`
- **Data Flow**: `REPO_LIST.txt` line → `batch/utils.py:29` `urls.append(line)` → `batch/run.py:37` `urls = parse_repo_list()` → `batch/run.py:55` `shallow_clone(url, target_dir, ...)` → `clone.py:137` `subprocess.run(["git","clone","--depth","1",url,target_dir])`
- **Root Cause**: The harness clone helper was written without the option-like-argument rejection that the agent-side clone helper implements, and the argv omits a `--` separator.
- **Exploitability**: Requires the operator to place the attacker's line in `REPO_LIST.txt` (the documented workflow for submitting a repo to scan). No further interaction.

#### [VULN-302] Path traversal in derived clone directory name → `rmtree` outside scan root and scan-root escape
- **Input**: #42 — `name = url.rstrip("/").split("/")[-1]`, derived from #41 (trust **U**)
- **Class**: CWE-22: Path Traversal (relative traversal into a delete/exec target)
- **Severity**: High
- **Location**: `harness/local_harness/batch/run.py:29`, `54`; sinks at `harness/local_harness/clone.py:130`, `harness/local_harness/scan.py:88`, `scan.py:108`
- **Gate 0 (intended behavior?)**: No. The intent is "one clone directory per repo *inside* `BATCH_CLONE_BASE_DIR`". Escaping that base is not a feature. The agent-side equivalent `_derive_repo_name` (`vulnhunter-agent/agent/clone.py:44-53`) applies `re.sub(r"[^A-Za-z0-9._-]", "_", last)` and an `or "repo"` fallback; the harness applies neither.
- **Gate 1 (reachable?)**: Production. `repo_name_from_url` is defined and called only in `batch/run.py:27,53`, inside `cmd_scan` (the default subcommand). `clean_incomplete_results` is called at `batch/run.py:75`; `clean_prior_results` at `scan.py:300`. All non-test.
- **Gate 2a (attacker-controlled?)**: Yes — traced to origin at `REPO_LIST.txt`. `repo_name_from_url` performs only `rstrip("/")`, `split("/")[-1]`, and a `.git` suffix strip. A URL ending in `/..` yields `name == ".."`; a URL of `"/"` yields `name == ""`.
- **Gate 2b (sanitization?)**: **None.** No `os.path.normpath` + prefix check, no `os.path.realpath` containment assertion, no character allowlist, and no rejection of `.`/`..`/empty. `os.path.join(BATCH_CLONE_BASE_DIR, "..")` resolves to `REPO_ROOT` (`config.py:38`, `REPO_ROOT = os.path.dirname(HARNESS_DIR)`).
- **Gate 2b (symlink sub-check)**: `shutil.rmtree` refuses a top-level symlink (verified in stdlib `shutil.py:726,735` — `raise OSError("Cannot call rmtree on a symbolic link")`), so this is *not* a symlink attack. `..` resolves to a **real** directory, so the guard does not apply and deletion proceeds.
- **Gate 3 (new capability?)**: Three concrete outcomes the baseline does not grant:
  1. With `--re-clone`, `clone.py:125-130` sees `os.path.isdir(REPO_ROOT)` is true and executes `shutil.rmtree(REPO_ROOT)` — recursive deletion of the entire VulnHunter checkout, including `.git`, both components, and prior `*_VULNHUNT_RESULTS_*` output.
  2. Without `--re-clone`, `clone.py:127` "reuses" `REPO_ROOT` as a clone dir; it is appended to `folders` (`batch/run.py:60`) and becomes a scan target (`batch/run.py:90-93`). `scan_folder` then launches `claude -p "/vulnhunt <REPO_ROOT>" --permission-mode acceptEdits --allowedTools Read Write Edit Bash Agent --add-dir <REPO_ROOT> --add-dir <parent of REPO_ROOT>` (`scan.py:206-224`), i.e. the write/exec sandbox is widened to the tool's own source tree and its parent directory.
  3. `clean_incomplete_results(REPO_ROOT)` (`batch/run.py:75` → `scan.py:81-92`) and `clean_prior_results` (`scan.py:300` → `scan.py:104-113`) then `rmtree` every `*_VULNHUNT_RESULTS_*` directory at the repo root — which is exactly where completed scan reports are stored — and `os.remove` the log file.
- **Entry Point**: `python -m local_harness.batch.run scan [--re-clone] [--resume]`
- **Data Flow**: `REPO_LIST.txt` line (e.g. `https://github.com/o/r/..`) → `batch/run.py:37` → `batch/run.py:53` `repo_name_from_url` → `batch/run.py:29` `name = ".."` → `batch/run.py:54` `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, "..")` → `clone.py:130` `shutil.rmtree(target_dir)` **and** `batch/run.py:60` `folders.append(target_dir)` → `batch/run.py:75` `clean_incomplete_results` → `scan.py:88` `shutil.rmtree(full_path)` → `batch/run.py:96` `scan_targets` → `scan.py:206-224` subprocess with `--add-dir` on the escaped path.
- **Root Cause**: A filesystem path component is derived from an untrusted URL by string splitting with no normalization or containment check against `BATCH_CLONE_BASE_DIR`.
- **Exploitability**: Single malicious line in the repo list. No race, no chain, single invocation. `--re-clone` selects outcome (1); the default path still yields (2) and (3).

#### [VULN-303] Symlink dereference in `collect_results` copies arbitrary host files into the upload directory
- **Input**: #56 — `rdir` / `entry`, directory names inside an untrusted cloned repo (`batch/utils.py:52-73`, trust **U**, AP-A)
- **Class**: CWE-59: Link Following (chained to CWE-22 / CWE-200 arbitrary file read)
- **Severity**: High
- **Location**: `harness/local_harness/batch/utils.py:73`
- **Gate 0 (intended behavior?)**: No. The feature is "gather the scanner's own `*_VULNHUNT_RESULTS_*` output for upload." Copying files that live outside the cloned repo is not that feature — the attacker chooses what gets staged for upload.
- **Gate 1 (reachable?)**: Production. `collect_results` imported at `batch/run.py:17`, called at `batch/run.py:131` from `cmd_collect`, registered as the `collect` subcommand (`batch/run.py:150,167-168`). 1 non-test call site.
- **Gate 2a (attacker-controlled?)**: Yes. `rdir` comes from `os.listdir(entry_path)` (`batch/utils.py:60`) where `entry_path` is the clone directory of an attacker-supplied repo. `git clone` materializes symlinks committed to a repository, so the attacker controls both the entry names and whether each entry is a symlink and where it points. The only filter is the substring test `"_VULNHUNT_RESULTS_" in d` (`batch/utils.py:61`) — the attacker simply names the symlink to match.
- **Gate 2b (sanitization?)**: **None, and the check that exists is symlink-following.** `os.path.isdir(os.path.join(entry_path, d))` (`batch/utils.py:61`) follows symlinks, so a symlink→directory passes. There is no `os.path.islink` check, no `os.path.realpath` containment assertion, and `copytree` is called with default `symlinks=False`.
  Verified empirically against the stdlib source (option (a)) at `/Library/Developer/CommandLineTools/.../python3.9/shutil.py`, `_copytree`: with `symlinks` falsy the code takes the `else` branch and, for a symlinked directory, recurses via `copytree(srcobj, ...)`; for a symlinked file it calls `copy_function(srcobj, dstname)`. Both **dereference** the link and copy target contents. The sanitizer-sink match therefore fails in the strongest way: the "check" (`isdir`) is itself the dereferencing operation.
- **Gate 3 (new capability?)**: The attacker gets host files they do not otherwise reach staged into `to_upload/` (`config.py:40`), the directory whose entire purpose is to be uploaded/shared off-box. Committing `secrets_VULNHUNT_RESULTS_x -> /Users/<operator>/.ssh` or `-> /Users/<operator>/.claude` into the scanned repo causes those trees to be copied verbatim. That is credential/PII exposure across a trust boundary — not something "can publish a repo the operator scans" already grants. Note `_copytree` accumulates per-entry errors and only raises `shutil.Error` at the end (stdlib `shutil.py`, `errors.extend`/`errors.append` then `raise Error(errors)`), so unreadable entries do not abort the copy of readable ones.
- **Entry Point**: `python -m local_harness.batch.run collect [--upload-dir DIR]`
- **Data Flow**: attacker commits symlink in repo → `clone.py:137` `git clone` materializes it → `batch/utils.py:52` `os.listdir(clone_base)` → `:60` `os.listdir(entry_path)` → `:61` `os.path.isdir` (follows link) → `:69` `src = os.path.join(entry_path, rdir)` → `:73` `shutil.copytree(src, dst)` with `symlinks=False` → contents of the link target land in `to_upload/<rdir>`.
- **Root Cause**: Result collection trusts directory entries inside an untrusted clone and copies them with symlink dereferencing enabled and no containment check against the clone directory.
- **Exploitability**: One committed symlink in a scanned repo plus the normal `collect` step. No operator flag required.

---

## Non-candidates (with reasoning)

**#43 — CLI flags `--re-clone --resume --max-workers --readonly --upload-dir` — DESIGN-INTENT.**
Trust **P** per `_common.md`: the operator supplying these has the same privilege as running the binary, and the threat model's operating boundary is process execution. `--upload-dir` reaches `os.makedirs`, `shutil.rmtree(dst)`, and `copytree` (`batch/utils.py:47,72,73`), and `--max-workers` reaches `ThreadPoolExecutor` (`scan.py:339`) — but Gate 0's decision test applies: removing `--upload-dir` removes an intentional destination-override feature, and it crosses no authorization boundary (there is none). Gate 2a fails: not attacker-controlled. Note that `--re-clone` is what *escalates* VULN-302 to full-tree deletion; that finding is recorded against the untrusted input #42, not against the flag.

**#49 — child-process JSONL `event` / `cost_data` (`scan.py:117-174`) — CROSS-CLASS (LOG).**
Traced every use. Values are consumed as: `event.get("api_error_status") == 429` (equality test, `scan.py:130`); numeric sums over `modelUsage` (`scan.py:157-160`); `total_cost_usd`/`duration_api_ms`/`num_turns` returned in a dict (`scan.py:161-169`). Consumers of that dict: `batch/run.py:113-116` (arithmetic + `f"${cost:.2f}"`) and `scan.py:270-277` (f-string print). Raw child stdout is also written verbatim to the scan log at `scan.py:243` (`log.write(line + "\n")`). **No INJ sink is reached** — no subprocess argv, no filesystem path, no SQL/URL/HTML/template. The residual issues are (a) model-controlled bytes written unescaped to a log file and printed to the operator's terminal (ANSI/control-sequence injection, log forgery) and (b) a type-confusion crash if the model emits a string where a number is expected (`:.2f` raises `ValueError`, and `ev.get("duration_ms", 0) / 1000` raises `TypeError`) — availability, not injection.
→ **CROSS-CLASS (input #49, `harness/local_harness/scan.py:243` and `scan.py:276`, suspected class: LOG)**

**#50 — `ev` from last log line (`batch/utils.py:130-153`) — CROSS-CLASS (LOG).**
Same shape. `ev.get("subtype", ev.get("type","?"))` and `ev.get("api_error_status")` are interpolated into console output at `batch/utils.py:171` and `:185`; `duration_ms` is divided. No INJ sink. Only the last line of the file is parsed (`batch/utils.py:137`), and a parse failure is caught (`:140`).
→ **CROSS-CLASS (input #50, `harness/local_harness/batch/utils.py:171,185`, suspected class: LOG)**

**#55 — `entry` (`*_VULNHUNT_RESULTS_*` dir names inside a cloned repo, `scan.py:52-61,73-114`) — SAFE for INJ.**
Reasons, each verified rather than assumed:
1. **No traversal.** `entry` originates from `os.listdir(clone_dir)`, which yields single path components only — it never returns `.`, `..`, or a name containing `/`. So `os.path.join(clone_dir, entry)` (`scan.py:58,83,105`) cannot escape `clone_dir` by name alone.
2. **No symlink escape at the `rmtree` sinks.** The obvious attack — commit a symlink named `x_VULNHUNT_RESULTS_y` pointing at a sensitive directory so that `scan.py:88`/`scan.py:108` deletes it — **fails**: verified in the stdlib source (`shutil.py:726,735`) that `rmtree` raises `OSError("Cannot call rmtree on a symbolic link")` on a symlinked top-level path, and `_rmtree_safe_fd`/`_rmtree_unsafe` use `entry.is_dir(follow_symlinks=False)` so they do not descend through symlinks either. The call is unguarded by `try`, so the outcome is an unhandled exception (availability), not out-of-tree deletion.
3. **`os.remove(log_file)` (`scan.py:92`) and the `README.md` size probe (`scan.py:87`)** use fixed names joined to `clone_dir`; `os.remove` on a symlink unlinks the link, not the target.
Deletion is therefore confined to the clone directory — which is content the attacker already owns. *(This disposition assumes `clone_dir` is itself contained; when `clone_dir` has been escaped via VULN-302, the same code deletes results at the repo root. That impact is recorded under VULN-302, whose root cause is #42.)*
Separately, `has_valid_results` (`scan.py:64-70`) accepts any directory matching `*_VULNHUNT_RESULTS_*` that contains a `README.md` over 100 bytes. A scanned repo can pre-commit such a directory, causing `--resume` to skip scanning it (`batch/run.py:78-79`) and `collect_results` to stage the attacker's fabricated "scan report" for upload as if VulnHunter had produced it. That is result/audit-trail forgery, not injection.
→ **CROSS-CLASS (input #55, `harness/local_harness/scan.py:64-70` → `batch/utils.py:59-74`, suspected class: LOG — fabricated scan results accepted as genuine)**

---

## Absent-input analysis (mandatory pass)

Checked every SG-3 input for fail-open behavior when omitted:

- **`REPO_LIST.txt` missing** → `open()` at `batch/utils.py:25` raises `FileNotFoundError` uncaught; **empty/all-comments** → `batch/run.py:38-40` prints and `sys.exit(1)`. Fails closed.
- **All clones fail** → `batch/run.py:68-70` `sys.exit(1)`. Fails closed.
- **`--readonly` omitted** (`batch/run.py:145`, default `False`, and `batch/run.py:161` in the no-subcommand default block) → `scan_folder` omits the read-only instruction and launches `claude` with `--allowedTools ... Bash` and `--permission-mode acceptEdits` over untrusted repo content (`scan.py:198-224`). This is the documented default of a deliberately code-executing benchmark harness (`--readonly` is described as "skip dependency installation and code execution"), so it is DESIGN-INTENT rather than a Conditional Validation Bypass — the omitted input does not *skip a security check*, it declines an opt-in restriction. Recorded here for completeness because it is the amplifier for VULN-302 outcome (2).
- **No subcommand** → `batch/run.py:156-161` synthesizes `scan` with all flags false. Deterministic, no validation skipped.
- **Missing JSONL fields (#49/#50)** → every access uses `.get()` with a default; missing `type` falls to the `running`/`{}` branch. Fails closed (treated as incomplete), not open.

No Conditional Validation Bypass candidates in this partition — consistent with `_common.md`, which records all app-layer auth fields as `NONE` for this local-CLI entry point (there is no security check present to conditionally skip).

## Completeness

All 7 assigned inputs (#41, #42, #43, #49, #50, #55, #56) have a recorded disposition. #41 was traced down two independent flows (argv and derived path) and yields two separate candidates under the shared file's rule 3 — fixing the option-injection guard would not fix the path traversal, and vice versa.
