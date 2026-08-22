# SG-3 (INJ) Trace Results — harness/local_harness

> Class group: Injection (SQL, command/arg-injection, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
> Target: `/Users/schenksj/tmp/x/vulnhunter` — first-party production Python under `harness/local_harness/`.
> Mode: READ-ONLY / static. Inputs #33-36 per `partitions/sg-3_data.md`.
> Threat model: although #33-36 are local-trust CLI inputs, the harness clones **arbitrary/untrusted repos** (`source_code_url` #33, REPO_LIST #34). `repo_url`, `commit_hash`, and derived `repo_name`/paths/filenames are attacker-controlled (any public repo in the benchmark/batch list is attacker-authored).

## Inventory dispositions

| # | Disposition | Summary |
|---|-------------|---------|
| 33 | CANDIDATE (×3 classes) | `repo_url`/`commit_hash`/`repo_name` reach git argv (CWE-88), path sinks (CWE-22), and the `claude` agent sink (prompt injection → host exec). |
| 34 | CANDIDATE (×3 classes) | batch `url`/`repo_name_from_url` reach git argv (CWE-88), path sinks (CWE-22), and the `claude` agent sink. |
| 35 | CANDIDATE (×1) + NO-MATCH | ground-truth `description`/`evidence` reach the diagnostic `claude` agent (CWE-94). State `results_report` reaches the judge `claude` call — NO exec/file sink (text-only). |
| 36 | NO-MATCH | env constants (`MODEL`, timeouts) reach subprocess args as `--model`/`timeout`; operator-controlled, no capability granted. |

---

## CANDIDATES

### [VULN-001] Git argument injection via `commit_hash` / `repo_url` into harness clone subprocesses (CWE-88)
- **Input**: #33 — benchmark `source_code_url` → `repo_url`, `commit_hash` (parse_source_url)
- **Class**: CWE-88: Improper Neutralization of Argument Delimiters in a Command
- **Severity**: High+ (argument injection into git → RCE on the host running the harness)
- **Location**: `harness/local_harness/clone.py:75` (`git fetch --depth=1 origin <commit_hash>`), `:104` (`git checkout <commit_hash>`), `:70` (`git remote add origin <repo_url>`), `:96` (`git clone <repo_url> <target_dir>`)
- **Gate 0 (intended behavior?)**: NOT design-intent. The harness intends to clone a specific repo+commit; injecting git *options* (`--upload-pack=<cmd>`, `--config=...`, `-c ...`) is outside that purpose and is a classic argv-injection escalation. The sibling agent `clone.py` was explicitly written to prevent this (see Gate 2b), proving the design intent excludes option payloads.
- **Gate 1 (reachable?)**: `clone_at_commit` is called from `benchmark/run.py:124` (`phase_clone`), invoked by `benchmark/run.py:main` (CLI entry, no env gate). Multiple test call sites confirm the contract. Production-reachable. (4 git sinks across 1 function; all reached via the single `phase_clone` caller.)
- **Gate 2a (attacker-controlled?)**: Yes. Per threat model, benchmark ground-truth `source_code` URLs point at arbitrary public repos = attacker-authored. `parse_source_url` (`clone.py:10-20`) performs only `rstrip("/").split("/")` — no validation that `commit_hash` is a hex SHA or that `repo_url` lacks a leading `-`. An attacker-authored benchmark entry / repo URL beginning with `-` (e.g. `--upload-pack=...`, `--config=core.sshCommand=...`) reaches git as an *option*, not a positional.
- **Gate 2b (sanitization?)**: NONE. The harness `clone.py` has:
  - No `--` end-of-options separator before any positional (`:75, :104, :70, :96`).
  - No SHA regex / format check on `commit_hash`.
  - No `_reject_option_like` / leading-dash refusal.
  - Contrast: `vulnhunter-agent/agent/clone.py:31` `_reject_option_like`, `:119` `["git","clone",...,"--",effective_url,target]`, `:248-256` `--` before fetch URL, `:276` `checkout --detach`. The defense exists in the sibling package and is entirely absent from the harness.
- **Gate 3 (new capability?)**: New capability = arbitrary command execution on the host. `git clone --upload-pack=<cmd>` / fetch `--upload-pack` / `-c core.sshCommand=<cmd>` execute an attacker-specified program during clone/fetch. The operator's baseline is scanning repos read-only; they do NOT get arbitrary host exec from a repo URL. Not eliminable.
- **Entry Point**: `python -m local_harness.benchmark.run` → `phase_clone` → `clone_at_commit`.
- **Data Flow**: `benchmark/ground_truth/*.json` `source_code` → `benchmark/run.py:61` `parse_source_url` → `repo_url`,`commit_hash` (`clone.py:10-20`) → `benchmark/run.py:124` `clone_at_commit(repo_url, commit_hash, …)` → `clone.py:75` `subprocess.run(["git","fetch","--depth=1","origin",commit_hash])` / `:104` `["git","checkout",commit_hash]` / `:70` `["git","remote","add","origin",repo_url]` / `:96` `["git","clone",repo_url,target_dir]`. No `--`, no validation at any hop.
- **Root Cause**: The harness clone path interpolates attacker-controlled values into git argv without the `--` separator or option/SHA validation that the agent package's `clone.py` deliberately implements for this exact CWE.
- **Exploitability**: High. A benchmark/batch entry whose `source_code_url` yields a `commit_hash`/`repo_url` starting with `-` (trivially crafted in an attacker-authored public repo URL or ground-truth file) injects a git option. `--upload-pack=` and `--config=core.sshCommand=` yield direct RCE during clone/fetch.
- **Fix**: Mirror `vulnhunter-agent/agent/clone.py`: add `_reject_option_like` for `repo_url`/`commit_hash`, insert `--` before every positional, and validate `commit_hash` against `^[0-9a-f]{4,40}$`.

### [VULN-002] Path traversal via `repo_name`/`commit_hash` into `target_dir` (CWE-22)
- **Input**: #33 — `repo_name` (=`parts[4]`), `commit_hash` from `parse_source_url`
- **Class**: CWE-22: Path Traversal
- **Severity**: High (arbitrary directory create / delete / write outside `CLONE_BASE_DIR`)
- **Location**: `harness/local_harness/clone.py:23-25` (`target_dir_name`), consumed at `:64` `os.makedirs(target_dir)`, `:57`/`:91` `shutil.rmtree(target_dir)`, `:34`/`:66`/`:76`/`:105` `cwd=target_dir`, `:96` clone destination; `benchmark/run.py:84` `os.path.join(CLONE_BASE_DIR, key)`.
- **Gate 0**: NOT design-intent. The directory is meant to be a child of `CLONE_BASE_DIR` named after the repo; traversal to `CLONE_BASE_DIR/../<x>` is outside that purpose.
- **Gate 1**: `target_dir_name` called from `benchmark/run.py:77`; `clone_at_commit` from `:124`. Production-reachable (CLI entry, no env gate).
- **Gate 2a**: Yes. `repo_name = parts[4]` and `commit_hash = parts[-1]` are attacker-controlled (untrusted repo URL / ground-truth entry). No normalization.
- **Gate 2b**: NONE. `target_dir_name = f"{repo_name}_{commit_hash[:8]}"`. `os.path.join(CLONE_BASE_DIR, key)` does NOT strip `..`. No `os.path.realpath`/prefix containment check, no allowlist. If `repo_name` is `..` or contains `../` (a URL path segment can be `..`), `target_dir` resolves outside `CLONE_BASE_DIR`.
- **Gate 3**: New capability = create/destroy/write directories anywhere the operator can. `os.makedirs`, `shutil.rmtree`, and `cwd=` operate on the traversed path; `git clone <repo_url> <target_dir>` writes the clone into an arbitrary location. The operator's baseline does not grant an attacker write/delete of arbitrary host paths.
- **Entry Point**: `python -m local_harness.benchmark.run` → `phase_clone` → `clone_at_commit`.
- **Data Flow**: `parse_source_url` `repo_name=parts[4]` (`clone.py:19`) → `benchmark/run.py:77` `target_dir_name(repo_name, commit_hash)` → `:84` `os.path.join(CLONE_BASE_DIR, key)` → `:124` `clone_at_commit(..., target["clone_dir"])` → `clone.py:64` `os.makedirs(target_dir)`, `:96` `["git","clone",repo_url,target_dir]`, `:57`/`:91` `shutil.rmtree(target_dir)`, `:34`/`:76`/`:105` `cwd=target_dir`.
- **Root Cause**: `target_dir` is built by string concatenation of attacker-controlled URL segments with no path-containment enforcement.
- **Exploitability**: High. A `source_code_url` whose 5th segment is `..` (or contains `..`) yields a `target_dir` escaping `CLONE_BASE_DIR`; `git clone` then writes attacker repo content into an arbitrary existing directory, and `shutil.rmtree` (reuse/wrong-commit path) deletes it.
- **Fix**: Compute `target_dir` via `os.path.realpath`, then assert `os.path.commonpath([target_dir, CLONE_BASE_DIR]) == CLONE_BASE_DIR`; reject otherwise. Sanitize `repo_name` to a safe basename.

### [VULN-003] Git argument injection via batch `url` into `shallow_clone` (CWE-88)
- **Input**: #34 — batch REPO_LIST.txt `url` (parse_repo_list)
- **Class**: CWE-88: Improper Neutralization of Argument Delimiters in a Command
- **Severity**: High+ (RCE via `--upload-pack`/`--config` during shallow clone)
- **Location**: `harness/local_harness/clone.py:136-138` `subprocess.run(["git","clone","--depth","1",url,target_dir])`.
- **Gate 0**: NOT design-intent; the harness intends to clone the given URL, not interpret it as a git option.
- **Gate 1**: `shallow_clone` imported at `batch/run.py:18`, called at `:55` inside `cmd_scan` (CLI entry `batch/run.py scan`). Production-reachable.
- **Gate 2a**: Yes. `parse_repo_list` (`batch/utils.py:16-30`) reads attacker-supplied REPO_LIST lines verbatim (only strips blanks/comments). `url` flows unchanged into `shallow_clone`.
- **Gate 2b**: NONE. `clone.py:137` passes `url` directly as a positional with no `--` separator and no `_reject_option_like` (contrast `vulnhunter-agent/agent/clone.py:109,119` which rejects option-like URLs and uses `--`). A REPO_LIST line starting with `-` is parsed by git as an option.
- **Gate 3**: New capability = RCE on host (`git clone --upload-pack=<cmd>` / `-c core.sshCommand=<cmd>`).
- **Entry Point**: `python -m local_harness.batch.run scan` → `cmd_scan` → `shallow_clone`.
- **Data Flow**: `REPO_LIST.txt` → `batch/utils.py:29` `urls.append(line)` → `batch/run.py:37` `parse_repo_list()` → `:53` `repo_name_from_url(url)` → `:55` `shallow_clone(url, target_dir, …)` → `clone.py:137` `["git","clone","--depth","1",url,target_dir]`.
- **Root Cause**: Same as VULN-001 — harness clone path lacks the `--`/option-rejection defense present in the agent package.
- **Exploitability**: High. Any REPO_LIST URL beginning with `-` injects a git option; `--upload-pack=` yields RCE during clone.
- **Fix**: Add `_reject_option_like(url, "clone URL")` and insert `--` before the URL positional; validate URL scheme/host allowlist.

### [VULN-004] Path traversal via batch `repo_name_from_url` into `target_dir` (CWE-22)
- **Input**: #34 — `url` → `repo_name_from_url(url)`
- **Class**: CWE-22: Path Traversal
- **Severity**: High (arbitrary dir create/write + agent `--add-dir`/`cwd` over traversed path)
- **Location**: `harness/local_harness/batch/run.py:27-32` (`repo_name_from_url`), `:54` `os.path.join(BATCH_CLONE_BASE_DIR, name)`, `:55` `shallow_clone(url, target_dir)`; downstream `scan_folder(folder_path)` at `scan.py:213-214` (`--add-dir folder_path`, `cwd=folder_path`) and `scan.py:192-193` prompt interpolation.
- **Gate 0**: NOT design-intent.
- **Gate 1**: `cmd_scan` is the `scan` subcommand of `batch/run.py` (CLI entry). Production-reachable.
- **Gate 2a**: Yes. `name = url.rstrip("/").split("/")[-1]` — attacker-controlled (REPO_LIST). A URL whose last segment is `..` (or contains `../`) yields a traversing `name`.
- **Gate 2b**: NONE. `os.path.join(BATCH_CLONE_BASE_DIR, name)` does not strip `..`; no realpath/containment check. `name` is then used as the clone target and as the scan `folder_path`.
- **Gate 3**: New capability = write attacker repo content into an arbitrary host directory (clone target), and point the `claude` scan agent's `--add-dir`/`cwd` there.
- **Entry Point**: `python -m local_harness.batch.run scan`.
- **Data Flow**: `REPO_LIST.txt` → `parse_repo_list()` → `batch/run.py:53` `repo_name_from_url(url)` → `:54` `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)` → `:55` `shallow_clone(url, target_dir)` (`clone.py:137` clone destination) → `:60` `folders.append(target_dir)` → `:90-92` `targets=[{"clone_dir":folder,...}]` → `scan_targets` → `scan.py:304` `scan_folder(folder_path)` → `:213` `--add-dir folder_path`, `:223` `cwd=folder_path`.
- **Root Cause**: `repo_name_from_url` returns an unsanitized URL segment used as a path component.
- **Exploitability**: High. A REPO_LIST URL like `https://github.com/x/../../../evil` (or a final segment of `..`) yields a `target_dir` outside `BATCH_CLONE_BASE_DIR`.
- **Fix**: Sanitize `name` to a safe basename (`os.path.basename`, reject empty/`..`), and enforce `commonpath` containment on `target_dir`.

### [VULN-005] Prompt injection → host command/file execution via auto-approved scan agent over untrusted repo (CWE-94 / CWE-77)
- **Input**: #33 & #34 — `folder_path` (derived from `repo_name`/`target_dir`, attacker-controlled) interpolated into the agent prompt; cwd/`--add-dir` set to the cloned untrusted repo.
- **Class**: CWE-94: Code Injection (LLM-agent prompt injection steering Bash/Write/Edit/Agent) — command/file-execution sink
- **Severity**: High+ (arbitrary host file writes / command execution with zero confirmation)
- **Location**: `harness/local_harness/scan.py:206-224` `subprocess.Popen(["claude","-p",prompt,"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode","acceptEdits","--add-dir",folder_path,"--add-dir",os.path.dirname(folder_path),...], cwd=folder_path)`; prompt built at `scan.py:192-196`.
- **Gate 0**: NOT design-intent. The harness intends to *scan* (read-only static analysis — per partition note "Mode is READ-ONLY/static only"). Granting the agent `Write`/`Edit`/`Bash`/`Agent` with `--permission-mode acceptEdits` over a cloned *untrusted* repo is not the read-only scan design; it is a privilege grant that turns any prompt-injection payload in the scanned repo into auto-approved host writes/exec.
- **Gate 1**: `scan_folder` called from `scan_targets` (`scan.py:341`), invoked by `benchmark/run.py:197` (`phase_scan`) and `batch/run.py:96` (`cmd_scan`). Both are CLI entries, no env gate. Production-reachable.
- **Gate 2a**: Yes (two layers). (1) `folder_path` is derived from attacker-controlled `repo_name` (#33/#34, see VULN-002/004) and is interpolated verbatim into the prompt (`scan.py:193` `f"/vulnhunt {folder_path}\n\n..."`) and used as `cwd`/`--add-dir`. (2) The cloned repo *content* is attacker-authored (the entire purpose of scanning untrusted repos); the agent reads that content into its context, so repo-embedded prompt-injection payloads reach the agent's reasoning with `Bash`/`Write`/`Edit`/`Agent` auto-approved.
- **Gate 2b**: NONE. No prompt-injection isolation: `acceptEdits` auto-approves edits/bash; `--allowedTools` explicitly enables `Write`,`Edit`,`Bash`,`Agent`; `--add-dir` adds the untrusted repo AND its parent dir (`os.path.dirname(folder_path)`). There is no sandbox, no allowlist of bash subcommands, and no "ignore repo content instructions" framing that the framework enforces. Per Gate 2b empirical standard, no verified defense exists in the audited code.
- **Gate 3**: New capability = arbitrary file write + command execution on the host, auto-approved. An attacker-authored repo containing a prompt-injection payload (e.g. a README/source file instructing the agent to run `Bash("curl …| sh")` or `Edit`/`Write` outside the repo) is executed by the `acceptEdits` agent with no operator confirmation, and `--add-dir` of the parent dir widens writes beyond the repo. The operator's baseline is a *read-only* scan granting no host writes; this grants full host write/exec.
- **Entry Point**: `python -m local_harness.benchmark.run` → `phase_scan` → `scan_targets` → `scan_folder`; and `python -m local_harness.batch.run scan` → `cmd_scan` → `scan_targets` → `scan_folder`.
- **Data Flow**: #33 `source_code_url` → `parse_source_url` → `target_dir_name`/`repo_name_from_url` → `target_dir`/`folder_path` (VULN-002/004 path) → `scan.py:193` prompt `f"/vulnhunt {folder_path}\n\n..."` + `:213` `--add-dir folder_path` + `:214` `--add-dir os.path.dirname(folder_path)` + `:223` `cwd=folder_path`; the cloned repo content (attacker-authored) is read by the agent into context → `:206-211` `claude -p prompt --allowedTools Read Write Edit Bash Agent --permission-mode acceptEdits`.
- **Root Cause**: An agent with write/exec tools and `acceptEdits` auto-approval is pointed at untrusted repo content with attacker-controlled path interpolation into the prompt, and the parent directory is also added — enabling scanned-repo prompt injection to perform arbitrary host writes/exec.
- **Exploitability**: High. Any repo in the benchmark/batch list can carry prompt-injection payloads in any file the scanner reads (README, source, config). `acceptEdits` suppresses all confirmation. `Bash` + `Agent` give command execution and sub-agent fan-out.
- **Fix**: Run the scan with `--allowedTools Read` only (no `Write`/`Edit`/`Bash`/`Agent`), drop `--permission-mode acceptEdits`, do NOT add the parent dir, and do not interpolate `folder_path` into the prompt text (pass via `--add-dir` only). If write tools are required for the workflow, gate them behind a non-`acceptEdits` mode and confine `--add-dir` to the repo dir.

### [VULN-006] Arbitrary directory deletion/copy via symlink in cloned repo (CWE-22 / CWE-59)
- **Input**: #33 & #34 — cloned untrusted repo supplies directory entries named `*_VULNHUNT_RESULTS_*` (may be symlinks) inside the attacker-controlled `clone_dir`.
- **Class**: CWE-22: Path Traversal (via symlink) / CWE-59: Link Following
- **Severity**: Medium (arbitrary host directory deletion / overwrite-copy; requires git symlink cloning)
- **Location**: `harness/local_harness/scan.py:88` `shutil.rmtree(full_path)` (`clean_incomplete_results`), `:108` `shutil.rmtree(full_path)` (`clean_prior_results`); `harness/local_harness/batch/utils.py:72` `shutil.rmtree(dst)` / `:73` `shutil.copytree(src, dst)` (`collect_results`).
- **Gate 0**: NOT design-intent; the harness intends to clean its own result dirs, not follow attacker-supplied symlinks to host paths.
- **Gate 1**: `clean_prior_results`/`clean_incomplete_results` called from `batch/run.py:75`/`benchmark/run.py:179`/`scan.py:300`; `collect_results` from `batch/run.py cmd_collect`. All CLI-reachable.
- **Gate 2a**: Yes. The clone dir holds attacker-authored repo content. Git clones symlinks when `core.symlinks` is on (default on Linux/macOS for filesystems supporting them). An attacker repo can ship a symlink named `x_VULNHUNT_RESULTS_y` → `~/` or `/etc/...`.
- **Gate 2b**: NONE. The loops (`scan.py:81-89`, `:104-109`; `batch/utils.py:52-73`) match only on `"_VULNHUNT_RESULTS_" in entry` and call `shutil.rmtree(full_path)` / `shutil.copytree(src, dst)` with no `os.path.islink` check, no `os.path.realpath`, and no symlink rejection. `shutil.rmtree` on a symlink-to-directory follows the link and deletes the target directory's contents.
- **Gate 3**: New capability = delete or overwrite-copy an arbitrary host directory. `clean_*` runs before/after scans and on `--resume`/`--re-clone`/retry; `collect_results` runs on `batch run collect`. An attacker symlink causes deletion (rmtree) or overwrite (copytree) of the link target. Baseline scan does not grant host-path destruction.
- **Entry Point**: `benchmark/run.py` (`phase_scan` retry path `:179`, `scan.py:300`), `batch/run.py scan` (`:75`) and `batch/run.py collect` (`:131`).
- **Data Flow**: #33/#34 → `clone_at_commit`/`shallow_clone` → `clone_dir` (attacker repo incl. symlinks) → `scan.py:81`/`:104` `for entry in os.listdir(clone_dir): if "_VULNHUNT_RESULTS_" in entry: full_path=os.path.join(clone_dir,entry); shutil.rmtree(full_path)`; `batch/utils.py:59-73` `os.listdir(entry_path)` → `shutil.copytree(src,dst)` after `shutil.rmtree(dst)`.
- **Root Cause**: Cleanup/collection code rmtree/copytree over directory listings from an untrusted clone without symlink detection.
- **Exploitability**: Medium. Requires the cloned repo to contain a matching symlink (attacker-authored) and symlink-supporting FS. Deletion/overwrite, not RCE; triggers on resume/re-clone/collect.
- **Fix**: Before rmtree/copytree, check `os.path.islink(full_path)` and skip/error; or resolve `os.path.realpath` and enforce containment under the clone dir. Use `shutil.rmtree(..., on_symlink=...)` guard.

### [VULN-007] Prompt injection into diagnostic agent with `acceptEdits` + Bash over untrusted repo (CWE-94)
- **Input**: #35 — ground-truth `finding.description` and scanner-artifact-derived `evidence` interpolated into the diagnostic prompt; `--add-dir repo_dir` (untrusted cloned repo).
- **Class**: CWE-94: Code Injection (LLM-agent prompt injection)
- **Severity**: Medium (Bash restricted to read subcommands; no Write/Edit in allowedTools — but `Bash(find:*)` with `acceptEdits` over untrusted repo_dir is a residual exec concern)
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:262-280` `subprocess.run(["claude","-p",prompt,...,"--allowedTools","Read","Bash(grep:*)","Bash(wc:*)","Bash(ls:*)","Bash(find:*)","Bash(head:*)","Bash(tail:*)","Bash(cat:*)","--permission-mode","acceptEdits","--add-dir",repo_dir,"--add-dir",results_dir,...])`; prompt built `:233-252` with `evidence[:500]` (`:248`) and `finding['description']` (`:243`).
- **Gate 0**: NOT design-intent. The diagnostic agent is meant to investigate *why a scan missed a finding*; an attacker steering it to run commands via repo content is outside that purpose.
- **Gate 1**: `invoke_diagnostic` (`:255`) called from `_analyze_one` (`:418`) in `main` (`:399`) of `analyze_misses.py` (CLI entry). Production-reachable.
- **Gate 2a**: Yes. `evidence` is excerpted from scanner artifacts (`locate_loss_phase` reads `phase2b_output.md`, `results/`, `phase1_output.md` produced while scanning the untrusted repo) and from `finding['description']` (ground-truth, but for arbitrary repos). `repo_dir`/`results_dir` are the untrusted clone + its scan output. All attacker-influenceable.
- **Gate 2b**: Partial / unverifiable. `--allowedTools` omits `Write`/`Edit`/`Agent` (so `acceptEdits` cannot grant file writes), and `Bash` is limited to `grep/wc/ls/find/head/tail/cat` prefixes. HOWEVER `Bash(find:*)` permits `find … -exec <cmd>` which is command execution; whether the Claude Code permission matcher blocks `-exec` payloads after the `find` prefix is NOT verifiable from this codebase (per Gate 2b empirical standard → treat defense as ineffective for the `-exec` path). No sandbox confines `repo_dir`.
- **Gate 3**: New capability = potential command execution via `find -exec` (if the matcher permits it) and arbitrary host *read* via `Read`/`find`/`cat`/`grep` over `--add-dir` of the untrusted repo and results. Even absent exec, the attacker can steer the agent to exfiltrate host files into the JSON report. Baseline (analyzing misses) does not grant attacker-driven host reads/exec.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`.
- **Data Flow**: ground-truth JSON → `finding['description']` (`analyze_misses.py:243`) + scanner artifacts → `locate_loss_phase` `evidence` (`:142-195`) → `:248` `evidence[:500]` in prompt (`:233-252`) → `:262-274` `claude -p prompt --allowedTools Read,Bash(...),--permission-mode acceptEdits --add-dir repo_dir --add-dir results_dir`. `repo_dir = os.path.dirname(miss["results_dir"])` (`:416`) = the untrusted clone.
- **Root Cause**: An `acceptEdits` agent with `Bash(find:*)` and `Read` is pointed at an untrusted repo dir with attacker-influenceable prompt content; the `find -exec` escape and host-read are not blocked by any verified defense.
- **Exploitability**: Medium. Exploitable for host file read (definite) and possible exec via `find -exec` (permission-matcher-dependent). Requires a missed finding so `analyze_misses` runs.
- **Fix**: Remove `Bash(find:*)` (or restrict to a vetted `find` invocation), drop `acceptEdits`, and do not `--add-dir` the untrusted repo dir — pass only specific, sanitized artifact paths.

---

## NO-MATCH / CROSS-CLASS

### NO-MATCH — #35 (judge path): `results_report` into `claude -p` (`benchmark/judge.py:92-98`)
- The judge call (`judge.py:74-98`) interpolates `results_report` (LOW-trust scanner README from the untrusted repo) and `findings_text` into `claude -p` with `--system-prompt` and **NO `--allowedTools`** and **NO `--permission-mode acceptEdits`**. The sink has no `Write`/`Edit`/`Bash`/`Agent`/SQL/file-path capability — it is a text-only LLM call. Per Gate 3, the only attacker outcome is skewed judge output (text), not a read/write/exec/disclosure capability in the INJ class group. Not an INJ-class dangerous sink. (CROSS-CLASS note: integrity manipulation of benchmark results, not INJ.)
- Data flow: `read_results_report` (`judge.py:47-53`) → `judge_findings_batch` `results_report` → `:74` prompt → `:92` `subprocess.run(["claude","-p",prompt,...])`.

### NO-MATCH — #36: harness env constants (`MODEL`, timeouts, worker counts)
- `config.py:21-32` constants (`MODEL`, `SCAN_TIMEOUT`, `CLONE_TIMEOUT`, retry params, `MAX_SCAN_WORKERS`) flow into subprocess args (`--model`, `timeout=`) and thread pool sizing. They are operator-set environment constants, NOT attacker-controlled, and grant no attacker capability. Not reached from any attacker-controlled source.

---

## CROSS-CLASS notes
- **#33/#34 → `scan.py:213`/`:214` `--add-dir folder_path` / `os.path.dirname(folder_path)`**: the attacker-controlled path also enables a NAV-style authorization/trust-boundary issue (agent auto-approved over parent dir). Covered here as the INJ prompt-injection finding (VULN-005); the trust-boundary widening is the same root cause.
- **#35 judge prompt**: CROSS-CLASS (integrity/logic, not INJ) — see NO-MATCH above.

---

## Absent-input analysis (CVB check)
- #33 absent: `parse_source_url` raises `IndexError` on a short/missing `source_code_url` → clone phase aborts (fail closed). No security check is conditionally skipped.
- #34 absent: empty `REPO_LIST.txt` → `parse_repo_list` returns `[]` → `batch/run.py:39` prints "No URLs found" and `sys.exit(1)` (fail closed).
- #35 absent: missing `state.json` → `analyze_misses.py:364-367`/`benchmark/run.py:99-104` handle gracefully (fail closed / fresh state). No auth/validation bypass.
- #36 absent: defaults/`argparse` defaults apply; no security check gated on these.
- The `acceptEdits`/`Bash` grants in `scan.py`/`analyze_misses.py` are **unconditional** (not gated by any input), so no CVB via input omission. No Conditional Validation Bypass found in SG-3.

---

## Completeness
All inventory rows (#33-36) resolved with a disposition. #33 and #34 each yield 3 CANDIDATE classes (CWE-88, CWE-22, CWE-94/77); #35 yields 1 CANDIDATE (CWE-94) + 1 NO-MATCH (judge text-only sink); #36 NO-MATCH. 7 candidates total (VULN-001..007). Highest-severity sinks flagged by recon (`clone.py` git argv, `scan.py:206-224` agent) verified against actual source and confirmed.
