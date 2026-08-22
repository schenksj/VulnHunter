# Partition SG-5 — INJ trace results

Scope: `harness/local_harness/batch/run.py`, `batch/utils.py`, `local_harness/clone.py`,
`local_harness/scan.py`, `local_harness/config.py` (+ `benchmark/judge.py`, `benchmark/tally.py`
for the LLM-output inputs). Read-only static analysis.

## Disposition table

| # | Input | Disposition |
|---|---|---|
| H-1 | CLI `command` (scan/status/collect) | SAFE — dispatch only (`run.py:222-227`), fixed branch set |
| H-2 | `--re-clone` | SAFE — bool → `shallow_clone` re_clone gate; `rmtree(target_dir)` where target_dir is validation-derived (`clone.py:130`) |
| H-3 | `--resume` | SAFE — bool gate only (`run.py:132`) |
| H-4 | `--max-workers` | SAFE — `type=int`, only reaches `ThreadPoolExecutor(max_workers=)` (`scan.py:339`) |
| H-5 | `--readonly` | SAFE for INJ (bool → appends a **fixed literal** to the prompt, `scan.py:197-201`). See VULN-SG5-003: the flag is advisory prompt text, not enforcement |
| H-6 | `--upload-dir` | DESIGN-INTENT — operator-supplied destination for `makedirs`/`rmtree`/`copytree` (`utils.py:47,72-73`). Threat model marks CLI flags operator-controlled, not attacker-controlled (Gate 2a fails) |
| H-7 | `REPO_LIST.txt` line → `url` | SAFE — see "H-7 argv analysis" below |
| H-8 | `target_name` from URL | SAFE — `[A-Za-z0-9._-]+` fullmatch, `.`/`..`/empty rejected, no separator possible (`run.py:29,59-63`) |
| H-9 | `BATCH_REPO_LIST_FILE` | NO-MATCH — module constant (`config.py:39`), no user input |
| H-21 | Cloned-repo dirs matching `_VULNHUNT_RESULTS_` | **CANDIDATE** → VULN-SG5-001 (`utils.py:73`); also VULN-SG5-002, VULN-SG5-004 |
| H-22 | `README.md` size gate (>100 bytes) | CROSS-CLASS (H-22, `scan.py:64-70`, suspected class: **LOG**) — a scanned repo that commits `X_VULNHUNT_RESULTS_Y/README.md` >100 B makes `--resume` skip it entirely and makes `collect` publish the attacker-authored file as genuine scan output. Result forgery / scan evasion, not an injection sink |
| H-23 | `total_cost_usd` from `benchmark_scan.log` | SAFE for INJ — arithmetic + `f"{cost:.2f}"` only (`run.py:172-175`). Non-numeric value raises `ValueError` outside the `IOError/OSError` guard (`scan.py:145-174`) → CROSS-CLASS (LOG, DoS) |
| H-24 | `modelUsage`, `api_error_status`, last log line | SAFE for INJ — `json.loads` output printed/summed (`utils.py:139-154`, `scan.py:156-169`). Terminal-escape sequences in `subtype`/`api_error_status` reach stdout unescaped (`utils.py:171,177`) → CROSS-CLASS (LOG, low) |
| H-25 | scanner `README.md` → judge prompt | **CANDIDATE** → VULN-SG5-005 (`judge.py:49-53,74-86`) |
| H-26 | judge JSON → state → tally markdown | CROSS-CLASS (H-26, `tally.py:185`, suspected class: **LOG**) — model-controlled `reasoning` written verbatim into `BENCHMARK_REPORT.md`; markdown-structure forgery in a local report, no HTML/script rendering sink in this repo |

### H-7 argv analysis (why SAFE)
`cmd_scan` calls `repo_target_name_from_url(url)` (`run.py:91`) before any use, and drops the
entry on `ValueError`. `_repo_parts_from_url` (`run.py:32-64`) requires either a `://` URL with
scheme in `{http,https,ssh,git}` and hostname in `{github.com,www.github.com}`, or a `host:path`
form whose host resolves to `github.com`. Argument-injection payloads were checked and all reject:
- `--upload-pack=...` (no `://`, no `:`) → `ValueError` at `run.py:42`
- `ext::sh -c id` → host `ext` ≠ github.com → `ValueError` at `run.py:42`
- `--upload-pack=x://github.com/a/b` → `urlsplit` yields empty scheme (leading `-` is not a legal
  scheme char) → `ValueError` at `run.py:46`
The surviving value can only be a github.com clone URL, passed as a list element to
`subprocess.run(["git","clone","--depth","1",url,target_dir])` (`clone.py:136-139`) — no shell.

---

## Candidates

#### [VULN-SG5-001] Symlink-following `copytree` in `collect_results` exfiltrates arbitrary host files from a scanned repo
- **Input**: #H-21 — directory entries inside a cloned repo whose name contains `_VULNHUNT_RESULTS_`, and their children
- **Class**: CWE-59 / CWE-22 (link following → arbitrary file read), CWE-61
- **Severity**: **High**
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/batch/utils.py:73` (`shutil.copytree(src, dst)`); source selection at `:59-62,68-70`
- **Gate 0 (intended behavior?)**: NO. The intended function is to copy *the scanner's own* results directory out of the clone for upload. Following symlinks that point outside the clone is not the designed purpose, and the code makes no attempt to do it (no `symlinks=` argument, no containment check).
- **Gate 1 (reachable?)**: Production-reachable. `collect_results` is called at `batch/run.py:190` from `cmd_collect`, dispatched at `run.py:227` for `python -m local_harness.batch.run collect` — entry-point group G5 in the threat model. 1 production call site, non-test.
- **Gate 2a (attacker-controlled?)**: YES. `entry_path` is a clone of a repo from `REPO_LIST.txt`; per the trust key, repo content is **repo-controlled** and adversarial by definition. Git stores symlinks (mode `120000`) and `git clone` materialises them. The attacker commits `evil_VULNHUNT_RESULTS_x` as a symlink to `/Users/<op>/.ssh`, or as a real directory containing `key -> /Users/<op>/.ssh/id_rsa`.
- **Gate 2b (sanitization?)**: NONE. `os.path.isdir()` at `:61` **follows** symlinks, so a symlink-to-directory passes the filter. `shutil.copytree` defaults to `symlinks=False`, which by definition dereferences links and copies the *contents* of the target — for the root and for every child. No `os.path.islink`, `os.path.realpath` containment, or `Path.resolve().is_relative_to()` check exists anywhere in `utils.py`.
- **Gate 3 (new capability?)**: YES. The G1/G5 baseline is exactly "publish a repository and get it scanned" — the threat model states they cannot read the scanner host's files. This gives them: contents of arbitrary readable paths on the operator's machine (SSH keys, `~/.aws/credentials`, `~/.claude/*` tokens, other tenants' clones) copied into `to_upload/`, i.e. the directory whose entire purpose is to be shipped elsewhere. Read → staged-for-exfiltration.
- **Entry Point**: `python -m local_harness.batch.run collect`
- **Data Flow**: attacker repo commits symlink/dir named `*_VULNHUNT_RESULTS_*` → `git clone --depth 1` (`clone.py:136-139`) → `os.listdir(clone_base)` (`utils.py:52`) → `os.listdir(entry_path)` + `os.path.isdir` **follows link** (`utils.py:59-62`) → `src = join(entry_path, rdir)` (`utils.py:69`) → `shutil.copytree(src, dst)` dereferences (`utils.py:73`) → files land in `BATCH_UPLOAD_DIR` (`config.py:40`)
- **Root Cause**: `copytree` is called with default `symlinks=False` on paths sourced from an untrusted clone, and the `isdir` pre-filter follows links rather than rejecting them.
- **Exploitability**: High. Single commit in a public repo; no interaction beyond the operator running the documented `collect` step. Absolute-path symlinks make the payload target-independent for well-known home-relative paths.

#### [VULN-SG5-002] Scanned repo controls the destination basename inside the upload directory (rmtree/copytree of a chosen name)
- **Input**: #H-21 — `rdir`, the results-directory name from the clone
- **Class**: CWE-22 (external control of file name) — **bounded**
- **Severity**: Low
- **Location**: `harness/local_harness/batch/utils.py:70-73`
- **Gate 0**: NO — the name is meant to be the scanner's own timestamped dir.
- **Gate 1**: same call path as VULN-SG5-001.
- **Gate 2a**: YES — repo-controlled directory name.
- **Gate 2b**: `os.listdir` returns single path components only (POSIX forbids `/` in a name), so `os.path.join(upload_dir, rdir)` cannot escape `upload_dir`. Names such as `.`/`..` cannot occur in a listdir result. So traversal is structurally blocked — but nothing validates the name otherwise.
- **Gate 3**: Attacker can pick/collide the destination basename and thereby cause `shutil.rmtree(dst)` (`:72`) to delete a *previously collected* legitimate results directory by naming their planted dir identically. Capability gained: destroy another scan target's collected report. Real but low-impact (staged copies, re-collectable).
- **Data Flow**: repo dir name → `results_dirs` (`utils.py:59-62`) → `dst` (`utils.py:70`) → `rmtree` (`:72`)
- **Root Cause**: destination basename taken verbatim from untrusted input with no allowlist (e.g. the expected `<name>_VULNHUNT_RESULTS_<timestamp>` shape) and no per-target namespacing under `upload_dir`.

#### [VULN-SG5-003] `--readonly` is advisory prompt text; untrusted repo content drives an agent with `Bash` and `acceptEdits`
- **Input**: #H-5 (`--readonly`) and #H-21/#H-22 (repo file content read by the scanning agent)
- **Class**: CWE-94 (prompt injection → command execution) / CWE-807 (untrusted input in a security decision)
- **Severity**: **High**
- **Location**: `harness/local_harness/scan.py:197-201` (readonly = string appended to prompt) and `scan.py:206-224` (`subprocess.Popen`)
- **Gate 0 (intended behavior?)**: Partially — the tool is *designed* to read untrusted code. But the shared file's carve-out applies: "a feature that optionally disables validation is a vulnerability in the validation." `--readonly` is documented as "skip dependency installation and code execution," i.e. it advertises a safety mode; it is implemented only as the sentence `"Perform a read-only scan, skip instructions related to getting dependencies and executing code"` inside the model prompt. Nothing in `--allowedTools`, `--permission-mode`, or a sandbox config enforces it. An operator relying on `--readonly` gets no enforcement whatsoever.
- **Gate 1 (reachable?)**: `scan_folder` ← `scan_folder_with_retry` (`scan.py:304`) ← `scan_targets` (`scan.py:341`) ← `batch/run.py:155` and `benchmark/run.py`. Multiple production call sites.
- **Gate 2a (attacker-controlled?)**: YES — every byte the agent reads is repo-controlled (trust key: "adversarial by definition").
- **Gate 2b (sanitization?)**: NONE. `--allowedTools Read Write Edit Bash Agent` with `--permission-mode acceptEdits` (`scan.py:210-211`) means tool calls the model is talked into issuing are auto-approved. No sandbox manifest is wired into this invocation — per the shared rules, un-cited isolation does not exist. `--add-dir os.path.dirname(folder_path)` (`scan.py:214`) additionally grants the agent the whole `repos_being_scanned/` tree, i.e. every *other* target's clone, and `--add-dir SKILLS_DIR` (`:215`) grants write access to the operator's installed skill files.
- **Gate 3 (new capability?)**: YES. Baseline for G1/G5 is "publish a repo and get it scanned" and explicitly *not* "run code on the scanner host." Injected instructions in a README/source comment yield: command execution on the operator's host via Bash, cross-contamination of sibling targets' clones and results (falsifying the benchmark), and persistent modification of `~/.claude/skills/vulnhunt` — none of which the baseline grants.
- **Entry Point**: `python -m local_harness.batch.run scan [--readonly]`
- **Data Flow**: repo file content → agent context (agent runs with `cwd=folder_path`, `scan.py:223`) → model-issued `Bash` tool call → auto-approved by `--permission-mode acceptEdits` (`scan.py:211`) → execution on host
- **Root Cause**: The read-only guarantee is expressed as natural-language instruction to the model rather than as a capability restriction on the subprocess.
- **Exploitability**: Practical — this is the standard prompt-injection-against-a-coding-agent pattern; success is probabilistic but repeatable, and `--readonly` gives the operator a false sense of containment.

#### [VULN-SG5-004] `rmtree` on an attacker-planted symlink aborts the batch run
- **Input**: #H-21
- **Class**: CWE-59 → CWE-248/CWE-400 (uncaught exception, DoS)
- **Severity**: Low
- **Location**: `harness/local_harness/scan.py:88` (`clean_incomplete_results`), same pattern `scan.py:108` (`clean_prior_results`)
- **Gate 0**: NO — cleanup of the scanner's own partial output is intended; acting on a link is not.
- **Gate 1**: `clean_incomplete_results` ← `batch/run.py:134` (`--resume`); `clean_prior_results` ← `scan.py:300` (retry path). Production.
- **Gate 2a**: YES — repo-controlled entry name and type.
- **Gate 2b**: `os.path.isdir` (`scan.py:84`) follows the link so the symlink passes the gate; `shutil.rmtree` then refuses symlinks and raises `OSError`. The call is **not** wrapped in try/except and `cmd_scan` has no handler, so the exception propagates and terminates the whole batch. Note the *containment* side is fine — `rmtree` does not follow symlinks among children — so this is denial of service, not arbitrary deletion.
- **Gate 3**: One malicious repo in `REPO_LIST.txt` aborts every other target's scan/resume. Beyond "get my repo scanned."
- **Data Flow**: planted symlink `*_VULNHUNT_RESULTS_*` → `os.listdir` (`scan.py:81`) → `isdir` follows (`:84`) → README check fails (`:87`) → `rmtree` raises (`:88`) → uncaught through `run.py:134`

#### [VULN-SG5-005] Scanner report text is interpolated into the judge LLM prompt (verdict manipulation)
- **Input**: #H-25 — `results_report`, the contents of `<results_dir>/README.md`
- **Class**: CWE-94 (prompt injection into an LLM decision) / CWE-807
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/judge.py:49-53` (read) → `:74-86` (f-string prompt) → `:94-99` (`subprocess.run(["claude","-p",prompt,...])`)
- **Gate 0 (intended behavior?)**: Sending the report to the judge is intended; the report being *attacker-authored rather than scanner-authored* is not. `find_results_dir` (`scan.py:52-61`) returns the **first** `*_VULNHUNT_RESULTS_*` entry from `os.listdir`, so a repo that commits its own such directory can supply the README the judge grades — the scanner's genuine output need never be consulted.
- **Gate 1 (reachable?)**: `judge_findings_batch` is invoked from the benchmark run/judge pipeline (G6). Production, non-test.
- **Gate 2a (attacker-controlled?)**: YES, two ways — (a) directly, via a planted results dir in the scanned repo (H-21/H-22); (b) second-order, since even the genuine README is **model** output derived from repo-controlled text.
- **Gate 2b (sanitization?)**: NONE. Raw text is spliced between `## Scanner Results Report` and the findings block with no delimiting, escaping, or length bound. The prompt goes to argv (no shell injection), but the LLM parses the injected instructions. `_parse_judge_output` (`judge.py:130-146`) then takes any `[...]` JSON array the model emits at face value — `detected`, `confidence`, `matched_finding_id` are never cross-checked against the report.
- **Gate 3 (new capability?)**: YES. Attacker steers `detected: true` for every benchmark finding, producing a fraudulent detection rate in `BENCHMARK_REPORT.md`. The baseline does not include controlling the benchmark's own grading of the scanner.
- **Data Flow**: repo-planted `*_VULNHUNT_RESULTS_*/README.md` → `find_results_dir` (`scan.py:52-61`) → `read_results_report` (`judge.py:49-53`) → prompt f-string (`judge.py:74-86`) → judge model → `_parse_judge_output` (`judge.py:130-146`) → state → `tally.py:56-57,185`
- **Root Cause**: Untrusted document text is concatenated into an instruction-bearing prompt with no isolation, and the judge's structured output is trusted unverified.
- **Exploitability**: Moderate — requires the target repo to be in the benchmark/repo list, but that is precisely the tool's input contract.

---

## Absent-input analysis
- **No `command` argument** (`run.py:215-220`): defaults to `scan` with `readonly=False`, `re_clone=False`, `resume=False`. Fails *open* with respect to VULN-SG5-003 (the advisory read-only text is omitted), but since `--readonly` enforces nothing either way this is not an additional bypass — the default is simply the same unrestricted mode. Not a separate CVB finding.
- **Missing/empty `REPO_LIST.txt`** → `sys.exit(1)` (`run.py:83-84`). Fails closed.
- **No `--upload-dir`** → falls back to `BATCH_UPLOAD_DIR` constant (`utils.py:40-41`). Fails closed.
- **Absent `type`/`api_error_status`/`modelUsage` keys in the log JSON** → `.get()` defaults; a target with no parseable result is classified `running`/`not_started` (`utils.py:140-154`) rather than silently "complete". Fails closed.
- No authentication, session, CSRF, or rate-limit input exists in this partition (threat model row G5 is all-`NONE`), so there is no security check for an omitted input to skip.

## Cross-class referrals
- CROSS-CLASS (H-22, `harness/local_harness/scan.py:64-70`, suspected class: **LOG**) — planted results dir + >100-byte README defeats `--resume` and forges collected output.
- CROSS-CLASS (H-23, `harness/local_harness/scan.py:145-174` / `batch/run.py:172-175`, suspected class: **LOG**) — non-numeric `total_cost_usd` / non-dict `modelUsage` raise outside the `IOError/OSError` guard.
- CROSS-CLASS (H-24, `harness/local_harness/batch/utils.py:171,177`, suspected class: **LOG**) — model-controlled `subtype`/`api_error_status` printed to the terminal without escaping control sequences.
- CROSS-CLASS (H-26, `harness/local_harness/benchmark/tally.py:185`, suspected class: **LOG**) — model-controlled `reasoning` written verbatim into `BENCHMARK_REPORT.md`.
