# SG-3 INJ Trace Results

Partition: SG-3 (harness) | Class group: Injection (SQL, command, path traversal,
SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
Codebase root: `/Users/schenksj/tmp/x/vulnhunter`

INJ-class sinks present in this partition are limited to: OS/process spawning
(`git`, `claude` subprocess), filesystem ops (`shutil.rmtree`, `shutil.copytree`,
`open`), and an LLM-agent subprocess invoked with Bash over untrusted content. No
SQL, XSS, redirect, XXE, LDAP, or email sinks exist in scope.

Empirical verification performed (Gate 2b option b):
- `shutil.copytree(src, dst)` default `symlinks=False` → a planted symlink to
  `/etc/passwd` was copied as a real readable file (`islink=False`, `isfile=True`).
- `git fetch`/`checkout`/`clone` argv in `clone.py` contain NO `--` separator; a
  positional value beginning with `--` (e.g. `--upload-pack=/bin/sh`) is treated as
  an option by git.
- `os.path.join(base, '..')` resolves upward; `os.path.isdir` is True and
  `shutil.rmtree` would operate on the resolved parent (verified via
  `os.path.realpath`).

---

## [VULN-001] Prompt-injection → RCE via Bash-enabled, auto-approving scanner agent over untrusted repos
- **Input**: #27 — harness cloned repo tree (scan target); repo contents are
  external-repo / attacker-controlled.
- **Class**: CWE-78 (OS Command Injection) / CWE-94 (Code Injection) — indirect
  prompt injection into an LLM agent that holds a Bash tool and auto-approves.
- **Severity**: High+
- **Location**: `harness/local_harness/scan.py:206-224`
- **Gate 0 (intended behavior?)**: NO. The harness is *designed* to scan repos, not
  to grant scanned-repo content arbitrary command execution on the operator host.
  `scan.py:194-196` explicitly overrides the skill's approval gate ("Do NOT ask for
  approval... Execute immediately") and `--permission-mode acceptEdits`
  (`scan.py:211`) auto-approves every tool call. Auto-approving Bash over
  attacker-controlled (external, known-vulnerable) repo content is a security defect,
  not an intentional feature.
- **Gate 1 (reachable?)**: Production-reachable. `scan_folder` (`scan.py:177`) is
  called by `scan_folder_with_retry` (`scan.py:304`) → `scan_targets` (`scan.py:341`)
  → `phase_scan` (`benchmark/run.py:437`) and `batch/run.py cmd_scan` (`run.py:96`).
  Both are documented entry points (benchmark.run, batch.run scan). N production
  call sites confirmed via grep.
- **Gate 2a (attacker-controlled?)**: Yes. The scanned repo tree (input #27) is
  classified external-repo: benchmark known-vulnerable repos, `REPO_LIST.txt`
  targets, or any external repo. The author of a scanned repo controls every file
  the agent reads, which is the prompt-injection vector. The agent's instructions and
  tool results are attacker-influenceable.
- **Gate 2b (sanitization?)**: None effective. `--allowedTools Read Write Edit Bash
  Agent` (`scan.py:210`) includes `Bash`. `--readonly` (`scan.py:197-201`) only
  appends a sentence to the prompt text; it does NOT remove `Bash`/`Write`/`Edit`
  from `--allowedTools`, so even "read-only" mode still auto-approves Bash. No
  sandbox/manifest is present in the audited codebase. Repo content is not sanitized.
- **Gate 3 (new capability?)**: New capability confirmed. Without this vuln the
  external-repo attacker controls only passive data (file contents). With it, a
  crafted repo prompt-injects the agent into running arbitrary Bash on the operator's
  machine (RCE) — e.g. exfiltrate `~/.ssh`, persist, attack sibling repos. The
  attacker had no execution on the operator host before.
- **Entry Point**: `benchmark.run` (clone+scan phase) and `batch.run scan`.
- **Data Flow**: external repo (#27) → `clone_at_commit`/`shallow_clone` writes tree
  to `clone_dir` → `scan_targets` (`scan.py:320`) → `scan_folder_with_retry`
  (`scan.py:304`) → `scan_folder` (`scan.py:177`) → `subprocess.Popen(["claude",
  "-p", prompt, "--allowedTools","Read","Write","Edit","Bash","Agent",
  "--permission-mode","acceptEdits", "--add-dir", folder_path, "--add-dir",
  os.path.dirname(folder_path), ...])` (`scan.py:206-216`). The agent reads
  attacker-controlled repo files and is auto-approved to run Bash. Aggravating:
  `--add-dir os.path.dirname(folder_path)` (`scan.py:214`) exposes the *parent* of
  the clone dir (all sibling repos / `CLONE_BASE_DIR`), widening blast radius.
- **Root Cause**: The harness spawns an agentic LLM with `Bash` (and `Write`/`Edit`/
  `Agent`) in `--allowedTools` and `--permission-mode acceptEdits` (auto-approve)
  over repos whose contents are attacker-controlled, with no sandboxing. `--readonly`
  is a placebo: it edits the prompt, not the tool list.
- **Exploitability**: High. A malicious repo in the benchmark corpus or
  `REPO_LIST.txt` (or any external repo the operator scans) embeds
  prompt-injection payloads in source/readme/config files; the agent auto-approves
  the induced Bash commands. Single request to clone+scan triggers it.
- **Fix**: Remove `Bash`/`Write`/`Edit`/`Agent` from `--allowedTools` for untrusted
  repos (use a read-only tool set), drop `--permission-mode acceptEdits` (require
  human approval for state-changing tools), remove the parent-dir `--add-dir`
  (`scan.py:214`), and run the subprocess in a sandbox/container with no host
  network/secrets. Make `--readonly` actually restrict `--allowedTools`.

---

## [VULN-002] Arbitrary file read via symlink-following `copytree` over attacker-controlled results dirs
- **Input**: #27 — cloned repo tree (external-repo). Attacker plants a symlink
  inside a `*_VULNHUNT_RESULTS_*` directory in the scanned repo.
- **Class**: CWE-59 (Link Following) / CWE-22 (Path Traversal via symlink) —
  filesystem read sink.
- **Severity**: High
- **Location**: `harness/local_harness/batch/utils.py:73` (`shutil.copytree(src, dst)`)
- **Gate 0 (intended behavior?)**: NO. `collect_results` is designed to copy *result
  files* into the upload dir; following attacker-planted symlinks to arbitrary host
  files (`/etc/passwd`, `~/.ssh/id_rsa`) is not intended.
- **Gate 1 (reachable?)**: Yes. `collect_results` (`utils.py:33`) → `cmd_collect`
  (`batch/run.py:131`) → `batch.run collect` entry point. Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes. `src` is a `*_VULNHUNT_RESULTS_*`
  directory inside a cloned repo (`batch/utils.py:59-68`); the repo tree (input #27)
  is external-repo / attacker-controlled. The attacker can create a symlink inside
  that results dir pointing to any host path.
- **Gate 2b (sanitization?)**: None. `shutil.copytree(src, dst)` uses the default
  `symlinks=False`, which follows symlinks and copies target content. Verified
  empirically: a symlink to `/etc/passwd` was copied as a real readable file. The
  `_VULNHUNT_RESULTS_` substring gate (`utils.py:56,61`) only selects *which* dir to
  copy; it does not reject symlinks inside it.
- **Gate 3 (new capability?)**: New capability. The attacker controls only repo
  contents; with this defect they read arbitrary host files (e.g. SSH keys,
  secrets) and have them materialized into `BATCH_UPLOAD_DIR` (`to_upload`,
  `config.py:40`), which is the designated upload/export directory — a plausible
  exfiltration path. No equivalent legitimate path gives the repo author host-file
  reads.
- **Entry Point**: `batch.run collect` (after `batch.run scan` populates results).
- **Data Flow**: external repo (#27) → cloned into `BATCH_CLONE_BASE_DIR/<name>` →
  scanner writes a `*_VULNHUNT_RESULTS_*` dir inside the clone →
  `collect_results` iterates `os.listdir(clone_base)` (`utils.py:52`), finds results
  dirs (`utils.py:59-61`), `src = os.path.join(entry_path, rdir)` (`utils.py:69`),
  `dst = os.path.join(upload_dir, rdir)` (`utils.py:70`) →
  `shutil.copytree(src, dst)` (`utils.py:73`) follows planted symlinks.
- **Root Cause**: `copytree` is called with default `symlinks=False` over a
  directory tree that contains attacker-controlled content, with no symlink rejection.
- **Exploitability**: High. Attacker adds a results dir (or poisons one) containing a
  symlink to a sensitive file; the operator runs `collect`, and the file contents
  land in `to_upload/`.
- **Fix**: Call `shutil.copytree(src, dst, symlinks=True)` (copy symlinks as-is, do
  not follow) or pre-scan `src` for symlinks and reject/strip them. Also reject
  results-dir entries whose resolved target escapes the clone dir.

---

## [VULN-003] Prompt-injection → file disclosure via auto-approved read-only Bash variants in diagnostic agent over untrusted repos
- **Input**: #27 (cloned repo → `repo_dir`) and #25 (state.json `results_dir`). Both
  feed `--add-dir` scopes and the prompt of a diagnostic `claude` subprocess.
- **Class**: CWE-94 (Code Injection) / CWE-200 (Information Exposure) — indirect
  prompt injection into an agent with read-only Bash variants + `acceptEdits`.
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:262-274`
- **Gate 0 (intended behavior?)**: NO. The diagnostic agent is intended to analyze
  *the scanner's own artifacts*, not to grant scanned-repo content the ability to
  direct Bash reads of host files. `--permission-mode acceptEdits` (`analyze_misses.py:269`)
  auto-approves tool calls.
- **Gate 1 (reachable?)**: Yes. `invoke_diagnostic` (`analyze_misses.py:255`) →
  `_analyze_one` (`analyze_misses.py:399-426`) → `main` → `analyze-misses` entry
  point. Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes, partially. `--add-dir repo_dir`
  (`analyze_misses.py:270`) exposes a cloned external repo (input #27,
  attacker-controlled content). `--add-dir results_dir` (input #25) exposes scan
  output, which is itself influenced by the repo. The diagnostic prompt
  (`analyze_misses.py:233-252`) interpolates `finding['description']`, `evidence`,
  `results_dir`, `repo_dir`, `scan_log_path` — several attacker-influenceable.
- **Gate 2b (sanitization?)**: Partial. The tool set is restricted to `Read`,
  `Bash(grep:*)`, `Bash(wc:*)`, `Bash(ls:*)`, `Bash(find:*)`, `Bash(head:*)`,
  `Bash(tail:*)`, `Bash(cat:*)` (`analyze_misses.py:267-268`) — no `Write`/`Edit`/
  full `Bash`/`Agent`. So no host mutation/RCE via this path. But `acceptEdits`
  still auto-approves the read-only Bash variants, and `cat`/`find`/`head`/`tail`
  can read files within (and possibly beyond, depending on the CLI sandbox) the
  `--add-dir` scopes; results can be echoed into the agent's JSON stdout, which the
  harness writes to `miss_analysis.json` / `MISS_ANALYSIS.md` (local files). No
  sanitization of repo content.
- **Gate 3 (new capability?)**: Limited new capability. The attacker controls repo
  content; with this defect a crafted repo can induce the diagnostic agent to read
  files and surface their contents in the analysis output (local disclosure). No
  network tool, so no direct exfiltration; impact is bounded to what the agent writes
  into local report files. Lower than VULN-001 (no write/full-Bash/Agent).
- **Entry Point**: `analyze-misses` (after a benchmark run produces misses).
- **Data Flow**: external repo (#27) → cloned → scan produces results →
  `analyze_misses.main` loads `state.json` (#25, results_dir) → `invoke_diagnostic`
  builds prompt with `repo_dir`/`results_dir`/`evidence` (`analyze_misses.py:225-252`)
  → `subprocess.run(["claude","-p",prompt,"--allowedTools","Read","Bash(grep:*)",
  ...,"--permission-mode","acceptEdits","--add-dir",repo_dir,"--add-dir",results_dir,
  ...])` (`analyze_misses.py:262-274`). Agent reads attacker-controlled repo files;
  auto-approved `cat`/`find`/`head`/`tail`/`grep` execute induced reads.
- **Root Cause**: Same shape as VULN-001 but with a read-only Bash tool set: an
  auto-approving agent reads untrusted repo content that can prompt-inject it into
  running read-only Bash over host paths.
- **Exploitability**: Medium. Requires the operator to run `analyze-misses` on a run
  that missed a finding in a malicious repo. Outcome is local file disclosure into
  report files (no RCE, no network exfil).
- **Fix**: Run the diagnostic agent with no `Bash` variants (use `Read`/`Grep` only),
  drop `--permission-mode acceptEdits`, and scope `--add-dir` to trusted prompt
  files + the single results dir (drop `repo_dir` exposure or mount read-only in a
  sandbox).

---

## Dispositions for remaining inputs

### DESIGN-INTENT

- **#23** (benchmark ground-truth `source_code` URL → `_repo_url`,`_repo_name`,
  `_commit_hash`, `run.py:61`): Reaches INJ-class subprocess sinks in
  `clone.py` — `git fetch --depth=1 origin <commit_hash>` (`clone.py:75`),
  `git checkout <commit_hash>` (`clone.py:104`), `git clone <repo_url> <target_dir>`
  (`clone.py:96`), `git remote add origin <repo_url>` (`clone.py:70`). These argv
  lists contain NO `--` separator (verified), so a positional value beginning with
  `--` (e.g. `--upload-pack=…`) is option-injection (CWE-88) and `repo_url` may be a
  `file://`/`ssh://` URL. HOWEVER: (a) this input is local-data (tamperable
  ground-truth JSON in the harness dir); (b) the harness's designed function is
  literally to clone the repo/commit the operator-specified ground-truth points at;
  (c) a local attacker who can write the ground-truth JSON already has local
  execution on the operator host (they can edit harness code or run python directly).
  Gate 3: no new capability. DESIGN-INTENT. Hardening gap: add a `--` separator
  before positional args and validate `commit_hash` against a SHA-1/40-hex regex.
  Note: `target_dir_name` (`clone.py:23-25`) appends `_<hash[:8]>`, so the benchmark
  target_dir does NOT traverse upward even if `repo_name` is `..` (it becomes
  `.._<hash>`, a literal dir name) — contrast with #24 below.

- **#24** (`REPO_LIST.txt` URLs → `urls`, `batch/run.py:37`): Reaches two INJ sinks.
  (1) Path traversal / arbitrary deletion: `repo_name_from_url` (`run.py:27-32`)
  returns `url.split("/")[-1]` which can be `..` for a URL like `https://x/..`;
  `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)` (`run.py:54`) then resolves
  to the parent of the clone base, and `shallow_clone` calls `shutil.rmtree(target_dir)`
  (`clone.py:130`) on `--re-clone` and `git clone … <target_dir>` (`clone.py:137`).
  Verified: `os.path.join(base,'..')` resolves upward, `isdir` is True, rmtree would
  delete the parent. (2) Option injection: `git clone --depth 1 <url> <target_dir>`
  (`clone.py:137`) has no `--` separator. Both are real code defects, BUT `REPO_LIST.txt`
  is local-data (operator-curated / tamperable by a local attacker who already has
  local execution). Gate 0: cloning the repos the operator listed is the harness's
  designed function. Gate 3: no new capability for the local attacker. DESIGN-INTENT.
  Hardening gap: sanitize `repo_name_from_url` to reject `..`/path separators and
  resolve `target_dir` with `os.path.realpath` under the base; add `--` to git argv.

- **#25** (`state.json` `results_dir`/`clone_dir`, `run.py:100`; `analyze_misses.py:369`):
  Reaches filesystem sinks — `extract_cost_from_log` opens
  `<clone_dir>/benchmark_scan.log` (`run.py:318-322`); `analyze_misses` passes
  `results_dir` and `repo_dir` (its dirname) as `--add-dir` scopes to the diagnostic
  `claude` subprocess (`analyze_misses.py:270-271`) — that subprocess path is filed
  as VULN-003 (the agent reads attacker-influenced repo content; the state-supplied
  `results_dir` just selects scope). The state fields themselves are local-data
  (tamperable). A local attacker who can write `state.json` already has local
  execution. For the file-read path specifically: opening a tamperer-chosen log path
  only reads a file the tamperer already can read. DESIGN-INTENT. (The
  subprocess-mediated read of external repo content is captured separately as
  VULN-003.)

- **#28** (`--state-file` override, `analyze_misses.py:362`): Operator CLI flag,
  local-trust per the trust model ("Operator CLI/flags are local-trust"). It only
  selects which JSON file to `json.load` (`analyze_misses.py:369`). No INJ sink for
  the path itself; opening a user-specified file is the feature. DESIGN-INTENT.

### NO-MATCH

- **#26** (scan log JSONL `event`, `scan.py:128,154`): Events are `json.loads`-parsed
  and only their scalar fields are read into dicts / state (`extract_cost_from_log`
  `scan.py:138-174`; `is_rate_limit_failure` `scan.py:117-135`; `scan_status`
  `batch/utils.py:99-196`). Downstream, these values are formatted into local
  `.md`/`.json` report files (`tally.py`, `analyze_misses.py write_analysis_report`).
  No INJ-class sink: no SQL, no command exec, no path construction, no outbound URL,
  no HTML/browser rendering, no eval, no XML/email/LDAP. The report files are local
  Markdown (not served as HTML to a browser), so no XSS rendering context. Does not
  reach any sink in this class group.

### SAFE (own-class sinks reached but neutralized)

- **#27** → `shutil.rmtree` on results dirs in `scan.py` (`clean_prior_results`
  `scan.py:96-114`, `clean_incomplete_results` `scan.py:73-93`) and `find_results_dir`
  (`scan.py:52-61`): these iterate `os.listdir(clone_dir)` and operate on
  `os.path.join(clone_dir, entry)`. `entry` is a bare directory name returned by
  `listdir` (POSIX forbids `/` in names), and the `_VULNHUNT_RESULTS_` substring gate
  excludes `..` (substring not in `..`). Therefore `os.path.join(clone_dir, entry)`
  cannot escape `clone_dir` via `..` or path separators. SAFE for path traversal.
  (The same input reaches the copytree and claude-agent sinks, filed as VULN-002 and
  VULN-001/VULN-003 respectively.)

---

## Cross-class notes

- **CROSS-CLASS (LOG)**: #23/#24 `commit_hash[:8]` and repo URLs are interpolated
  into `print(...)` statements (`clone.py:62`, `run.py` status prints) and into
  `state.json`/report text. If the LOG agent wants to assess log-injection via
  newline/control-char injection into printed status lines and persisted
  state/report files, those are LOG-class. Not pursued here.

---

## Summary

| Input | Disposition | Sink |
|---|---|---|
| #23 | DESIGN-INTENT | git subprocesses, clone.py:70/75/96/104 (option inj CWE-88); local-data, no new capability |
| #24 | DESIGN-INTENT | clone.py:130/137 rmtree+clone path traversal + option inj; local-data |
| #25 | DESIGN-INTENT | run.py:318 log read; analyze_misses.py:270-271 add-dir (→ VULN-003) |
| #26 | NO-MATCH | no INJ-class sink; local .md report only |
| #27 | CANDIDATE ×3 | scan.py:206 (VULN-001, High+); batch/utils.py:73 (VULN-002, High); analyze_misses.py:262 via repo_dir (VULN-003, Medium); rmtree-on-results SAFE |
| #28 | DESIGN-INTENT | analyze_misses.py:369 json.load of operator-chosen file |

Candidates forwarded to Phase 2b: VULN-001, VULN-002, VULN-003.
