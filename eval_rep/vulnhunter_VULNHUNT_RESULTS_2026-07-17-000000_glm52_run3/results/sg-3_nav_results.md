# Partition SG-3 (harness) — NAV Trace Results

> Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity
> spoofing, confused deputy, security signal spoofing, mass assignment, parameter
> pollution, path/identity confusion per partition threat model).
> Target: `/Users/schenksj/tmp/x/vulnhunter` — first-party Python under
> `harness/local_harness/`. Mode: READ-ONLY/static.
> Threat model: #33 `source_code_url` repo_url/commit_hash/derived paths/filenames and
> #34 batch repo-list URLs are treated as **attacker-controlled** (the harness scans
> arbitrary public repos).

## Disposition Summary

| Input | Disposition | Sink / reason |
|---|---|---|
| #33 source_code_url | CANDIDATE (VULN-001) | scan.py:206-224 confused deputy |
| #33 source_code_url | CANDIDATE (VULN-003) | analyze_misses.py:262-280 confused deputy |
| #33 source_code_url | CROSS-CLASS (INJ) | clone.py:70,75,96,103 git arg injection |
| #33 source_code_url | SAFE (path traversal) | clone.py target_dir — suffix-join blocks escape |
| #34 batch repo list | CANDIDATE (VULN-001) | scan.py:206-224 confused deputy (via folder_path) |
| #34 batch repo list | CANDIDATE (VULN-004) | clone.py:120-149 / batch/run.py:54 path traversal via `..` |
| #34 batch repo list | CANDIDATE (VULN-002) | batch/utils.py:73 copytree symlink-follow exfil |
| #34 batch repo list | SAFE (scan.py rmtree) | scan.py:88,108 modern rmtree refuses root symlinks |
| #34 batch repo list | CROSS-CLASS (INJ) | clone.py:137 shallow_clone git arg injection |
| #35 ground-truth/state files | NO-MATCH | local-trust JSON; paths stored are #33/#34-derived (covered above) |
| #36 env constants | NO-MATCH | model/timeouts — not attacker-controlled, no NAV sink |

---

## CANDIDATE

### [VULN-001] Auto-accepting scan agent is a confused deputy over untrusted repo content
- **Input**: #33 (benchmark `source_code_url` → `repo_url`/`repo_name`/`commit_hash` →
  `clone_dir`/`folder_path`) and #34 (batch repo-list URL → `repo_name_from_url` →
  `target_dir`/`folder_path`). Both produce `folder_path` pointing at a clone of an
  attacker-authored repo.
- **Class**: CWE-290 (Identity Spoofing / Security Signal Spoofing) + CWE-591 (Confused Deputy)
- **Severity**: High+ (unauthenticated repo author → arbitrary Bash/file write on operator host)
- **Location**: `harness/local_harness/scan.py:206-224` (`scan_folder`)
- **Gate 0 (intended behavior?)**: NOT eliminated. Scanning untrusted repos is the intended
  feature, but launching the deputy with `--permission-mode acceptEdits` + Bash/Write/Edit/Agent
  and `cwd=folder_path` over the untrusted clone (+ parent dir via `--add-dir
  os.path.dirname(folder_path)`) auto-accepts the deputy's actions without confirmation. That
  is a security check (human confirmation) being unconditionally disabled, not a feature working
  as designed. NAV-specific Gate 0 exemption for identity/security-signal spoofing applies.
- **Gate 1 (reachable?)**: PRODUCTION. `scan_folder` ← `scan_folder_with_retry` ←
  `scan_targets` (`scan.py:341`) ← `batch/run.py:96` (`cmd_scan`) and
  `benchmark/run.py:197` (`phase_scan`). No env gate.
- **Gate 2a (attacker-controlled?)**: Yes. Per threat model, #33/#34 repos are attacker-authored.
  `folder_path` (the cloned repo dir) AND the repo's file contents are attacker-controlled. The
  prompt at `scan.py:192-193` interpolates `folder_path` directly:
  `f"/vulnhunt {folder_path}\n\n..."`; the deputy also reads attacker-authored files inside
  `folder_path` as part of scanning.
- **Gate 2b (sanitization?)**: None. `folder_path` is interpolated raw into the prompt. No prompt
  framing isolates repo content from instructions. `--permission-mode acceptEdits` disables
  per-action confirmation for Bash/Write/Edit/Agent.
- **Gate 3 (new capability?)**: New capability demonstrated. A public-repo author (no operator
  credentials) steers the deputy, which holds the operator's filesystem/process capabilities, to
  run arbitrary Bash and write arbitrary files on the operator host with zero confirmation — via
  attacker-authored content inside `folder_path` (prompt injection in repo files / `folder_path`
  in the prompt). The operator would not otherwise execute attacker-supplied Bash on their host.
- **Entry Point**: `batch scan` (`batch/run.py`) and `benchmark run` (`benchmark/run.py`).
- **Data Flow**: #33 `finding["source_code"]` → `parse_source_url` (`clone.py:10`) →
  `repo_url`,`repo_name`,`commit_hash` → `target_dir_name` (`clone.py:23`) → `clone_dir`
  (`benchmark/run.py:84`) → `clone_at_commit` → `scan_targets` targets →
  `scan_folder(folder_path=clone_dir)` (`scan.py:177`) → prompt (`:192-193`) + `subprocess.Popen`
  (`:206-224`) with `--permission-mode acceptEdits`,`--allowedTools Read Write Edit Bash Agent`,
  `cwd=folder_path`, `--add-dir folder_path`, `--add-dir os.path.dirname(folder_path)`.
  #34: `parse_repo_list` (`batch/utils.py:16`) → `repo_name_from_url` (`batch/run.py:27`) →
  `target_dir` (`batch/run.py:54`) → `shallow_clone` → `folders` → `scan_targets` → same sink.
- **Root Cause**: An auto-accepting LLM deputy (Bash/Write/Edit/Agent, `acceptEdits`) is pointed
  at attacker-controlled content with no isolation; the scanned repo impersonates the trusted
  instruction principal to the deputy, exercising the operator's capabilities on the attacker's
  behalf.
- **Exploitability**: High. Any repo in the benchmark set / batch list is attacker-authored; no
  authentication or sandboxing. Prompt injection in committed repo files (or the `folder_path`
  interpolation) yields arbitrary command/file execution on the host.

---

### [VULN-002] Symlink identity/path confusion in result collection exfiltrates arbitrary host directories
- **Input**: #34 (batch repo-list URL → cloned repo contents, incl. attacker-committed symlinks).
  Also reachable second-order from #33 via any flow that runs `collect_results` over clones.
- **Class**: CWE-591 / CWE-403 / CWE-22 (identity & path confusion: attacker-controlled symlink
  impersonates a results directory; deputy copies its target)
- **Severity**: High (arbitrary host directory contents staged into `to_upload/` for exfiltration)
- **Location**: `harness/local_harness/batch/utils.py:69-73` (`collect_results`)
- **Gate 0 (intended behavior?)**: NOT eliminated. Collecting operator scan results is intended,
  but trusting attacker-controlled in-repo entry names/symlinks as legitimate result dirs is not.
- **Gate 1 (reachable?)**: PRODUCTION. `collect_results` ← `cmd_collect` (`batch/run.py:129`)
  ← `main` (`batch/run.py:168`). CLI subcommand; no env gate.
- **Gate 2a (attacker-controlled?)**: Yes. `collect_results` iterates `os.listdir(clone_base)`
  entry dirs, then `os.listdir(entry_path)` for each clone (`batch/utils.py:52,60`). The clone dir
  is attacker-authored content; `git clone` preserves committed symlinks. An attacker commits a
  symlink named e.g. `evil_VULNHUNT_RESULTS_` → `~/.ssh` (or any host dir). The symlink name
  satisfies the `"_VULNHUNT_RESULTS_" in d` filter (`:56,61`).
- **Gate 2b (sanitization?)**: None. No symlink rejection, no realpath confinement, no ownership
  check. `os.path.isdir(...)` at `:61` FOLLOWS the symlink → True. `shutil.copytree(src, dst)`
  at `:73` uses default `symlinks=False`, which FOLLOWS the src symlink and copies the real
  target directory's contents into `dst = upload_dir/<name>`. (`shutil.rmtree(dst)` at `:72` only
  fires if dst pre-exists from a prior collect; not the primary vector.)
- **Gate 3 (new capability?)**: New capability. Attacker causes the operator's harness to copy
  the contents of an arbitrary host directory (the symlink target) into `to_upload/`, which the
  operator then inspects/uploads — cross-trust-boundary disclosure the attacker could not
  otherwise obtain.
- **Entry Point**: `batch run collect` (`batch/run.py`).
- **Data Flow**: #34 URL → `shallow_clone` (clone with committed symlink) → `collect_results`
  (`batch/utils.py:33`) → `os.listdir(entry_path)` (`:60`) → `d` = symlink name matching
  `*_VULNHUNT_RESULTS_*` → `os.path.isdir(join(entry_path,d))` follows symlink (`:61`) →
  `src=join(entry_path,d)` (symlink), `dst=join(upload_dir,d)` (`:69-70`) →
  `shutil.copytree(src,dst)` (`:73`) follows symlink → target dir contents copied to upload dir.
- **Root Cause**: The collector trusts in-repo entry names as legitimate result-directory
  identities and follows symlinks (`copytree` default) without confining to a known results dir
  produced by the scan itself.
- **Exploitability**: High. A single committed symlink in any batch-list repo triggers it on
  `collect`. `git clone` preserves symlinks; `os.path.isdir` and `copytree(symlinks=False)` both
  follow them.

---

### [VULN-003] Diagnostic agent confused deputy: `Bash(find:*)` + acceptEdits over untrusted repo/results
- **Input**: #33 (benchmark `source_code_url` → `results_dir`/`repo_dir` = clone dir holding
  attacker-authored content; `evidence[:500]` derived from LOW-trust scanner artifacts inside the
  clone). Also #34 via batch clones that get analyzed.
- **Class**: CWE-290 (Security Signal Spoofing) + CWE-591 (Confused Deputy)
- **Severity**: High+ (arbitrary command execution on operator host via `find -exec` under
  acceptEdits)
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:262-280` (`invoke_diagnostic`)
- **Gate 0 (intended behavior?)**: NOT eliminated. Diagnosing misses is intended, but
  `--permission-mode acceptEdits` + `Bash(find:*)` over attacker-controlled `repo_dir`/artifacts
  auto-accepts deputy actions; a security check is unconditionally disabled.
- **Gate 1 (reachable?)**: PRODUCTION. `invoke_diagnostic` ← `_analyze_one`
  (`analyze_misses.py:418`) ← `main` ThreadPoolExecutor (`:429`). CLI entry; no env gate.
- **Gate 2a (attacker-controlled?)**: Yes. `repo_dir = os.path.dirname(miss["results_dir"])`
  (`:416`) — the cloned untrusted repo; `results_dir` holds scanner artifacts derived from
  attacker repo content. The prompt (`build_diagnostic_prompt`, `:225-252`) interpolates
  `evidence[:500]` (`:248`) extracted from those artifacts (`locate_loss_phase`) and references
  `repo_dir`/`scan_log_path`. All attacker-influenceable.
- **Gate 2b (sanitization?)**: None. Prompt interpolates `evidence[:500]` raw; no instruction
  isolation from repo content. `--allowedTools` includes `Bash(find:*)` (`:267`). The Claude Code
  Bash permission pattern `Bash(find:*)` matches any command starting with `find`, including
  `find . -exec <arbitrary> \;` / `find -delete`. Under `acceptEdits` (`:269`) these run without
  confirmation. `--add-dir repo_dir`, `--add-dir results_dir` (`:270-271`) grant filesystem scope.
- **Gate 3 (new capability?)**: New capability. Attacker repo author steers the deputy (via
  injected evidence/artifact content) to execute `find -exec` → arbitrary OS command on the host,
  with zero confirmation — capability the operator would not otherwise grant the repo author.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`.
- **Data Flow**: #33 → `clone_at_commit` → scan → `results_dir`/`repo_dir` → state.json (#35
  read) → `miss["results_dir"]` (`analyze_misses.py:384`) → `repo_dir=dirname(results_dir)`
  (`:416`) → `build_diagnostic_prompt` interpolates `evidence[:500]` (`:248`) → `cmd`
  (`:262-274`) with `Bash(find:*)`,`acceptEdits`,`--add-dir repo_dir/results_dir` →
  `subprocess.run(cmd)` (`:278`).
- **Root Cause**: An auto-accepting deputy with `find -exec`-capable Bash is pointed at
  attacker-controlled content; repo content impersonates trusted diagnostic input to the deputy.
- **Exploitability**: High. Separate sink/fix from VULN-001 (different tool set, different
  entry point, different invocation), so recorded independently.

---

### [VULN-004] Batch `shallow_clone` path traversal via `..` repo name → destructive rmtree / arbitrary-dir scan
- **Input**: #34 (batch repo-list URL → `repo_name_from_url` → `target_dir`).
- **Class**: CWE-22 / CWE-591 (path & identity confusion: attacker URL yields `name=".."`,
  `target_dir` escapes clone base)
- **Severity**: High (destructive `shutil.rmtree` of parent dir, e.g. entire vulnhunter repo;
  also points the auto-accept scan agent at an arbitrary/host directory)
- **Location**: `harness/local_harness/batch/run.py:54` + `harness/local_harness/clone.py:120-149`
  (`shallow_clone`)
- **Gate 0 (intended behavior?)**: NOT eliminated. Cloning a named repo is intended, but
  allowing the URL's final path segment to be `..`/`.` so `target_dir` escapes the clone base is
  not an intended capability.
- **Gate 1 (reachable?)**: PRODUCTION. `cmd_scan` (`batch/run.py:35`) ← `main` (`:134`). No env
  gate.
- **Gate 2a (attacker-controlled?)**: Yes. `repo_name_from_url(url)` (`batch/run.py:27-32`)
  returns `url.rstrip("/").split("/")[-1]` (`.git` stripped). An attacker-supplied batch-list URL
  whose final segment is `..` (e.g. `https://github.com/attacker/../..` or any URL ending `..`)
  yields `name=".."`. `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)`
  (`batch/run.py:54`) = `REPO_ROOT/repos_being_scanned/..` → normalizes to `REPO_ROOT`.
  `name="."` yields the clone base itself.
- **Gate 2b (sanitization?)**: None. No `realpath` confinement, no `os.path.basename`
  normalization, no rejection of `.`/`..`. Contrast the benchmark path where
  `target_dir_name` (`clone.py:23`) appends `_{commit_hash[:8]}`, which prevents a bare `..`
  escape — batch has no such suffix.
- **Gate 3 (new capability?)**: New capability. With `--re-clone`, `shallow_clone`
  (`clone.py:130`) executes `shutil.rmtree(target_dir)` on `REPO_ROOT` → deletes the entire
  vulnhunter repo (and any `name="../X"` variant deletes a sibling). Without `--re-clone`, the
  existing dir is "reused" and `target_dir` is passed to `scan_targets` → `scan_folder`
  (`scan.py:206`) runs the auto-accept deputy (`VULN-001`) with `cwd=REPO_ROOT` / an arbitrary
  host directory. Operator would not otherwise rmtree their repo or scan arbitrary host dirs.
- **Entry Point**: `batch run scan [--re-clone]`.
- **Data Flow**: #34 URL → `parse_repo_list` (`batch/utils.py:16`) → `repo_name_from_url`
  (`batch/run.py:27`) returns `..` → `target_dir=os.path.join(BATCH_CLONE_BASE_DIR,"..")`
  (`:54`) → `shallow_clone(url,target_dir)` (`:55`,`clone.py:120`) → `os.path.isdir(target_dir)`
  True (`:125`) → (re_clone) `shutil.rmtree(target_dir)` (`:130`) OR (no re_clone) reuse →
  `folders.append(target_dir)` (`:60`) → `scan_targets` → `scan_folder(folder_path=REPO_ROOT)`
  (`scan.py:206-224`).
- **Root Cause**: `repo_name_from_url` trusts the URL's last slash-segment as a safe directory
  name; `os.path.join` then resolves `..`/`.` outside the clone base with no confinement.
- **Exploitability**: High. Single attacker line in `REPO_LIST.txt`.

---

## CROSS-CLASS

- **CROSS-CLASS (#33, clone.py:70,75,96,103, suspected class: INJ)**: `repo_url`/`commit_hash`
  from `parse_source_url` are passed to `subprocess.run(["git",...])` with NO `--` separator and
  NO SHA/URL option-rejection. `repo_url`/`commit_hash` beginning with `--` (e.g.
  `--upload-pack=`, `--config=core.sshCommand=`) yield git argument injection (CWE-88). Contrast
  agent `clone.py` which has `_reject_option_like`. Routes to INJ.
- **CROSS-CLASS (#34, clone.py:137, suspected class: INJ)**: `shallow_clone` passes batch-list
  `url` to `["git","clone","--depth","1",url,target_dir]` with no `--` separator / option
  rejection → same CWE-88 git argument injection. Routes to INJ.
- **CROSS-CLASS (#33, judge.py:92-98, suspected class: INJ/LOG-prompt-injection)**: `prompt`
  interpolates `results_report` (scanner README from untrusted repo) into `claude -p` with NO
  `--allowedTools` and NO `acceptEdits` (default permission). No deputy capability is exercised;
  impact is prompt-injection skewing judge output. Not a NAV-class sink (no auto-accept deputy, no
  identity/security-signal header, no authz decision). Routes to INJ/LOG.

---

## SAFE / NO-MATCH (NAV-class)

- **SAFE (#33, clone.py target_dir path traversal)**: `target_dir_name(repo_name, commit_hash)`
  (`clone.py:23`) produces `f"{repo_name}_{commit_hash[:8]}"`. `repo_name` and `commit_hash` are
  single URL slash-segments (cannot contain `/`), and the `_{commit[:8]}` suffix means even
  `repo_name=".."` becomes the literal component `".._xxxxxxxx"` inside `CLONE_BASE_DIR` — no
  path escape. Benchmark flow `clone_dir` (`benchmark/run.py:84`) is therefore confined.
- **SAFE (#34, scan.py:88 / scan.py:108 rmtree path traversal)**: `clean_incomplete_results`
  and `clean_prior_results` iterate `os.listdir(clone_dir)` and `shutil.rmtree(full_path)` for
  `*_VULNHUNT_RESULTS_*` entries. `os.listdir` entry names are single components (cannot contain
  `/`), so `full_path` stays within `clone_dir`. A planted root symlink is refused by
  `shutil.rmtree` ("Cannot call rmtree on a symbolic link" → OSError abort, not deletion); modern
  rmtree does not follow interior symlinks for deletion. No path-traversal/deletion primitive.
  (The symlink-follow exfil primitive lives in `copytree`, captured as VULN-002.)
- **NO-MATCH (#35, ground-truth/state files)**: `state.json`/`finding_history.json`/ground-truth
  JSON are local-trust operator files (not attacker-controlled per threat model). They are read
  by `load_state`, `tally`, `finding_history`, `analyze_misses`. Any path values they carry
  (`clone_dir`, `results_dir`) are second-order derivatives of #33/#34 already covered by
  VULN-001/003/004. No independent NAV sink.
- **NO-MATCH (#36, env constants)**: `MODEL`, timeouts, retry/backoff constants
  (`config.py:17-32`) are not attacker-controlled and reach no NAV-class sink.
- **NO-MATCH (#33, judge.py:92-98)**: see CROSS-CLASS above — no NAV-class sink.

---

## Absent-Input / Conditional Validation Bypass Analysis

No CVB (CWE-306) findings. The harness is a CLI; there are no authentication/session/IP-binding
conditionals that could fail open. `--permission-mode acceptEdits` (scan.py:211,
analyze_misses.py:269) is applied **unconditionally** (not gated on an input whose absence would
skip it) — which is precisely why VULN-001/VULN-003 are confused-deputy candidates rather than
CVB. No CSRF surface (no HTTP endpoints).

## Authorization Helper Coverage Audit

N/A. The harness has no HTTP routes, auth decorators, or resource-ownership checks; it is a
batch CLI operating on local clones. The nearest authorization boundary is the operator-to-host
trust boundary violated by VULN-001/003/004 (deputy auto-accept + path escape), already captured.
