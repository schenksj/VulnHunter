# Partition SG-3 (harness) — Trace Agent Data

> Target codebase: `/Users/schenksj/tmp/x/vulnhunter`. First-party production Python under `harness/local_harness/`.
> Mode: READ-ONLY / static only — do not run code or exploit tests. Use Glob/Grep/Read.

## Partition
- **ID:** SG-3 (harness)
- **Entry point:** harness batch/benchmark CLI (`harness/local_harness/batch/run.py`, `benchmark/run.py`).
- **Reachability:** PRODUCTION — harness is run by operators to batch-scan repos; no env gate. (Treat as production: it invokes subprocesses and operates on untrusted repo content.)
- **Markers:** none (not SEQUENTIAL-FALLBACK).

## File scope (app-specific)
`harness/local_harness/clone.py`, `scan.py`, `batch/run.py`, `batch/utils.py`, `benchmark/run.py`, `benchmark/judge.py`, `benchmark/analyze_misses.py`, `benchmark/tally.py`, `benchmark/finding_history.py`, `config.py`.

## Shared infrastructure nodes used
None shared with the agent package. (Harness has its own `config.py`, `clone.py`.)

## Threat model
Although the harness CLI inputs (#33-36) are **local operator trust**, the harness exists to scan **arbitrary/untrusted repos** supplied via benchmark `source_code_url` (#33) and batch repo lists (#34). Therefore `repo_url`, `commit_hash`, and derived paths/filenames that flow from #33 into the clone/scan sinks are effectively **attacker-controlled** (any public repo in the benchmark list is attacker-authored content). This is the partition's core threat: untrusted repo content reaching dangerous sinks. Primary sinks (from recon — **HIGHEST severity**):
- `harness/local_harness/clone.py:31,65,69,74,79,95,103,136` `subprocess.run([git,...])` — `repo_url`/`commit_hash` from benchmark `source_code_url`; **NO `--` separator, NO SHA regex, NO `_reject_option_like`** (contrast with agent `clone.py`) → **CWE-88 git argument injection** (`--upload-pack=`/`--config` on `repo_url`/`commit_hash`/`url`); `target_dir` from `repo_name`/url-derived `key` → **path traversal (CWE-22)**.
- `harness/local_harness/scan.py:206-224` `subprocess.Popen(["claude","-p",prompt,"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode","acceptEdits","--add-dir",folder_path,...], cwd=folder_path)` — **HIGHEST-severity sink**: auto-approved (`acceptEdits`) agent with Bash+Write+Edit+Agent over a **cloned untrusted repo** + parent dir; `folder_path` interpolated into prompt → scanned-repo prompt injection → arbitrary Bash/file writes on host with zero confirmation.
- `harness/local_harness/scan.py:88,108` `shutil.rmtree(full_path)` / `os.remove(log_file)` — iterates `os.listdir(clone_dir)` rmtree-ing `*_VULNHUNT_RESULTS_*` entries; clone_dir holds attacker-controlled filenames → **symlink-to-dir rmtree** hazard.
- `harness/local_harness/batch/utils.py:72-73` `shutil.rmtree(dst)` / `shutil.copytree(src,dst)` — `dst`/`src` from `os.listdir(untrusted clone)` entries matching `*_VULNHUNT_RESULTS_*` → symlink/path-traversal rmtree+copy.
- `harness/local_harness/benchmark/judge.py:92-98` `subprocess.run(["claude","-p",prompt,...])` — `prompt` interpolates `results_report` (LOW-trust scanner README from untrusted repo) → judge prompt-injection (no `--allowedTools`/`acceptEdits` — impact limited to skewed judgment).
- `harness/local_harness/benchmark/analyze_misses.py:262-280` `subprocess.run(["claude","-p",prompt,"--allowedTools","Read","Bash(grep/wc/ls/find/head/tail/cat)","--permission-mode","acceptEdits","--add-dir",repo_dir,"--add-dir",results_dir,...])` — `prompt` interpolates `evidence[:500]` from LOW-trust scanner artifacts → diagnostic-agent prompt injection; `acceptEdits` + Bash subcommands over untrusted `repo_dir`/`results_dir`.

Treat #33 as the attacker-controlled pivot (repo_url/commit_hash/derived paths/filenames) and trace it forward into every sink above.

## Inputs (inventory #33-36)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 33 | Benchmark `source_code_url` | `harness/clone.py:10` (`parse_source_url`) | `repo_url`,`commit_hash` | clone_at_commit | local (but content is untrusted attacker repo) |
| 34 | Batch repo list file | `harness/config.py:39` (`BATCH_REPO_LIST_FILE`) | repo URLs | batch scan | local |
| 35 | Ground-truth / state files | `harness/config.py:13,44` | JSON state/history | benchmark tally | local |
| 36 | Harness env (model, timeouts) | `harness/config.py:21-32` | constants | scan/judge | local |
