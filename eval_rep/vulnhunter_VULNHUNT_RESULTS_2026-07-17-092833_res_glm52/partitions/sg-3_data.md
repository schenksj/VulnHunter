# Partition SG-3 (harness) — Trace Agent Data

**Partition ID**: SG-3 (harness)
**Entry points**: `harness/local_harness/benchmark/run.py` (`benchmark.run`),
`harness/local_harness/batch/run.py` (`batch.run scan`),
`harness/local_harness/benchmark/analyze_misses.py` (`analyze-misses`)
**Trust model (from Phase 1)**: App-layer auth = NONE, caller-identity binding = NONE,
per-resource authorization = NONE. Highest-reachability attacker = anyone who controls the
contents of a scanned repo (benchmark known-vulnerable repos, `REPO_LIST.txt` targets,
external-repo), or a local attacker who tampers with `state.json`/ground-truth URLs.
Operator CLI/flags are local-trust.
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`

## Assigned inputs (trace ALL)

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 23 | harness: benchmark ground-truth `source_code` URL | `harness/local_harness/benchmark/run.py:61` | `_repo_url`,`_repo_name`,`_commit_hash` | local-data (tamperable) |
| 24 | harness: `REPO_LIST.txt` URLs | `harness/local_harness/batch/run.py:37` | `urls` | local-data |
| 25 | harness: `state.json` (`results_dir`,`clone_dir`) | `harness/local_harness/benchmark/run.py:100`; `analyze_misses.py:369` | state fields | internal (tamperable) |
| 26 | harness: scan log JSONL | `harness/local_harness/scan.py:128,154` | `event` | internal (repo-influenced) |
| 27 | harness: cloned repo tree (scan target) | `harness/local_harness/scan.py:56,81,104` | `entry` (listdir) | external-repo |
| 28 | harness: `--state-file` override | `harness/local_harness/benchmark/analyze_misses.py:362` | `state_file` | local |

## File scope (app-specific; production only)

`harness/local_harness/benchmark/run.py`, `harness/local_harness/clone.py`,
`harness/local_harness/scan.py`, `harness/local_harness/batch/run.py`,
`harness/local_harness/batch/utils.py`, `harness/local_harness/benchmark/judge.py`,
`harness/local_harness/benchmark/analyze_misses.py`, `harness/local_harness/benchmark/tally.py`,
`harness/local_harness/benchmark/finding_history.py`, `harness/local_harness/config.py`.
Self-contained — no shared infra nodes from the agent.

## Relevant trust boundaries (Phase 1)

- harness ground-truth URL → git: `harness/local_harness/clone.py:10-20,41-117` —
  **no validation**: commit_hash unvalidated, no `--` separator, no SHA regex.
- harness repo name → path: `harness/local_harness/clone.py:23-25`; `batch/run.py:27-32,54` —
  **none**: `..`/`/` not rejected; `target_dir = os.path.join(CLONE_BASE_DIR, key)` traverses upward.
- cloned repo → SDK session: `harness/local_harness/scan.py:206` — tool allow-list does NOT
  strip Bash (gap vs agent `runner.py:644`).
- `is_at_commit`: `harness/local_harness/clone.py:36` — `startswith(commit_hash[:8])` on
  stdout; 8-hex prefix, no constant-time, no full-hash verify.
- `_VULNHUNT_RESULTS_` substring tag (`scan.py:57,82,105`) gates `shutil.rmtree`/`copytree`.

## Phase 1 candidate leads in this partition (verify or refute; do NOT inherit as findings)

- C-1 [external-repo→RCE] harness `scan.py:206-224`: `claude` subprocess runs with
  `Read Write Edit Bash Agent` + `permission-mode acceptEdits` over cloned repos whose
  contents are attacker-controllable. `--add-dir` exposes parent dir. `--readonly` only edits
  the prompt; does NOT remove Bash from the tool list. Highest-impact candidate (CWE-78/94).
  Same shape in `analyze_misses.py:262-280`.
- C-5 [local-data→CWE-88] `harness/local_harness/clone.py:75,104`: `git fetch --depth=1
  origin <commit_hash>` and `git checkout <commit_hash>` with no `--` separator and no SHA
  validation; `commit_hash = parts[-1]` of ground-truth `source_code` URL. Tampered URL ending
  in `--upload-pack=…` = option injection. Also `git clone <repo_url> <target_dir>` (`:96`)
  and `git clone --depth 1 <url> <target_dir>` (`:137`) accept `file://`/`ssh://`/unvalidated
  URLs with no `--`.
- C-6 [local-data→CWE-22] `harness/local_harness/clone.py:23-25` + `batch/run.py:27-32,54`:
  repo name derived from URL segment 4 / `basename` without sanitization; `target_dir =
  os.path.join(CLONE_BASE_DIR, key)` traverses upward when name is `..` or contains `/`.
  `shutil.rmtree(target_dir)` (`clone.py:57,91,130`) and `git clone … target_dir` operate
  outside base dir.
- C-7 [external-repo→CWE-200/22] `harness/local_harness/batch/utils.py:68-73`:
  `shutil.copytree(src, dst)` over `*_VULNHUNT_RESULTS_*` dirs inside cloned repos uses default
  `symlinks=False` → follows symlinks. Attacker-planted symlink in a results dir pointing at
  `/etc/passwd` is copied as a real file into `BATCH_UPLOAD_DIR` → local info disclosure. The
  `_VULNHUNT_RESULTS_` substring tag also gates `shutil.rmtree`, so a planted dir name can
  trigger deletion of an attacker-chosen path.
- C-15 [integrity] `harness/local_harness/clone.py:36`: `is_at_commit` matches
  `commit_hash[:8]` via `startswith`; collision-suffixed/crafted hash can make the harness reuse
  a wrong-commit clone. Benchmark validity impact, not auth bypass.
