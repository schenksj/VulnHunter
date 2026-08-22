# Partition SG-7 — harness (batch / benchmark)

**Entry Point:** batch/benchmark clone + judge
**App-Specific Files (trace scope):**
- `harness/local_harness/clone.py`
- `harness/local_harness/batch/run.py`, `batch/utils.py`
- `harness/local_harness/benchmark/run.py`, `benchmark/judge.py`, `benchmark/analyze_misses.py`
- `harness/local_harness/scan.py`
**Shared nodes used:** harness config/io (`config.py`)

## Assigned Inputs

Paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/harness/local_harness/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| C1 | file content | `batch/utils.py:25-29` | `REPO_LIST.txt` `line` → `urls` | `parse_repo_list` | untrusted (repo list) |
| C2 | repo URL | `batch/run.py:52-54` | `url`,`name`,`target_dir` | `cmd_scan` | untrusted |
| C3 | URL → dir name | `batch/run.py:27-32` | `name = url.split('/')[-1]` | `repo_name_from_url` | untrusted (path component) |
| C4 | benchmark JSON | `benchmark/run.py:57-65` | `finding["source_code"]` (repo url/commit) | `load_all_benchmarks` | untrusted |
| C5 | URL parse | `clone.py:10-20` | `repo_url`,`repo_name`,`commit_hash` (no validation) | `parse_source_url` | untrusted |
| C6 | scan log JSONL | `scan.py:44-49,238-249` | `line` → `event` | `scan_folder` | untrusted (tool output) |
| C7 | scan README | `benchmark/judge.py:47-53` | `report` | `read_results_report` | untrusted (scan artifact) |
| C8 | finding+evidence | `benchmark/analyze_misses.py:255-274` | `finding`,`evidence`,`results_dir` | `invoke_diagnostic` | untrusted |
| C9 | CLI args | `batch/run.py:138-152`, `benchmark/run.py:349-367` | `--re-clone,--max-workers,--upload-dir,--readonly,repos,findings` | argparse | semi-trusted (operator) |
| C10 | state JSON | `benchmark/run.py:98-104` | `state` | `load_state` | semi-trusted (local) |

## Known guard status (HIGHEST-PRIORITY LEAD)
- **git clone/fetch/remote add/checkout (harness)** `clone.py:69-106,136`: **WEAK / DIVERGENT** vs agent — **no `--` separator, no leading-dash rejection**, `parse_source_url` (C5) does **zero validation**. A `REPO_LIST.txt`/benchmark entry starting with `-` or using `ext::`/`file://` transport is an **argv/transport injection primitive**. Phase 2 candidate (CWE-88/CWE-77).
- **harness clone dest** `batch/run.py:54`, `clone.py:25,57,91`: **WEAK** — `repo_name_from_url` = `url.split('/')[-1]`; crafted last segment (`..`, empty) controls `os.path.join` clone / `rmtree` target under `BATCH_CLONE_BASE_DIR`. No sanitizer. Phase 2 candidate (CWE-22 path traversal).
- `claude -p <prompt>` CLI `scan.py:206`, `judge.py:92`, `analyze_misses.py:262`: prompt embeds untrusted README/finding — plain concatenation, prompt-injection surface.

## Threat model
Lower trust than agent (operator authors `REPO_LIST.txt`, runs on own box) — but the argv/transport-injection and path-traversal guards the agent has are **missing** here. Attacker = whoever supplies a repo URL / benchmark entry / scan artifact the operator feeds in. Trace C1→C5 into the git subprocess and into clone/rmtree path construction. Evaluate whether unvalidated URL → `-`-leading or `ext::`/`file://` transport reaches git argv, and whether `..`/empty last-segment reaches a filesystem destructive op.
