# SG-3 — harness (App 2: harness/local_harness)

**Entry points:** `batch/run.py`, `benchmark/run.py`, `analyze_misses.py`
**Target codebase root:** `/Users/schenksj/tmp/x/vulnhunter`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 23 | Benchmark ground-truth JSON (`benchmark/ground_truth/*.json`) | benchmark/run.py:56-65; analyze_misses.py:448-451 | `findings`,`source_code` | S file / A-authored |
| 24 | GT `source_code` → repo_url/commit/dirname | clone.py:10-20 | `parse_source_url` | A-influenced → git argv + paths |
| 25 | `REPO_LIST.txt` URL list | batch/utils.py:16-30; config.py:39 | `urls` | O/A URL → git clone |
| 26 | Repo name derived from URL (last path seg) | batch/run.py:27-32 | `repo_name_from_url` | A-der (path join) |
| 27 | Cloned repo working tree (scanned + code-exec unless `--readonly`) | scan.py:206-224 | `scan_folder` | A |
| 28 | Scan log JSONL (LLM/subproc output) | scan.py:44-49,121-174; batch/utils.py:130-154 | `event` dicts | A-der |
| 29 | Results README (→ judge LLM prompt verbatim) | judge.py:47-53 | `results_report` | A |
| 30 | `judge`/`analyze_misses` LLM stdout JSON | judge.py:122-151; analyze_misses.py:300-316 | `json.loads` | A-der |
| 31 | `state.json` / `finding_history.json` | benchmark/run.py:98-104; finding_history.py:15-22 | `load_state` | L |
| 32 | CLI args (batch/benchmark/analyze; `--state-file`,`--upload-dir` arbitrary paths) | batch/run.py:139-152; benchmark/run.py:349-367; analyze_misses.py:356-362 | `args.*` | O |

## App-Specific Files
harness/local_harness/scan.py, clone.py, batch/*, benchmark/*

## Shared Nodes Used
config

## Threat Model
Operator-run batch/benchmark. Attacker controls target-repo working tree (#27),
GT `source_code` URL (#24 → git argv + path join), results README fed verbatim to
judge LLM (#29). No app auth. Priority: harness/clone.py:136 and GT path lack `--`
guard before git clone (argv-injection via `-`-leading URL).
