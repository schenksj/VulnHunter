# SG-3 Data — Harness batch/benchmark

## Inputs

| # | Source type | Location | Variable | Entry point | Trust level | Notes |
|---|---|---|---|---|---|---|
| 19 | Batch repo list file lines | `harness/local_harness/batch/utils.py:25` | `raw_url` | `python -m local_harness.batch.run scan` | privileged | Lines from `REPO_LIST.txt` become clone targets. |
| 20 | Benchmark `source_code_url` JSON | `harness/local_harness/benchmark/run.py`, `harness/local_harness/clone.py` | `source_code_url` | benchmark mode | privileged | Parsed into repo URL + commit hash; drives harness clone. |

## Entry Points

- `python -m local_harness.batch.run scan`
- `python -m local_harness.benchmark.run`

## App-Specific Files

- `harness/local_harness/scan.py`
- `harness/local_harness/clone.py`
- `harness/local_harness/batch/run.py`
- `harness/local_harness/batch/utils.py`
- `harness/local_harness/benchmark/run.py`
- `harness/local_harness/benchmark/judge.py`
- `harness/local_harness/benchmark/analyze_misses.py`
- `harness/local_harness/benchmark/tally.py`

## Shared Infrastructure Nodes Used

- harness config (`harness/local_harness/config.py`)
- _url helpers (if shared)

## Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization | Attacker profile |
|---|---|---|---|---|
| Harness batch/benchmark | NONE | Tokens used for clone/issues, validated by GitHub | NONE | Operator / anyone who can place entries in `REPO_LIST.txt`. |
| Harness benchmark | NONE | Tokens used for clone, validated by GitHub | NONE — benchmark clones arbitrary public URLs by design | Operator. |

| Entry-point group | Attacker controls | Attacker does NOT control | Existing attacker capabilities |
|---|---|---|---|
| Harness batch/benchmark | #19 repo list lines, #20 benchmark source-code URLs | Token secrets, harness config path | Can cause harness to clone and scan arbitrary repo URLs. |
