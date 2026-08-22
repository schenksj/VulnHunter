# Partition SG-4: harness benchmark

## Entry Point
`benchmark.run`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 38 | Benchmark ground truth JSON | harness/local_harness/benchmark/run.py:* | ground truth entries | local/operator |
| 39 | Source code URL (benchmark) | harness/local_harness/clone.py:11-20 | `source_code_url` | local/operator |
| 42 | Git repo URL (harness clone) | harness/local_harness/clone.py:41 | `repo_url` | local/operator |
| 43 | Commit hash (harness) | harness/local_harness/clone.py:17 | `commit_hash` | local/operator |
| 45 | Scan results JSON log | harness/local_harness/scan.py:138-174 | parsed JSON events | local (scan output) |
| 46 | Finding history JSON | harness/local_harness/benchmark/finding_history.py:* | history entries | local/operator |
| 51 | File: Benchmark JSON entries | harness/local_harness/benchmark/run.py | `source_code` URLs | local/operator |
| 52 | File: state.json | harness/local_harness/benchmark/run.py | state entries | local (scan output) |
| 53 | File: Scan README.md | harness/local_harness/benchmark/judge.py:92 | report markdown | attacker-influenced |

## App-Specific Files
- harness/local_harness/benchmark/run.py
- harness/local_harness/benchmark/analyze_misses.py
- harness/local_harness/benchmark/finding_history.py
- harness/local_harness/benchmark/judge.py
- harness/local_harness/benchmark/tally.py
- harness/local_harness/clone.py
- harness/local_harness/scan.py
- harness/local_harness/config.py

## Shared Infrastructure Used
- harness config: harness/local_harness/config.py

## Sinks
| # | Location | Sink Type | Expression |
|---|---|---|---|
| S10 | harness/local_harness/clone.py:31-32 | subprocess.run (no shell=True) | `["git", "rev-parse", "HEAD"]` |
| S11 | harness/local_harness/clone.py:65-66 | subprocess.run (no shell=True) | `["git", "init"]` |
| S12 | harness/local_harness/clone.py:69-70 | subprocess.run (no shell=True) | `["git", "remote", "add", "origin", repo_url]` |
| S13 | harness/local_harness/clone.py:74-76 | subprocess.run (no shell=True) | `["git", "fetch", ..., repo_url, commit_hash]` |
| S14 | harness/local_harness/clone.py:95-97 | subprocess.run (no shell=True) | `["git", "clone", repo_url, target_dir]` |
| S15 | harness/local_harness/clone.py:136-137 | subprocess.run (no shell=True) | `["git", "clone", "--depth", "1", url, target_dir]` |
| S16 | harness/local_harness/benchmark/judge.py:92 | subprocess.run (via SDK) | `[claude, -p, prompt, ...]` |
| S17 | harness/local_harness/benchmark/analyze_misses.py:278 | subprocess.run (via SDK) | `[claude, -p, prompt, ...]` |
| F5 | harness/local_harness/scan.py:44-45 | open(path, "rb") | `_tail_lines(path)` |
| F6 | harness/local_harness/scan.py:238 | open(log_file, "w") | scan log write |

## Threat Model
- **No app-layer auth enforcement.** CLI tool, local operator.
- **Attacker controls:** CLI args, benchmark JSON entries, source_code URLs, scan results.
- **Most dangerous data flow:** Scan README.md (#53) flows into LLM judge prompt (S16) — attacker-influenced report text interpolated into LLM prompt.

## Pre-Existing Defenses
- All subprocess: List-form argv (no `shell=True`)

## Dynamic Dispatch Patterns
- `PHASE_TO_PROMPT` dict: maps phase keys to prompt file lists in analyze_misses.py
- `_type_to_class()`: maps vuln types to agent classes via type_map dict

## Codebase root
`/Users/schenksj/tmp/x/hunting/vulnhunter`
