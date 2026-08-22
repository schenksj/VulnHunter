# SG-4 (harness) — Partition Data

Target repo: /Users/schenksj/tmp/x/vulnhunter (`harness/` directory — local eval tool).
Entry points: `harness/local_harness/batch/run.py`, `harness/local_harness/benchmark/run.py`.
Marker: PRODUCTION (local eval tool).
Read-only audit: do NOT modify target files or run exploit code.
Ignore: scan results dirs (`*_VULNHUNT_RESULTS_*`, `eval_rep/`), tests, docs, vendored code.

## Assigned Inputs

| # | Source | Location | Variable | Trust |
|---|---|---|---|---|
| 22 | REPO_LIST.txt / benchmark state / ground-truth JSON | harness/local_harness/batch/utils.py:25, benchmark/run.py:58,101, analyze_misses.py:369,449 | repo URLs, state | operator |
| 23 | Scan log JSONL tail (claude stream events) | harness/local_harness/scan.py:122-174 | `event` dicts | **attacker-data** (derived from scanned repo content #12 via the LLM's stream output) |

## File Scope

harness/local_harness/: scan.py, clone.py, config.py, batch/utils.py, benchmark/judge.py,
tally.py, analyze_misses.py, finding_history.py

## Shared Infrastructure (catalog)

None shared with vulnhunter-agent or vulnhunter-fix — harness is standalone.
Uses: `Popen(claude ...)` subprocess, `git` subprocess, `json.loads`.

## Threat Model

- No app-layer auth; local batch/benchmark tooling run by an operator.
- #22 is operator-side: pure operator-misuse = DESIGN-INTENT.
- #23 nuance: scan logs contain the LLM's stream events while scanning ATTACKER-CONTROLLED
  repos — repo content can appear inside event payloads. Trace event dict fields into:
  path construction, subprocess args, eval/exec, HTML/report rendering sinks. Only report
  if attacker-influenced content reaches a dangerous sink WITHOUT sanitization AND grants
  a new capability beyond "operator ran eval tooling against a hostile repo and got output
  containing that repo's strings."
- Gate 3 baseline: attacker authors a repo the operator benchmarks. Nothing more.

## Phase 1 Priority Hints for This Partition

- scan.py:122-174: JSONL tail parsing — unbounded reads? Memory exhaustion (CWE-400)?
  Fields flowing into file paths or subprocess args?
- clone.py: repo URL handling vs agent clone.py (which has `--` separators etc.) — parity gaps.
- judge.py / analyze_misses.py: LLM prompt construction with attacker-derived content.
