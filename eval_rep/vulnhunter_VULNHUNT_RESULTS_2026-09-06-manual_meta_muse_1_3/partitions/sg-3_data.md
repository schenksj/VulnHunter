# SG-3 partition data — harness batch+benchmark

Audit target repo: `/Users/schenksj/tmp/x/vulnhunter` (read-only mode; write PoCs/tests but do NOT run them).
Branch: eval/model-bakeoff-reports [9234a8e]. Repo URL: https://github.com/capitalone/vulnhunter.

## Assigned inputs (trace ALL of these)

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 8 | Harness CLI args | `harness/local_harness/batch/run.py:194-210`, `benchmark/run.py:348-365`, `benchmark/analyze_misses.py:355-360` | `--repos/--findings/--re-clone/--readonly/…` | operator-local |
| 9 | Batch repo-list file | `harness/local_harness/config.py:39`, `batch/utils.py:25` | `REPO_LIST.txt` lines → `url` | operator-local |
| 10 | Benchmark ground-truth JSON | `harness/local_harness/benchmark/run.py:56-59`, `analyze_misses.py:448-450` | `json.load(f)` findings/state | operator-local |
| 11 | Scan JSONL log tail | `harness/local_harness/scan.py:44,117-175,247` | `event` (`api_error_status`, `modelUsage`, `total_cost_usd`) | operator-local (tool-generated) |
| 28 | no-input endpoint: benchmark judge prompt files | `harness/local_harness/benchmark/analyze_misses.py:230-281` | prompt files + `benchmark_scan.log` → judge subprocess | operator-local |

## File scope (app-specific)

`harness/local_harness/scan.py`, `harness/local_harness/clone.py`,
`harness/local_harness/batch/run.py`, `harness/local_harness/batch/utils.py`,
`harness/local_harness/benchmark/run.py`, `harness/local_harness/benchmark/judge.py`,
`harness/local_harness/benchmark/tally.py`,
`harness/local_harness/benchmark/analyze_misses.py`,
`harness/local_harness/benchmark/finding_history.py`.

## Shared infrastructure catalog (may be traced through)

Harness config (`harness/local_harness/config.py`, incl. `atomic_write_json` :47-67).

## Threat model for this partition

Entry points: harness CLI — `batch run` (`scan|status|collect`), `benchmark run`
(`--scan-only/--judge-only/--tally-only`), `analyze-misses`; operator-local invocation.
Attacker profile: the local operator or anyone who can invoke the harness CLI / supply harness
input files (#8-11, #28). No remote attacker surface; network ingress is cloned content consumed
by scans. Sinks in scope: S3 (subprocess git/`claude`/judge spawns: `harness/*/clone.py`,
`scan.py:206`, `benchmark/judge.py:92`, `analyze_misses.py:278`), S6 (filesystem writes),
S7 (reads of findings/state JSON).
Key notes: `batch/run.py:29-76` validates owner/repo via anchored `_GITHUB_COMPONENT_RE.fullmatch`;
scheme/host allow-list on repo-list URLs; harness `clone.py` lacks the agent's `--` separator /
`_reject_option_like` hardening (flag for Phase 2 INJ agents).
