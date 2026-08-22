# SG-4 LOG Trace Results

Class group: LOG (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow, deserialization, CWE-532).
Target: `/Users/schenksj/tmp/x/vulnhunter/harness/` — local operator-run eval tool. No app-layer auth (per partition threat model).

## Method summary

Files read in full: `scan.py`, `clone.py`, `config.py`, `batch/utils.py`, `batch/run.py`,
`benchmark/run.py`, `benchmark/judge.py`, `benchmark/tally.py`, `benchmark/analyze_misses.py`,
`benchmark/finding_history.py`.

LOG-class sink inventory across the scope:
- Crypto: none (no cipher/hash/KDF/RNG/TLS-verify calls anywhere in scope).
- Deserialization: `json.loads` only (state.json, tally, history, ground truth, log lines) — JSON, not pickle/yaml.load. Safe class.
- Race conditions: all shared-file writes go through `config.py:47 atomic_write_json` (mkstemp + os.replace). `ThreadPoolExecutor` uses in `scan.py:339` and `analyze_misses.py:429` mutate per-future state only; results are collected in the main thread. `completed_keys`, `results`, `analyses` are single-threaded appends. No check-then-act or read-modify-write across threads on shared state.
- Cache isolation / credential scope: no caches of authz decisions, no generated policies/tokens.
- Prototype pollution: Python, N/A.
- Integer overflow: Python ints, no allocation-size arithmetic on input.
- CWE-532: no logging of operator credentials/tokens adjacent to sink calls.

## Dispositions

### Input #22 — REPO_LIST.txt / benchmark state / ground-truth JSON (operator trust)

**DESIGN-INTENT.**

- LOG sinks: none reached. `batch/utils.py:25 parse_repo_list` → URLs feed `shallow_clone` /
  `clone_at_commit` as subprocess **list args** (no shell) at `clone.py:65-105,137`. State/ground-truth
  JSON parsed with `json.load` (`benchmark/run.py:58,101`; `analyze_misses.py:369,449`).
- No race on state: all writes via `atomic_write_json`; phase loops are sequential; scan workers
  touch disjoint clone dirs.
- No unbounded-allocation DoS with attacker control: REPO_LIST/state are operator-authored;
  clone subprocesses are timeout-bounded (`CLONE_TIMEOUT=300`, 120s shallow).
- Note (not a finding, operator-trust): `commit_hash` and `repo_url` from ground-truth JSON flow
  unsanitized into `git fetch origin <hash>` / `git checkout <hash>` (`clone.py:75,103`) and
  `repo_name` into `os.path.join(CLONE_BASE_DIR, ...)` (`clone.py:23-25`). An operator who poisons
  their own ground-truth file could inject git flags / traverse paths — pure operator misuse,
  excluded by the partition threat model ("#22 is operator-side: pure operator-misuse =
  DESIGN-INTENT").

### Input #23 — Scan log JSONL tail, `event` dicts (attacker-influenced via scanner LLM stream)

**NO-MATCH (LOG).** Every consumer of event-dict fields traced:

1. `scan.py:117-135 is_rate_limit_failure` — reads `type`, `api_error_status`; equality
   comparisons only. No sink.
2. `scan.py:138-174 extract_cost_from_log` — reads `modelUsage`, token counts,
   `total_cost_usd`; numeric sums into a dict consumed by f-string formatting and state.json.
   No path/subprocess/exec sink. Worst case is a ValueError/TypeError crash of the operator's
   own harness if envelope fields are wrong-typed (and these envelope fields are emitted by the
   `claude` CLI, not by repo content — assistant text arrives JSON-escaped *inside* event
   payloads, so forged top-level log lines cannot be emitted through the LLM's text output).
3. `batch/utils.py:130-154 scan_status` — `f.readlines()` reads the whole log unbounded
   (contrast `scan.py:38 _tail_lines`, capped at 64 KB). Considered as CWE-400 and eliminated at
   Gate 3: log size is bounded by what the operator's own scan emits; the attacker (repo author)
   gains nothing beyond the operator having run a scan against their repo. No new capability.
4. `analyze_misses.py` — scan-log path is handed to a diagnostic `claude` agent
   (`analyze_misses.py:231,262-274`) whose allowed tools are read-only
   (`Read`, `Bash(grep:*)`, `wc/ls/find/head/tail/cat`). See CROSS-CLASS note below.

Absent-input check: missing/empty log file → `isfile` guards at `scan.py:119,145`,
`batch/utils.py:126` fail closed into "not_started"/empty-return paths; missing state file →
fresh defaults (`benchmark/run.py:104`, `finding_history.py:16-22`). No conditional-validation
bypass — there are no auth/validation blocks gated on these inputs.

### CROSS-CLASS flags (for the INJ agent)

1. **CROSS-CLASS (#23, scan.py:308 + scan.py:117-135, suspected class: INJ — log injection /
   integrity of a control decision).** The retry decision in `scan_folder_with_retry` trusts the
   *last* `result` event in `benchmark_scan.log`, a file that lives **inside the scanned repo
   directory** (`scan.py:186`) where the scanner agent runs with `Write`, `Edit`, `Bash` tools
   (`scan.py:210-211`) and attacker-influenced repo content in its context. A hostile repo that
   prompt-injects the scanner into appending `{"type":"result","api_error_status":429}` to the
   log forces up to `SCAN_MAX_RETRIES=3` full rescans (operator API spend) after a real failure;
   forged cost fields in a terminal `result` event also flow unverified into state/tally. The
   control-plane log is writable by the controlled plane. Bounded impact (per-repo, retry cap),
   but the trust-boundary inversion is real. Owned by INJ (prompt-injection → log forgery).
2. **CROSS-CLASS (#23-adjacent, judge.py:74-96, suspected class: INJ — prompt injection).**
   `judge_findings_batch` interpolates the scanner's `README.md` (attacker-influenced via the
   scanner LLM) into the judge prompt. The judge has no tools (text-only output), so impact is
   limited to gaming the benchmark verdict for the attacker's own repo — likely Gate-3
   eliminable per the partition baseline, flagged for completeness.
3. **CROSS-CLASS (#23-adjacent, analyze_misses.py:262-274, suspected class: INJ — prompt
   injection into agentic diagnostic).** The diagnostic agent is given `--add-dir` over the
   attacker-influenced clone dir and results dir plus `--permission-mode acceptEdits`; its tool
   allowlist is read-only (`Read`, `grep/wc/ls/find/head/tail/cat`), so exfiltration/write
   capability appears bounded, but the acceptEdits + agentic combination over hostile content is
   worth an INJ-agent look.

## Candidates

None for the LOG class group in this partition.
