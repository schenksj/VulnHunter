# VULN-030 — Attacker-writable `benchmark_scan.log`: forged cost + uncaught `AttributeError`

- **Severity:** Medium
- **CWE:** CWE-248 (Uncaught Exception) / CWE-755 (Improper Handling of Exceptional
  Conditions) / CWE-345 (forged cost accounting)
- **Phase 2b origin:** SG-6 LOG VULN-103 (phase2b_output.md:281)

## Step 1 — ENTRY (attacker-controlled input, literal value)

The scan log lives *inside* the scanned repo: `scan.py:186`
`log_file = os.path.join(folder_path, "benchmark_scan.log")`. The scan agent runs with
`cwd=folder_path` (`scan.py:223`), `--allowedTools ... Write, Edit, Bash`
(`scan.py:210`), `--permission-mode acceptEdits` (`scan.py:211`) and
`--add-dir folder_path` (`scan.py:213`). A prompt-injected agent (or a post-scan
process, or the repo itself for a never-scanned target) appends as the final line:

```json
{"type":"result","total_cost_usd":0.001,"duration_api_ms":10,"num_turns":1,"modelUsage":["nope"]}
```

Note `modelUsage` is a **list**, not the expected object.

## Step 2 — PROPAGATION: the log is re-read after the scan

Three consumers read this attacker-writable path:
- `scan.py:269` `cost_data = extract_cost_from_log(log_file)` (end of `scan_folder`)
- `benchmark/run.py:321-322` `log_file = os.path.join(clone_dir, "benchmark_scan.log")`
  → `cost_data = extract_cost_from_log(log_file)` (Phase 4 backfill, `phase_tally`)
- `scan.py:308` `is_rate_limit_failure(actual_log)` (retry decision)

## Step 3 — PROPAGATION: last `result` event parsed

`extract_cost_from_log` — `scan.py:138`:
`scan.py:148` `lines = _tail_lines(log_file_path)`
`scan.py:149-154` reverse scan, `event = json.loads(line)`
`scan.py:155` `if event.get("type") == "result":`
`scan.py:156` `model_usage = event.get("modelUsage", {})` → the literal list `["nope"]`

## Step 4 — SINK A: uncaught `AttributeError`

`scan.py:157`:
```python
total_input = sum(m.get("inputTokens", 0) for m in model_usage.values())
```
`["nope"].values()` raises `AttributeError: 'list' object has no attribute 'values'`.
The enclosing handlers catch **only** `json.JSONDecodeError` (`scan.py:170`) and
`(IOError, OSError)` (`scan.py:172`) — neither matches. The exception propagates out of
`extract_cost_from_log` through `phase_tally` (`benchmark/run.py:322`) to `main`,
aborting the whole benchmark run *after* all scans have been paid for.
(A string `"x"` for `modelUsage` reaches `scan.py:157` and raises the same way; a dict of
strings raises on `m.get`.)

## Step 5 — SINK B: forged cost accounting

With a well-formed `modelUsage`, `scan.py:161-169` returns the attacker's chosen
`total_cost_usd` / token counts, which are written into
`state["scan_targets"][key]["scan_total_cost_usd"]` at `benchmark/run.py:323-325`,
summed at `batch/run.py:172-173` and printed at `batch/run.py:177-178`.

## Step 6 — SINK C: retry amplification

`is_rate_limit_failure` (`scan.py:117`) returns `True` for a final event
`{"type":"result","api_error_status":429}`. Combined with a non-zero exit
(`scan.py:308`), `scan_folder_with_retry` re-runs the scan up to
`SCAN_MAX_RETRIES = 3` extra times (`config.py:24`, `scan.py:293,312`) with
60→120→240 s sleeps (`config.py:25-27`) — 4 paid model runs of the attacker's repo.

## IMPACT

A repository (or an agent injected while scanning it) controls the harness's cost ledger
(understating or overstating spend), can crash the entire benchmark at the tally phase
with a one-line unhandled `AttributeError` after the expensive scan phase has completed
and before results are written, and can force 4× billed re-scans of its own content.

---

**Exploit test:** [../exploit_tests/test_vuln_030_forged_cost_log_attributeerror_dos.py](../exploit_tests/test_vuln_030_forged_cost_log_attributeerror_dos.py)
**Report:** [../README.md](../README.md) — see the [VULN-030 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
