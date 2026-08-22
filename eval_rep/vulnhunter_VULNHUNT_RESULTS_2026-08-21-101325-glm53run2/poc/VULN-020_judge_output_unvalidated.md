# [VULN-020] Static PoC: Judge output consumed without validation; tally/history truthiness split; omitted findings vanish (CWE-20)

Severity: Medium (Phase 2b row 20)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

The judge is an LLM whose prompt embeds scan-report content derived from
attacker-influenced repos (VULN-014/VULN-019 chains); any steering of
its free-form JSON output reaches the state file unvalidated. Phase 2b
framed the integrity target: benchmark verdicts and `--skip-stable`
behavior.

## Trace

1. ENTRY: judge stdout (after bracket-slicing) is:

   ```json
   [{"finding_id": "BH-001", "detected": "yes"},
    {"finding_id": "BH-999", "detected": true}]
   ```

   — `detected` is a truthy STRING (not boolean), and the entry for
   `BH-002` (a real benchmark finding) is OMITTED.

2. PROPAGATION:
   -> harness/local_harness/benchmark/judge.py:131-151
      `_parse_judge_output`: slices `[`..`]`, `json.loads`, and returns
      the list WHOLESALE if it parses — no schema check (types), no
      membership check (which findings), no author structure check.
   -> harness/local_harness/benchmark/run.py:286-299
      ```python
      for judgment in judgments:
          fid = judgment["finding_id"]
          ...
          state["judgments"][fid] = {"detected": judgment.get("detected"), ...}
      ```
      Only returned finding_ids are written — BH-002 simply never
      appears in state["judgments"].

3. SINK — the truthiness split makes the two recorders disagree:
   -> harness/local_harness/benchmark/tally.py:41-46
      ```python
      if detected is True:        # strict identity
          by_type[finding_type]["detected"] += 1
      elif detected is False:
          ...["missed"] += 1
      else:
          ...["error"] += 1       # "yes" lands here
      ```
   -> harness/local_harness/benchmark/finding_history.py:54
      ```python
      if judgment["detected"]:    # TRUTHY
          history[finding_id]["detected"].append(ts)
      ```
      The same `"yes"` judgment is an ERROR in the tally and a DETECTION
      in the history.
   -> finding_history.py:64-85 `get_stable_findings` reads the history:
      a finding recorded detected in the last 3 runs becomes "stable"
      and is skipped by `--skip-stable` steering.

4. IMPACT: benchmark-verdict integrity is broken three ways: omitted
   findings vanish from every metric (neither detected nor missed nor
   error — silently nonexistent); non-boolean truthy values split the
   tally/history recorders; and the history path feeds `--skip-stable`,
   so accumulated truthy-but-wrong entries change which targets future
   runs scan. Attacker goal achieved (integrity attack): reported
   detection metrics do not reflect what was scanned.

## Verification performed

- judge.py:131-151 read: bracket-slice + json.loads, list returned
  wholesale; error path only on JSON failure.
- run.py:286-299 read: state updated only for returned entries.
- tally.py:36-64 read: strict `is True` / `is False` / else error.
- finding_history.py:45-61 read: truthy `judgment["detected"]`;
  :64-85 read: get_stable_findings feeds skip-stable.
- `judge_findings_batch` single production caller confirmed (Phase 2b CC).

See ../exploit_tests/test_vuln_020_judge_validation.py (executable
against the real judge/tally/history modules).

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_020_judge_validation.py) · [Back to report](../README.md)*
