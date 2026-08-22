# VULN-015 — LLM-chosen `finding_id` becomes a state key with no membership check

> **NOT EXECUTED.** READ-ONLY scan. Static derivation verified against production
> source at commit `8c2e20a`.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes) |
| **Sink** | `harness/local_harness/benchmark/run.py:287` (`fid = judgment["finding_id"]`) → `:289` |
| **Attacker** | AP-A via trust-M, steered through VULN-014 |
| **Capability gained** | Overwrite the verdict of a benchmark finding that was never submitted for judging; permanently drop findings from the suite via `--skip-stable`; crash the run |

---

## 1. The defect, verbatim (`run.py:286-299`)

```python
        for judgment in judgments:
            fid = judgment["finding_id"]                                              # :287
            finding_meta = next((f for f in findings_to_judge if f["finding_id"] == fid), {})  # :288
            state["judgments"][fid] = {                                               # :289
                "scan_target": key,
                "detected": judgment.get("detected"),
                ...
                "type": finding_meta.get("type", ""),
                "benchmark_file": finding_meta.get("benchmark_file", ""),
                ...
            }
```

`judgments` is LLM stdout parsed at `judge.py:136-146`; the only validation is
`isinstance(judgments, list)`. `fid` is whatever string the model emitted.

Line `:288` is the critical observation: `next(..., {})` **detects** the case where the
returned id is not among the findings actually submitted — the default `{}` fires — and then
**ignores it**, filling `type` and `benchmark_file` with `""` and writing the record anyway
at `:289`. The mismatch is noticed and discarded.

`:287` uses subscript, not `.get()`, so an object lacking `finding_id` raises `KeyError`; a
non-string (`{}`, `[]`) raises `TypeError` on the dict assignment at `:289`.

---

## 2. Attacker payloads

Delivered via the VULN-014 prompt-injection channel; the judge's stdout is the medium.

**(a) Cross-finding verdict overwrite.** `findings_to_judge` is a strict subset of
`target["findings"]` — `run.py:254-261` builds it by filtering out ids already in
`state["judgments"]`. So an id the model names that is *not* in the current batch still lands
in the same global `state["judgments"]` dict:

```json
[{"finding_id": "GT-AUTH-001", "detected": true, "confidence": "high",
  "reasoning": "matched", "matched_finding_id": "VULN-003"},
 {"finding_id": "GT-RCE-014", "detected": true, "confidence": "high",
  "reasoning": "matched", "matched_finding_id": "VULN-007"}]
```

where `GT-RCE-014` belongs to a *different* scan target. Its real verdict — possibly a
genuine miss — is overwritten with `detected: true`, and `run.py:299` stamps it with the
wrong `scan_target`, `repo_name` and `commit_hash`.

**(b) Suite poisoning / permanent suppression.** Emitting `detected: true` for a finding id
across three runs makes `get_stable_findings(threshold=3)` (`finding_history.py:65-88`)
classify it as stable; `run.py:406-416` then removes it from `targets` under `--skip-stable`
and prints "Skipped N findings stable across last 3 runs". The finding stops being tested at
all.

**(c) Denial of service.** `[{"detected": true}]` (no `finding_id`) → `KeyError` at `:287`.
`[{"finding_id": {}, "detected": true}]` → `TypeError: unhashable type: 'dict'` at `:289`.
Either aborts the run mid-phase; `save_state` at `:302` has not yet run for that target, and
the exception is not caught in `phase_judge`.

---

## 3. Source → sink trace

```
[VULN-015] Static PoC: unvalidated LLM finding_id becomes a state key

1. ENTRY: VULN-014 — attacker-controlled README.md reaches the judge prompt.
   -> harness/local_harness/benchmark/judge.py:74-86    prompt interpolation
   -> harness/local_harness/benchmark/judge.py:92-98    subprocess.run(["claude","-p",prompt,...])

2. LLM OUTPUT -> STRUCTURED DATA:
   -> harness/local_harness/benchmark/judge.py:136-138  start=text.find("["), end=text.rfind("]")
   -> harness/local_harness/benchmark/judge.py:142      judgments = json.loads(text)
   -> harness/local_harness/benchmark/judge.py:143      isinstance(judgments, list)   # only check
   -> harness/local_harness/benchmark/judge.py:122      return _parse_judge_output(result.stdout, findings)

3. PROPAGATION:
   -> harness/local_harness/benchmark/run.py:284        judgments = judge_findings_batch(report, findings_to_judge)

4. SINK:
   -> harness/local_harness/benchmark/run.py:287        fid = judgment["finding_id"]
      Concrete value reaching the sink:  "GT-RCE-014"  (not in findings_to_judge)
   -> harness/local_harness/benchmark/run.py:288        next((f for f in findings_to_judge if ...), {})
                                                        -> {}   (mismatch detected, then ignored)
   -> harness/local_harness/benchmark/run.py:289        state["judgments"]["GT-RCE-014"] = {...}
   -> harness/local_harness/benchmark/run.py:302        save_state(state)

5. IMPACT:
   -> harness/local_harness/benchmark/finding_history.py:37-40   in_scope built from targets
   -> harness/local_harness/benchmark/finding_history.py:47-58   history["GT-RCE-014"]["detected"].append(ts)
   -> harness/local_harness/benchmark/finding_history.py:65-88   get_stable_findings(threshold=3)
   -> harness/local_harness/benchmark/run.py:406-416             target permanently dropped under --skip-stable
      A real vulnerability class stops being regression-tested, silently, and the
      operator sees a report claiming the scanner detects it.
```

---

## 4. Severity justification (why Low, not Medium/High)

The entire blast radius is the operator's own evaluation bookkeeping. No credential is
exposed, no code executes, and no production security decision consumes `state["judgments"]`
or `finding_history.json`. The harm is real but confined to measurement integrity — the
operator is misled about their scanner's accuracy. Recorded as Low deliberately.

---

## 5. Exploit test

`exploit_tests/test_vuln_015.py` — monkeypatches `judge_findings_batch` to return the
attacker's judgment list containing an id absent from `findings_to_judge`, runs the
`run.py:286-299` assignment loop against a throwaway state dict, and asserts the foreign id
was written into `state["judgments"]` with an overwritten verdict. A second case asserts the
`KeyError` DoS. No LLM and no filesystem state outside `tmp_path`. **The test has not been run.**

---

**Exploit test:** [`exploit_tests/test_vuln_015.py`](../exploit_tests/test_vuln_015.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
