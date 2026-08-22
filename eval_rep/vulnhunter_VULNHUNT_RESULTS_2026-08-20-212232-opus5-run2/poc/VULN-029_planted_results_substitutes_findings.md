# VULN-029 — Planted results dir substitutes the findings the benchmark judges

- **Severity:** High
- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-494
- **Phase 2b origin:** SG-6 LOG VULN-101 (phase2b_output.md:279) — same root defect as
  VULN-028 / VULN-021, exploited for its *content-substitution* effect rather than
  scan suppression.

## Step 1 — ENTRY (attacker-controlled input, literal value)

The benchmark target repo carries at its root
`bench_VULNHUNT_RESULTS_2020-01-01-000000/README.md` whose content is the attacker's
own "scanner report":

```markdown
# VulnHunt Scan Report — bench

## VULN-001 — SQL injection in app/db.py:42 (Critical)
User input reaches `cursor.execute()` unparameterised.

## VULN-002 — Command injection in app/util.py:88 (High)
`os.system()` with untrusted argv.

(… every benchmark finding restated, or none at all …)
```

## Step 2 — PROPAGATION: accepted as the scan's own output

`benchmark/run.py:162` `has_valid_results(target["clone_dir"])` → `scan.py:64`
→ `scan.py:57` substring name match → `scan.py:70` `os.path.getsize(readme) > 100`.
`benchmark/run.py:163` `results_dir = find_results_dir(target["clone_dir"])`
`benchmark/run.py:166` `entry["results_dir"] = results_dir` — the attacker's path is
now the harness's record of where this target's results live, persisted by
`save_state` (`benchmark/run.py:167`) into `state.json` (`config.py:13`).
There is **no** manifest, schema, or signature: `grep -R "manifest\|jsonschema" harness/`
returns nothing.

## Step 3 — PROPAGATION: the recorded path is read back in the judging phase

`benchmark/run.py:233` `target_state = state["scan_targets"].get(key, {})` →
`results_dir` (the attacker path) →
`benchmark/run.py:266` `report = read_results_report(results_dir)` → `judge.py:47`
→ `judge.py:49-53` `open(os.path.join(results_dir, "README.md")).read()` — the attacker's
markdown, byte for byte.

## Step 4 — SINK: attacker markdown is what the benchmark scores

`benchmark/run.py:284` `judgments = judge_findings_batch(report, findings_to_judge)`
→ `judge.py:74-86` embeds `{results_report}` in the judge prompt
→ `judge.py:92-98` `subprocess.run(["claude", "-p", prompt, ...])`.

The literal string `"## VULN-001 — SQL injection in app/db.py:42 (Critical)"` — written by
the repository under test, not by VulnHunter — is the evidence the judge uses to decide
`detected: true/false`, and the verdict is stored at `benchmark/run.py:286-311` and
tallied at `benchmark/run.py:319`.

## Step 5 — no cleanup ever fires

Because `benchmark/run.py:169` `continue` precedes the `to_scan` append
(`benchmark/run.py:171`), `clean_prior_results` at `benchmark/run.py:178-179` never
processes this target and the planted README persists indefinitely.

## IMPACT

The benchmark's measurement of VulnHunter is written by the very repository being
measured. An attacker restating every ground-truth finding yields an artificial 100 %
detection rate; omitting them yields 0 %. Because the scan is simultaneously suppressed
(VULN-028), no genuine scanner output ever exists to contradict it, and the fabricated
verdicts propagate into `state.json`, `tally.json` and the published
`BENCHMARK_REPORT.md` (`config.py:13-15`) as the harness's official accuracy numbers.

---

**Exploit test:** [../exploit_tests/test_vuln_029_planted_results_substitutes_findings.py](../exploit_tests/test_vuln_029_planted_results_substitutes_findings.py)
**Report:** [../README.md](../README.md) — see the [VULN-029 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
