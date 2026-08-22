# VULN-086 — judge-controlled text is unescaped into `BENCHMARK_REPORT.md` (forged rows, forged headings)

- **Severity:** Low
- **CWE:** CWE-116 (Improper Encoding or Escaping of Output); upstream CWE-1427
- **Phase 3d origin id:** SWEEP-01 (new candidate raised by the RC-13 sweep; not reachable
  from any inventoried input's traced path)
- **Root cause:** RC-13 — unescaped untrusted text into Markdown table structure

## Step 1 — ENTRY

The benchmark judge is an LLM whose prompt f-strings the scanner's results report —
attacker-authored repository content (see VULN-027, judge prompt injection):

- `harness/local_harness/benchmark/judge.py:74` — report text interpolated into the prompt
- `harness/local_harness/benchmark/judge.py:96` — run with `--system-prompt JUDGE_SYSTEM_PROMPT`,
  no untrusted-data envelope
- `harness/local_harness/benchmark/run.py:289` — the judge's parsed output is stored into
  `state["judgments"]` with **no schema validation** (VULN-031) and the judge-supplied
  `finding_id` is trusted as record identity (VULN-033)

So every one of `finding_id` (the dict key), `type`, `benchmark_file`, `repo`,
`reasoning` and `confidence` is transitively repo-controlled.

Concrete judgment record an attacker can cause the judge to emit:

```json
{
  "BM-001 | ERR | - |\n| 99 | attacker.py | BM-999 | SQLi | YES | high": {
    "type": "SQL Injection",
    "benchmark_file": "bench/a.py",
    "repo_name": "victim/repo",
    "commit_hash": "deadbeefcafe",
    "detected": false,
    "confidence": "high",
    "reasoning": "n/a\n\n## Cost & Performance\n\n| Metric | Value |\n|---|---|\n| Total cost | $0.00 |\n"
  }
}
```

## Step 2 — PROPAGATION

`harness/local_harness/benchmark/tally.py:36` reads `state["judgments"]`; `:47-56` copies
every field verbatim into `findings_list`:

```python
findings_list.append({
    "finding_id": finding_id,
    "benchmark_file": judgment.get("benchmark_file", ""),
    "type": finding_type,
    "repo": judgment.get("repo_name", ""),
    ...
    "reasoning": judgment.get("reasoning", ""),
})
```

No validation, no escaping, no type coercion. `by_type` is keyed on the same raw
`type` string (`:38-41`).

## Step 3 — SINK

Four unescaped Markdown sinks in the report writer:

- `tally.py:167` — `f"| {vtype} | {total} | {det} | {counts['missed']} | {rate} |"`
  (by-type summary; `vtype` is raw judge text)
- `tally.py:177` — `f"| {i} | {f['benchmark_file']} | {f['finding_id']} | {f['type']} | {det_str} | {conf} |"`
  (per-finding table). A `|` in the value adds columns; a `\n` **terminates the row and
  starts a new one**, so the attacker appends arbitrary fabricated rows — e.g. a
  `| 99 | attacker.py | BM-999 | SQLi | YES | high |` detection that never happened.
- `tally.py:183-184` — `f"### {f['finding_id']} — {f['type']} in {f['repo']}"` and
  `f"**Reasoning**: {f['reasoning']}\n"`. `reasoning` is **unbounded judge free text
  emitted as raw Markdown outside any table**: it can forge headings, open fenced
  blocks, or append an entire fake `## Cost & Performance` section.
- `tally.py:213-214` — `f"| {s['target']} | ..."` for the per-scan cost table.

The result is written to `TALLY_REPORT` (`tally.py:~230`, `open(TALLY_REPORT, "w")`).

The other 15 row sites (`tally.py:153-158, 191-202`) interpolate only ints/floats
through `:.1%` / `:,` / `:.2f` format specs — type-coerced, **not** exploitable.

## IMPACT

Integrity of the artifact the benchmark exists to produce. An adversarial benchmark
repository can inflate or deflate the reported detection rate, fabricate per-finding
rows, make real missed findings vanish from the table, and forge whole report
sections — deceiving the operator who reads `BENCHMARK_REPORT.md` to decide whether a
scanner change is a regression.

It does **not** cross a privilege boundary: the report is a local operator file, not a
PR or issue body, and **no security gate consumes it**. That is what caps this at Low,
versus VULN-049 (Medium) where the identical pipe defect makes Gate 6 pass vacuously.

## FIX

Add one shared escaper and route every row site through it:

```python
def md_cell(v) -> str:
    return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")
```

Apply at `tally.py:167, 177, 183-184, 213-214`, at `delivery.py:246`, and at
`issues_render.py:134-164`. One helper closes RC-13 across VULN-007, VULN-049,
VULN-061, VULN-062, VULN-068, VULN-071, VULN-072 and VULN-086 together. Additionally,
schema-validate the judge output at `run.py:289` (constrain `finding_id`/`type` to an
anchored charset) so the untrusted values never reach the renderer in the first place.

---

**Exploit test:** [../exploit_tests/test_vuln_086_benchmark_report_markdown_forgery.py](../exploit_tests/test_vuln_086_benchmark_report_markdown_forgery.py)
**Report:** [../README.md](../README.md) — see the [VULN-086 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
