# SG-4 — harness benchmark + miss analysis

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry points:** EP-4 `python -m local_harness.benchmark.run`, EP-5 `python -m local_harness.benchmark.analyze_misses`

**Call graph (EP-4):** `load_all_benchmarks` → `parse_source_url` → `deduplicate_targets` → `phase_clone` / `clone_at_commit` → `phase_scan` / `clean_prior_results` / `scan_targets` → `phase_judge` / `read_results_report` / `judge_findings_batch` / `_parse_judge_output` → `phase_tally` → `update_history`
**Call graph (EP-5):** `locate_loss_phase` → `search_file_for_identifiers` → `invoke_diagnostic` → `_parse_diagnostic_output`

Writes: `benchmark_repos/**`, `benchmark_results/**`, `finding_history.json`, `miss_analysis.json`, `MISS_ANALYSIS.md`

## File scope (all under `harness/`)

`local_harness/benchmark/run.py`, `local_harness/benchmark/judge.py`, `local_harness/benchmark/tally.py`, `local_harness/benchmark/finding_history.py`, `local_harness/benchmark/analyze_misses.py`, `local_harness/clone.py`, `local_harness/scan.py`
Shared node: `local_harness/config.py`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 44 | Config files (ground truth JSON) | `local_harness/benchmark/run.py:56-65` | `findings` from `benchmark/ground_truth/*.json` | U-shaped |
| 45 | Derived from #44 | `local_harness/clone.py:10-20` | `repo_url`, `repo_name`, `commit_hash` — **zero validation** | **U** |
| 46 | CLI flags | `local_harness/benchmark/run.py:359-366` | `--repos --findings --max-workers --skip-stable --force-*` | P |
| 47 | State file | `local_harness/benchmark/run.py:96-104` | `state` from `benchmark_results/state.json` | M (LLM-populated) |
| 48 | History file | `local_harness/benchmark/finding_history.py:14-22` | `history` | M |
| 49 | Child-process JSONL log | `local_harness/scan.py:117-174` | `event`, `cost_data` | **M** |
| 51 | LLM judge stdout | `local_harness/benchmark/judge.py:131-151` | `judgments[i]["finding_id"]` (brace-slice + `json.loads`) → **state keys** | **M** |
| 52 | LLM diagnostic stdout | `local_harness/benchmark/analyze_misses.py:303-316` | `diagnostic` | **M** |
| 53 | CLI + state values | `local_harness/benchmark/analyze_misses.py:369-386` | `--state-file`, `miss["results_dir"]` | M |
| 54 | Finding description text | `local_harness/benchmark/analyze_misses.py:78-106` | `identifiers` (5 regexes) | U-shaped |
| 55 | Directory names in cloned repo | `local_harness/scan.py:52-61,73-114` | `entry` (`*_VULNHUNT_RESULTS_*`) | **U** |
| 57 | Scan README | `local_harness/benchmark/judge.py:47-53` | `results_report` → judge prompt | **U** |

## Recon leads for this partition (verify independently — do not assume)

- `#45` — `clone.py:10-20` takes `repo_url` / `repo_name` / `commit_hash` from ground-truth JSON with **zero validation** and builds git argv + filesystem paths. No option-injection guard (contrast `vulnhunter-agent/agent/clone.py:31`). Check CWE-88 (argv option injection), CWE-22 (`repo_name` traversal into the clone root), and `commit_hash` reaching `git checkout`.
- `judge.py:47-53` — the scanned repo's README (**AP-A controlled**) is embedded into the judge prompt with **no nonce envelope**. Prompt injection here makes `#51` attacker-steered.
- `judge.py:131-151` — judge output is parsed by **brace-slicing then `json.loads`**, and `judgments[i]["finding_id"]` becomes a **state dict key** written to `benchmark_results/state.json` (`run.py:287-289`) with no validation. Consider key collision / state poisoning / injection into later consumers.
- `analyze_misses.py:262-280` — LLM output reaching subprocess argv with no schema validation and **no `--` separator**.
- `analyze_misses.py:78-106` — 5 regexes built from finding-description text; check for ReDoS and for unescaped interpolation into a later regex or grep argv.
- `clean_prior_results` / `#55` — deletion targets enumerated by glob inside an untrusted clone; check symlink and normalization handling.
