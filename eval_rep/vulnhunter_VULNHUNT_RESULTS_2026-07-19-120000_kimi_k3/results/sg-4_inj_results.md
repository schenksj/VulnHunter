# SG-4 (harness) — INJ Trace Results

Trace agent: INJ class group (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
Scope: `harness/local_harness/` — scan.py, clone.py, config.py, batch/utils.py, batch/run.py, benchmark/run.py, benchmark/judge.py, benchmark/tally.py, benchmark/analyze_misses.py, benchmark/finding_history.py.

## Summary

| # | Disposition |
|---|---|
| 22 | DESIGN-INTENT |
| 23 | NO-MATCH (INJ class group) |

No INJ candidates. All subprocess invocations in scope use argv-list form (no `shell=True`, no string concatenation into shells); verified by reading every `subprocess.run`/`Popen` call site (clone.py:31,65,69,74,79,95,103,136; scan.py:206; judge.py:92; analyze_misses.py:278).

---

## Input #22 — REPO_LIST.txt / benchmark state / ground-truth JSON (operator trust)

**Disposition: DESIGN-INTENT**

Traced flows:

1. `batch/utils.py:25` `parse_repo_list()` → URL strings → `batch/run.py:53-55` → `repo_name_from_url()` (last `/`-segment; cannot contain `/`) → `os.path.join(BATCH_CLONE_BASE_DIR, name)` → `clone.py:120` `shallow_clone(url, target_dir)` → `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` (clone.py:136-137). Argv form, no shell. A URL beginning with `-` would be git option-injection, and a `..` final segment would make `target_dir` escape `BATCH_CLONE_BASE_DIR` (rmtree on re-clone) — but the source is the operator's own REPO_LIST.txt. Per partition threat model: "#22 is operator-side: pure operator-misuse = DESIGN-INTENT."
2. `benchmark/run.py:58` ground-truth `source_code` → `parse_source_url()` → `clone_at_commit(repo_url, commit_hash, target_dir)` → git argv calls (clone.py:65-104). `commit_hash` passes as bare argv to `git fetch origin <hash>` / `git checkout <hash>` — option-injection only from operator-authored ground-truth JSON. DESIGN-INTENT.
3. `benchmark/run.py:101` / `analyze_misses.py:369` state JSON load → `results_dir`, `repo_name`, etc. → path joins and `--add-dir` argv (analyze_misses.py:271,416). State file is written by the harness itself (`atomic_write_json`, config.py:47); operator-side trust boundary.
4. `analyze_misses.py:449` ground-truth `description` → `build_diagnostic_prompt()` → claude argv (no shell). Operator-authored content.

Gate 0: the harness's designed purpose is to clone operator-specified repos and scan them. Removing these inputs removes the tool's function.

## Input #23 — Scan log JSONL event dicts (attacker-data via LLM stream)

**Disposition: NO-MATCH (does not reach any INJ-class sink)**

Full enumeration of event-dict consumers (grep-verified; every reader of `benchmark_scan.log` / `batch_scan.log` / event fields traced):

1. `scan.py:117-135` `is_rate_limit_failure` — reads `type`, `api_error_status`; equality-compared to 429. No sink.
2. `scan.py:138-174` `extract_cost_from_log` — reads `modelUsage` token counts, `total_cost_usd`, `duration_api_ms`, `num_turns`. Flows to:
   - `scan.py:270-275` f-string formatting with numeric format specs (`:.2f`) — a non-numeric attacker value raises `ValueError` (crash), not injection. Terminal output only.
   - `benchmark/run.py:208,218` → state.json → `tally.py:69-98,123` — `round()`, arithmetic, and fixed-format table cells. Numeric-typed; no string context reachable.
3. `batch/utils.py:130-154` `scan_status` — reads last log line; `subtype`/`type` string printed to operator terminal (utils.py:171). Terminal/log echo is a LOG-class (CWE-117) sink at most and fails Gate 3 against the partition baseline: the operator already receives the hostile repo's strings in scan output; echoing a subtype grants no new capability.
4. Second-order store — README.md / results dir (written by the scanner LLM from attacker-repo content):
   - `judge.py:47-53,74-96` report text → judge prompt → `subprocess.run(["claude", "-p", prompt, ...])` argv. No shell; the "sink" is an LLM, not eval/exec — not CWE-94. LLM prompt-injection of the judge only alters the operator's own eval scores = within Gate 3 baseline ("got output containing that repo's strings").
   - `analyze_misses.py:142-195,225-252` results-file excerpts → diagnostic prompt → claude argv with read-only tools (`Read`, `Bash(grep:*)`, `wc`, `ls`, `find`, `head`, `tail`, `cat`). Same disposition as judge flow.
5. `_VULNHUNT_RESULTS_*` directory names from `os.listdir` (scan.py:52-61, batch/utils.py:59-73) — used in `os.path.join` for README reads and `shutil.copytree`. `listdir` entries cannot contain `/` and cannot be `..`; no path traversal possible. A repo can pre-plant a `*_VULNHUNT_RESULTS_*` dir (fake scan results → eval-score gaming) — an integrity/logic concern, not INJ, and within the Gate 3 baseline (attacker authors the repo the operator benchmarks; they gain nothing beyond misleading their own eval output).

Memory-exhaustion hint (`_tail_lines`): bounded at 64 KiB (scan.py:38-49). `scan_status` (utils.py:130-131) does read the full log unboundedly, but the log is locally written by the harness itself; attacker influence on size is indirect (LLM chattiness) — CWE-400/DoS is LOG-class and does not clear the partition's new-capability bar.

## Absent-input analysis

Inputs #22/#23 are files, not request fields gating security checks. No conditional-validation blocks (auth/CSRF/rate-limit) exist in this local tooling. No CVB candidates.

## Cross-class flags

None raised to other partitions: every non-INJ observation above (terminal echo CWE-117, unbounded log read CWE-400, planted-results eval gaming) fails the partition's stated Gate 3 baseline and is recorded here only for completeness.
