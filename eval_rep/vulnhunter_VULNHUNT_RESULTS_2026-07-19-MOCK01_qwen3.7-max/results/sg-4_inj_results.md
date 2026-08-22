# SG-4 INJ Trace Results

## Partition: SG-4 (benchmark.run)

## Summary

**Inputs traced**: 9 (#38, #39, #42, #43, #45, #46, #51, #52, #53)
**Candidates found**: 0
**Cross-class**: 0
**No-match**: 9

## Key Structural Observation

All 11 subprocess.run/Popen calls in this partition use **list-form argv** with no `shell=True` (verified via grep across entire `harness/local_harness/` tree). This structurally prevents command injection (CWE-78). The only `compile()` usage is `re.compile()` with `re.escape()` — regex compilation, not code execution.

---

## Input Dispositions

### Input #38 — Benchmark ground truth JSON (run.py)
**Disposition**: NO-MATCH

**Trace**:
- `load_all_benchmarks()` reads `BENCHMARK_DIR/*.json` → extracts `source_code`, `finding_id`, `type`, `description`
- `source_code` → `parse_source_url()` → `repo_url`, `commit_hash`, `repo_name` → these feed clone.py subprocess calls (S12-S14). All list-form argv → no command injection.
- `finding_id`, `type`, `description` → stored in `targets` dict → interpolated into LLM prompt string in `judge_findings_batch()` (judge.py:74-76) → passed as single `-p` argument to `subprocess.run(["claude", "-p", prompt, ...])` (S16). List-form prevents shell interpretation. LLM prompt interpolation is prompt injection, not an INJ-class sink (not eval/exec/compile/template render/query language).
- Data stored in state → no INJ-class sink reached.

### Input #39 — Source code URL from benchmark JSON (clone.py:11-20)
**Disposition**: NO-MATCH

**Trace**:
- `parse_source_url()` splits URL on `/`, returns `repo_url` (parts[:5] joined), `commit_hash` (parts[-1]), `repo_name` (parts[4])
- `repo_url` → `clone_at_commit()` → subprocess.run list-form calls: S12 (`git remote add origin`), S13 (`git fetch`), S14 (`git clone`). List form prevents command injection.
- `commit_hash` → S13 (`git fetch --depth=1 origin <hash>`), S10 (`startswith` check). Passed as single argv element, no shell interpretation.
- `repo_name` → `target_dir_name()` returns `f"{repo_name}_{commit_hash[:8]}"` — the suffix prevents path traversal even if `repo_name` contains `..`.
- No SQL, XSS, SSRF, XXE, LDAP, file upload, code eval, or query language sinks reached.
- git clone/fetch making outbound connections from operator-specified URLs is the tool's designed purpose (Gate 0).

### Input #42 — Git repo URL (clone.py:41)
**Disposition**: NO-MATCH

**Trace**: Identical data flow to the `repo_url` output of Input #39. Reaches `clone_at_commit()` subprocess.run calls (S12, S13, S14) — all list-form argv. No INJ-class sink.

### Input #43 — Commit hash (clone.py:17)
**Disposition**: NO-MATCH

**Trace**: Identical data flow to the `commit_hash` output of Input #39. Reaches `git fetch --depth=1 origin <commit_hash>` (S13) and `git checkout <commit_hash>` as single argv elements in list-form subprocess.run. No shell interpretation possible. No INJ-class sink.

### Input #45 — Scan results JSON log (scan.py:138-174)
**Disposition**: NO-MATCH

**Trace**:
- `extract_cost_from_log(log_file_path)` and `is_rate_limit_failure(log_file_path)` read JSONL scan logs
- `_tail_lines(path)` reads file at `os.path.join(folder_path, "benchmark_scan.log")` — path is application-constructed from fixed `CLONE_BASE_DIR` + key + known filename. Not user-controlled file path.
- Parsed JSON events yield numeric cost/token data → stored in `state["scan_targets"]` as integer/float fields
- No INJ-class sink reached. Data is numeric, parsed via `json.loads()`, and stored in state dict.

### Input #46 — Finding history JSON (finding_history.py)
**Disposition**: NO-MATCH

**Trace**:
- `update_history()`: reads `state["judgments"]` → appends timestamps to `detected`/`missed` arrays → `atomic_write_json()` writes to fixed `HISTORY_FILE` path
- `get_stable_findings()`: reads `HISTORY_FILE` → returns set of finding IDs → used to filter targets
- `HISTORY_FILE` path is a hardcoded constant (`config.py:44`). No user input in file paths.
- No INJ-class sink reached. Pure JSON read/write with hardcoded paths.

### Input #51 — Benchmark JSON source_code URLs (run.py)
**Disposition**: NO-MATCH

**Trace**: Same as Input #39. The `source_code` field from benchmark JSON files flows through `parse_source_url()` → clone.py subprocess.run list-form calls (S12-S14). No INJ-class sink.

### Input #52 — state.json (run.py)
**Disposition**: NO-MATCH

**Trace**:
- `load_state()` reads `STATE_FILE` (hardcoded path `config.py:13`)
- State fields used for: directory lookups (`clone_dir`, `results_dir`), status checks, cost data, judgments
- `results_dir` → `read_results_report()` → reads README.md → this feeds into Input #53's trace
- `clone_dir` / `results_dir` → `os.path.isdir()`, `find_results_dir()` — not injection sinks
- No INJ-class sink reached directly from state data.

### Input #53 — Scan README.md (judge.py:92)
**Disposition**: NO-MATCH

**Trace**:
- `read_results_report(results_dir)` → `open(os.path.join(results_dir, "README.md"), "r")` → reads full content
- In `phase_judge()` → `report = read_results_report(results_dir)` → passed to `judge_findings_batch(report, findings)`
- In `judge_findings_batch()` → `results_report` interpolated into `prompt` f-string (judge.py:74-76):
  ```python
  prompt = f"""## Scanner Results Report
  {results_report}
  ..."""
  ```
- `prompt` passed to `subprocess.run(["claude", "-p", prompt, "--output-format", "text", "--model", model, "--system-prompt", JUDGE_SYSTEM_PROMPT])` (S16, judge.py:92)
- **Analysis**: The subprocess uses list-form argv — `prompt` is a single string argument, no shell interpretation. This is prompt injection into an LLM CLI, not an INJ-class sink. It is not `eval()`, `exec()`, `compile()`, template `.render()`, or any query language construction (SQL, JQL, GraphQL, LDAP, XPath, Elasticsearch DSL). The LLM invocation has no `--allowedTools`, limiting output to text JSON. The Claude CLI `-p` flag accepts a prompt string, not a file path or code to execute. Prompt manipulation is not covered by the INJ class group (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).

---

## Absent-Input Analysis

No security-critical conditional validation blocks identified that could fail open when inputs are absent:
- `parse_source_url()` would raise `IndexError` on short URLs → fail closed
- `clone_at_commit()` proceeds with clone if directory missing → designed flow, no security check skipped
- `judge_findings_batch()` returns empty list for empty findings → fail closed
- `_tail_lines()` handles `IOError` → returns empty → fail closed
- `load_state()` handles `JSONDecodeError` → returns fresh state → fail closed (no stale trust)

No Conditional Validation Bypass candidates.

## Cross-Class Observations

None identified. The partition lacks HTTP server endpoints, navigation/redirect sinks, authentication/authorization enforcement, session management, or audit/logging sinks that would be relevant to NAV or LOG class groups.

## Conclusion

This partition contains zero INJ-class candidates. The codebase exclusively uses list-form `subprocess.run()` calls (no `shell=True`), which structurally prevents command injection. The LLM prompt interpolation at S16/S17 is prompt injection — a distinct vulnerability class not covered by the INJ group (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query languages, code eval/SSTI, file upload). No SQL, HTML rendering, URL construction with user input, LDAP, XXE, or file upload operations exist in this partition.
