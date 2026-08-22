# SG-3 — LOG Class Results (harness / local_harness)

Class focus: Race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow.

## Summary

No LOG-class CANDIDATES. The harness contains **no cryptographic operations, no
unsafe deserialization (no pickle/yaml.load/marshal), no locking primitives
guarding a security invariant, no prototype-pollution surface (Python), and no
attacker-reachable unbounded-allocation / integer-overflow sink.** All object
reconstruction is `json.load`/`json.loads` (safe). Arithmetic is on Python
arbitrary-precision ints (no overflow). The only regexes (`analyze_misses.
extract_identifiers`) are linear — no nested/overlapping quantifiers, so no
ReDoS — and their input (`description`) is operator/Anthropic-authored ground
truth, not an attacker DoS boundary.

The partition's priority items (git `--` argv guard, path joins, README→judge
prompt) are all **non-LOG** sinks; flagged CROSS-CLASS below.

## Per-Input Disposition

| # | Disposition | Reason |
|---|---|---|
| 23 | NO-MATCH (LOG) | GT JSON via `json.load` (safe deser). No crypto/race/overflow sink. `description` regexes are linear (no ReDoS) and input is trusted GT. Field→LLM prompt flow is not LOG. |
| 24 | CROSS-CLASS | `parse_source_url` → git argv (`fetch`/`checkout <commit>`, `clone <repo_url>`) with no `--` guard: **INJ** (argument injection, clone.py:75,96,104). `repo_name`/`commit_hash[:8]` → `os.path.join` target dir: **NAV** (path traversal, clone.py:25). No LOG sink. |
| 25 | CROSS-CLASS(INJ) | `REPO_LIST.txt` URL → `git clone --depth 1 url` no `--` guard, argv injection (clone.py:137). Not LOG. |
| 26 | CROSS-CLASS(NAV) | `repo_name_from_url` → `os.path.join(BATCH_CLONE_BASE_DIR, name)` path traversal (batch/run.py:53-54). Not LOG. |
| 27 | DESIGN-INTENT | Cloned working tree scanned + code-executed via `claude` subprocess (scan.py:206). Executing the target repo is the scanner's core purpose (Gate 0); `--readonly` disables it. No LOG-class deviation. |
| 28 | NO-MATCH (LOG) | Scan-log JSONL parsed with `json.loads` (safe); `_tail_lines` capped at 64KB; token sums are Python ints (no overflow). No LOG sink. |
| 29 | CROSS-CLASS(INJ) | Results README read verbatim into judge LLM prompt (judge.py:74-86) — prompt injection, not LOG. |
| 30 | NO-MATCH (LOG) | Judge/diagnostic LLM stdout via `json.loads` (safe deser). No crypto/overflow sink. |
| 31 | NO-MATCH (LOG) | `state.json`/`finding_history.json` via `json.load` (safe); `atomic_write_json` (os.replace) prevents torn-write TOCTOU; timestamp arithmetic is Python int (no overflow). No LOG sink. |
| 32 | CROSS-CLASS(NAV) | `--state-file`/`--upload-dir` arbitrary paths → `open`/`copytree` (arbitrary file read/write). Operator-supplied CLI. Not LOG. |

## Notes checked and cleared (LOG-specific)

- **Race conditions**: `scan_targets` ThreadPoolExecutor gives each target its own
  `clone_dir`/log; shared `state`/`results` are mutated only in the main
  `as_completed` loop, not concurrently. `scan_folder` `timed_out` nonlocal is a
  benign timer/main data race with no security invariant (re-checked via
  `has_valid_results`). `atomic_write_json` makes state/history writes atomic.
- **Cache/state isolation & credential scope**: no auth model, no cached
  authorization decisions, no generated IAM/token artifacts — N/A.
- **Resource exhaustion**: subprocess calls carry timeouts; log reads are byte-capped;
  no request-body collection DTOs; REPO_LIST is operator-controlled.
- **Prototype pollution**: Python codebase — N/A.
