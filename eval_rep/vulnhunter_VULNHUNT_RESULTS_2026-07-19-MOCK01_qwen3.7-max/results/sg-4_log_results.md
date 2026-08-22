# SG-4 LOG Trace Results

## Inventory Dispositions

| # | Disposition | Detail |
|---|---|---|
| 38 | SAFE | ground-truth JSON parsed via `json.load` (run.py:59); fields threaded as dict values into subprocess list-form argv via `parse_source_url` — no LOG-class sink reachable. |
| 39 | SAFE | `source_code_url` split with `str.split("/")` (clone.py:15) and consumed only as argv tokens in list-form subprocess calls (S13/S14/S15); no shell interpolation, no LOG sink. |
| 42 | SAFE | `repo_url` consumed only as argv token in list-form `["git", "remote", "add", "origin", repo_url]` (clone.py:69) and `["git", "fetch", …, repo_url, commit_hash]` (clone.py:74); list form prevents shell injection, no LOG sink. |
| 43 | SAFE | `commit_hash` used as argv token in `["git", "fetch", …, commit_hash]` (clone.py:75) and `["git", "checkout", commit_hash]` (clone.py:104); list-form argv, no LOG sink. |
| 45 | SAFE | scan log is parsed with `json.loads` per JSONL line (scan.py:128,154,247); file read uses bounded `_tail_lines` (64 KB cap, scan.py:38) — no ReDoS/recursive-parse risk, no LOG sink. |
| 46 | SAFE | finding-history JSON loaded with `json.load` (finding_history.py:18); only appends timestamps to list, no LOG sink. |
| 51 | SAFE | alias of #38/#39 — same data paths, same disposition. |
| 52 | SAFE | `state.json` read/written via `atomic_write_json` (tempfile + `os.replace`, config.py:47-67); single-process state machine, no LOG sink. |
| 53 | NO-MATCH | README.md read as text (judge.py:52) and interpolated into an LLM prompt (judge.py:74-86, S16). The sink is `subprocess.run(["claude","-p", prompt, …])` — the risk here is prompt injection (INJ-class), not a LOG-class sink (no crypto / race / resource-exhaustion / prototype-pollution involved). |

## Cross-Class

- **CROSS-CLASS (input #53, sink `harness/local_harness/benchmark/judge.py:92`, suspected class: INJ, CWE-1057 prompt injection)** — attacker-influenced report markdown (`results_report`) is interpolated verbatim into a prompt passed to `claude -p`. The LLM judge then returns JSON that the harness trusts. This is an injection-class data flow (user-controlled text steers a downstream interpreter/agent), not a LOG-class finding.

## LOG-class-specific notes

- **No cryptographic operations** in SG-4 scope (no hashing, cipher, key derivation, TLS toggle, or RNG use relevant to security decisions).
- **No cache/policy-scope/credential-issuance** code; this is a local CLI harness.
- **No recursive parsers, unbounded collections, or size-from-input allocations** — `_tail_lines` bounds reads to `max_bytes=65536`; JSONL is parsed line-by-line.
- **No prototype pollution** — Python codebase.
- **Subprocess sinks (S10–S17) all use list-form argv without `shell=True`**, eliminating shell-injection and removing any LOG-class resource-exhaustion vector through argv construction.
- **Race conditions**: state file writes use `atomic_write_json` (tempfile + `os.replace`) for crash-safety. Concurrent harness invocations could race on `state.json`, but the harness's documented usage model (single operator, one invocation at a time) makes this a design-intent boundary, not a security-critical race gate. No check-then-act on authorization/balance/count-limited invariants, no fire-and-forget async security ops, no TOCTOU across API boundaries.
- **Absent-input analysis**: no auth/session/CSRF/rate-limit gates exist in SG-4 (no app-layer auth enforcement per threat model), so conditional-validation bypass does not apply.

## Completeness

All 8 unique inputs (38, 39, 42, 43, 45, 46, 51, 52, 53) disposed. No LOG-class CANDIDATEs discovered in this partition.
