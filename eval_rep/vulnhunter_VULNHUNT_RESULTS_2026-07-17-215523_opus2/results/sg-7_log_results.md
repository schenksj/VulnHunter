# Partition SG-7 — LOG class results

**Class group:** Logic/Crypto (race, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow, deserialization)
**Scope:** harness batch/benchmark clone + judge.

## Summary
No LOG-class candidates. The exploitable primitives in this partition (git
argv/transport injection CWE-88/77, path traversal CWE-22, LLM prompt injection)
all belong to INJ. General LOG observations for this partition:
- **No crypto surface**: only `git clone` over the URL's own transport; no
  hashing/random/TLS-verify config/secrets. `commit_hash[:8]` is used only for
  directory naming, not security.
- **No unsafe deserialization**: every load is `json.load`/`json.loads`
  (config.py, run.py:58/98, scan.py:139/247, analyze_misses.py). No
  pickle/yaml.load/unserialize.
- **No integer overflow**: Python arbitrary-precision ints; token sums in
  `extract_cost_from_log` (scan.py:157-160) cannot overflow.
- **No prototype pollution**: Python codebase.
- **No exploitable race**: single-operator CLI batch tool. `ThreadPoolExecutor`
  parallelism is over distinct clone_dirs; `state.json` is written by the main
  thread via `atomic_write_json` (os.replace). Attacker controls data content,
  not concurrent request timing — no check-then-act/RMW across attacker requests.
- **ReDoS checked, negative**: `extract_identifiers` regexes (analyze_misses.py
  :86,91,97,100,103) on untrusted `description` — none have nested quantifiers
  or overlapping alternation; `[a-z]+(?:[A-Z][a-z]+){1,}` has an unambiguous
  `[A-Z]` boundary. Linear.
- **Resource use is self-bounded**: `parse_repo_list`, `json.load` of benchmark/
  state files load operator-fed local files; any large-input memory use is
  self-DoS, not a cross-trust-boundary exhaustion sink.

## Dispositions

| # | Disposition | Sink / reason |
|---|---|---|
| C1 | CROSS-CLASS (INJ) | `clone.py:96,137` git argv + `batch/run.py:54` path — repo-list line reaches git subprocess/path build (CWE-88/22). No LOG sink. |
| C2 | CROSS-CLASS (INJ) | `clone.py:96,137` git clone argv (CWE-88/77). No LOG sink. |
| C3 | CROSS-CLASS (INJ) | `batch/run.py:54` → `shallow_clone`/`rmtree` dest path traversal (CWE-22). No LOG sink. |
| C4 | CROSS-CLASS (INJ) | `run.py:61` `parse_source_url` → git argv/path (CWE-88/22). `json.load` at run.py:58 is safe. No LOG sink. |
| C5 | CROSS-CLASS (INJ) | `clone.py:75,104` commit_hash → `git fetch`/`git checkout` argv, zero validation (CWE-88/77). No LOG sink. |
| C6 | NO-MATCH | scan-log JSONL parsed with `json.loads` (scan.py:247); token sums no-overflow; reaches no LOG sink. |
| C7 | CROSS-CLASS (INJ) | `judge.py:93` README concatenated into `claude -p` prompt — prompt injection. No LOG sink. |
| C8 | CROSS-CLASS (INJ) | `analyze_misses.py:262` finding/evidence into `claude -p` prompt — prompt injection. Regexes non-catastrophic (no ReDoS). No LOG sink. |
| C9 | DESIGN-INTENT | `--max-workers` etc. are operator-controlled tuning params for the operator's own run (Gate 0); no privilege/isolation boundary crossed. |
| C10 | NO-MATCH | `state.json` loaded via `json.load` (run.py:98), semi-trusted local; safe deserialization, no LOG sink. |
