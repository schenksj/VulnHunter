# SG-3 LOG (Logic/Crypto) trace results — 2026-09-06

Scope: `harness/local_harness/scan.py`, `clone.py`, `batch/run.py`,
`batch/utils.py`, `benchmark/run.py`, `benchmark/judge.py`,
`benchmark/tally.py`, `benchmark/analyze_misses.py`,
`benchmark/finding_history.py`, plus `config.py` (shared infra).
Threat model: operator-local harness CLI; no remote attacker surface.

## Class coverage check (LOG sinks in scope)
- Crypto (cipher/hash/KDF/RNG/TLS-verify): grep for
  `pickle|yaml.load|marshal|hashlib|hmac|secrets|ssl|verify|Crypto|random`
  → zero hits in scope. No crypto sinks exist.
- Deserialization: only `json.load` of operator-local ground-truth/state
  files (safe format, trusted origin). No pickle/yaml/marshal.
- Prototype pollution: N/A (Python codebase).
- Sensitive-data logging (CWE-532): grep for
  `password|passwd|api_key|secret|ssn|credit.?card` → zero hits.
- Cache/state isolation: no authz-decision, credential, or session caches
  exist in scope. N/A.
- Credential/policy scope: no IAM/policy/token-issuing code. N/A.
- Rate-limit/counter scope: retry constants (`SCAN_MAX_RETRIES=3`,
  backoffs) are hardcoded in `config.py`, not scoped to any
  attacker-rotatable identifier. N/A.
- Integer overflow (CWE-190): Python unbounded ints; no user-controlled
  allocation sizes, indices, or financial arithmetic. N/A.
- Race conditions: `scan_targets` fans out to disjoint per-target clone
  dirs and per-target log files via `ThreadPoolExecutor`; state writes in
  `benchmark/run.py` `phase_scan`/`phase_judge` are sequential in the main
  thread. No check-then-act, read-modify-write, fire-and-forget, or
  cross-API TOCTOU on shared security state. N/A.
- ReDoS (CWE-400): regexes present are linear-time character-class /
  alternation-free patterns — `batch/run.py:29`
  `[A-Za-z0-9._-]+` (+ anchored `fullmatch`), `analyze_misses.py:86-103`
  extraction patterns (no nested quantifiers / overlapping alternation),
  `analyze_misses.py:123` built from `re.escape`d input. No catastrophic
  backtracking. Operator-supplied `--repos` substring and finding
  descriptions flow into some of these; engine behavior stays linear.
- Unbounded allocation / request-DTO collections: no request DTOs; no
  user-controlled size/count reaching allocation except `--max-workers`
  (see #8).
- Recursive parsing / archives: none.

## Per-input dispositions

- DESIGN-INTENT (input #8, `--max-workers` → `scan_targets` /
  `ThreadPoolExecutor(max_workers=…)`): the thread-count knob is an
  intentional operator-local parallelism feature. Unbounded/negative values
  only self-DoS the operator's own machine (negative raises ValueError).
  Gate 0 (designed feature) + Gate 3 (no new capability — operator can
  already exhaust own resources). Not a LOG finding. All other #8 flags
  (`--repos/--findings/--re-clone/--readonly/--resume/--judge-only/…`) do
  not reach any LOG sink.
- CROSS-CLASS (input #9, REPO_LIST.txt lines → `batch/utils.py:25`
  `parse_repo_list` → `batch/run.py:114` `shallow_clone(url, …)` →
  `clone.py:137` `git clone … url …` subprocess; suspected class: INJ —
  argument/option injection; partition notes confirm harness `clone.py`
  lacks the agent's `--` separator / `_reject_option_like` hardening.
  For Phase 2 INJ agents.)
- CROSS-CLASS (input #10, ground-truth JSON `source_code`/`commit_hash`
  → `benchmark/run.py:61` `parse_source_url` → `run.py:124`
  `clone_at_commit(repo_url, commit_hash, …)` → `clone.py:75,96,104`
  `git fetch origin <hash>` / `git clone <url>` / `git checkout <hash>`
  subprocesses; suspected class: INJ — same option-injection surface as #9.
  For Phase 2 INJ agents.)
- NO-MATCH (input #11): scan JSONL `event` fields (`api_error_status`,
  `modelUsage`, `total_cost_usd`) flow only into arithmetic/printing
  (`extract_cost_from_log` sums, status prints). No LOG sink reached.
- NO-MATCH (input #28): judge/analyze-misses prompt-file set
  (`PHASE_TO_PROMPT`, `analyze_misses.py:31-38`) and
  `DIAGNOSTIC_SYSTEM_PROMPT` are hardcoded; `MODEL`/`JUDGE_TIMEOUT` are
  constants; `--finding` only selects which ground-truth record is
  diagnosed. No operator-controlled data reaches a LOG sink.

## Absent-input analysis (mandatory)
Harness CLI has no authentication, authorization, session-validation, CSRF,
or rate-limiting blocks gated by any of inputs #8–11/#28. Omitting flags
yields safe defaults (`scan` default command, `MAX_SCAN_WORKERS`,
`benchmark_scan.log`); `--readonly` is a mode selector, not a security
gate. No fail-open Conditional Validation Bypass. No CVB candidates.

## Completeness
All assigned inputs (#8, #9, #10, #11, #28) have dispositions above.
Zero LOG CANDIDATEs. Zero SAFE-in-class dispositions needed (no LOG sinks
reached other than the by-design #8 thread knob).
