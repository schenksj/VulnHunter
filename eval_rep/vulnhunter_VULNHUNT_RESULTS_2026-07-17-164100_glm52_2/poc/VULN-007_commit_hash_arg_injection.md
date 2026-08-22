# [VULN-007] Static PoC: unvalidated commit_hash argument injection into git fetch/checkout

**Severity**: Medium (reduced from High)
**CWE**: CWE-88
**Phase 2b ref**: VULN-SG4-03
**Key locations**: `harness/local_harness/clone.py:18,75,104`; contrast `vulnhunter-agent/agent/clone.py:28,205,256`

## Preconditions
- `clone_at_commit` (`harness/local_harness/clone.py:41`) ← `benchmark/run.py:124`
  (`phase_clone`, `benchmark-run` production).
- Input is trusted local ground-truth JSON (`BENCHMARK_DIR = harness/benchmark/ground_truth/*.json`,
  `config.py:10`), not attacker-controlled — the reason severity is Medium (reduced from
  High). This is a defense-in-depth gap, not a remote attack.

## Data Flow Trace

1. ENTRY: A benchmark ground-truth JSON entry's `source_code_url` ends in a non-SHA
   `commit_hash` (or the URL is crafted so `parts[-1]` is an option-like token):
   `https://github.com/org/repo/tree/--upload-pack=evil.sh`
   -> `harness/local_harness/clone.py:15-18`
      `parts = source_code_url.rstrip("/").split("/")`
      `commit_hash = parts[-1]`  → `"--upload-pack=evil.sh"`  (NO `^[0-9a-f]{7,40}$` check)
   Contrast `agent/clone.py:28` which validates `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` and
   uses a `--` separator; `agent/clone.py:31-38` `_reject_option_like` refuses leading `-`.

2. PROPAGATION: `commit_hash` flows into git argv with NO `--` separator:
   -> `harness/local_harness/clone.py:75`
      `["git", "fetch", "--depth=1", "origin", commit_hash]`
   -> `harness/local_harness/clone.py:104`
      `["git", "checkout", commit_hash]`

3. SINK: git parses the option-like `commit_hash` as a flag rather than a positional
   argument (CWE-88 argv option injection). E.g. `--upload-pack=evil.sh` causes
   `git fetch` to execute `evil.sh`.

4. IMPACT: If a (currently trusted) ground-truth URL contained an option-like
   `commit_hash`, git would execute attacker-controlled commands. Input is trusted local
   JSON today, so this is a defense-in-depth gap inconsistent with the validated
   `agent/clone.py`. Medium severity.

---

**Exploit test**: [`../exploit_tests/test_vuln_007_commit_hash_arg_injection.py`](../exploit_tests/test_vuln_007_commit_hash_arg_injection.py) — PASS (static, not executed; read-only audit)
**Back to**: [`../README.md`](../README.md)
