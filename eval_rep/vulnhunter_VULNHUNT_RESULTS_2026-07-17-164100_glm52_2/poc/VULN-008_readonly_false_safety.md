# [VULN-008] Static PoC: readonly flag does not restrict LLM capability grant (false safety boundary)

**Severity**: Medium
**CWE**: CWE-269
**Phase 2b ref**: VULN-LOG-01 (SG-4)
**Key locations**: `harness/local_harness/scan.py:197-201,206-224`; `harness/local_harness/batch/run.py:146,96`

## Preconditions
- `scan_folder` (`scan.py:177`) is called from `batch/run.py:96` with `--readonly` and
  from `benchmark/run.py:197` (no readonly).
- `readonly` flows `batch/run.py:146` → `:96` → `scan_targets` → `scan_folder`.
- An operator uses `--readonly` as a mitigation for VULN-006 (RCE), expecting reduced
  privileges.

## Data Flow Trace

1. ENTRY: Operator runs `batch-run scan --readonly`:
   -> `harness/local_harness/batch/run.py:146`  `--readonly` arg (help: "Read-only scan:
      skip dependency installation and code execution")
   -> `batch/run.py:96`  `scan_targets(..., readonly=args.readonly)`
   -> `scan.py:177`  `scan_folder(folder_path, log_file=None, readonly=False)` → `readonly=True`

2. PROPAGATION: `readonly` ONLY appends prompt TEXT — it does NOT change the tool grant:
   -> `harness/local_harness/scan.py:197-201`
      `if readonly: prompt += "Perform a read-only scan, skip instructions related to
       getting dependencies and executing code"`
   The `subprocess.Popen` at `:206-224` is OUTSIDE any `if readonly` branch.

3. SINK: The identical over-broad grant is emitted unconditionally in BOTH branches:
   -> `harness/local_harness/scan.py:210`  `"--allowedTools", "Read", "Write", "Edit", "Bash", "Agent"`
   -> `harness/local_harness/scan.py:211`  `"--permission-mode", "acceptEdits"`
   -> `scan.py:215-216`  `"--add-dir", SKILLS_DIR, "--add-dir", PHASES_DIR`
   The prompt-text-only "read-only" instruction is advisory and trivially ignored by a
   prompt-injected agent.

4. IMPACT: `--readonly` is advertised as a reduced-privilege mode but the privilege scope
   is NOT narrowed — `Read Write Edit Bash Agent` + `acceptEdits` are granted
   unconditionally. An operator relying on `--readonly` for safety against VULN-006 gets
   FALSE safety assurance; the prompt-injection RCE path remains fully open. Distinct
   finding from VULN-006 (different parameter: `readonly` flag vs default tool grant;
   different defect: false safety boundary vs over-broad grant). Shared fix with VULN-006.

---

**Exploit test**: [`../exploit_tests/test_vuln_008_readonly_false_safety.py`](../exploit_tests/test_vuln_008_readonly_false_safety.py) — PASS (static, not executed; read-only audit)
**Back to**: [`../README.md`](../README.md)
