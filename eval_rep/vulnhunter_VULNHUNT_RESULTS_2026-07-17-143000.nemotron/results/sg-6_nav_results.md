# Partition SG-6 NAV Results: Local File System (Clone/Results)

## Input #11: File system (cloned repo)

### Disposition: CANDIDATE
- **Sink**: `clone.py:83-88` — Reuse existing clone without validation
- **Vuln Class**: CWE-306 Missing Authorization / CWE-639 IDOR
- **Severity**: Medium
- **Gate 1**: REACHABLE — `shallow_clone()` at `clone.py:83` reuses existing clone if `re_clone=False`
- **Gate 2a**: ATTACKER-CONTROLLED — Attacker can pre-populate clone directory via SG-1 input #1 (repo URL) or local FS access
- **Gate 2b**: NO EFFECTIVE SANITIZATION — No validation that existing clone matches expected repo
- **Gate 3**: NEW CAPABILITY — Attacker who can write to clone base dir can plant a malicious repo that gets scanned instead of the intended target

### Data Flow
Input #1 (repo URL) → `runner.py:902` `shallow_clone()` → `clone.py:83` `if target.exists(): if not re_clone: return target` → Returns attacker-controlled clone

### Root Cause
`shallow_clone()` reuses existing clone directory without verifying it matches the requested repo. An attacker with local FS write access to the clone base directory can pre-create a directory with the expected repo name containing malicious code.

---

## Input #12: File system (results dir)

### Disposition: CANDIDATE
- **Sink**: `runner.py:228-244` — `_find_results_dir()` picks most recent by mtime
- **Vuln Class**: CWE-367 Race Condition / CWE-441 Confused Deputy
- **Severity**: Low
- **Gate 1**: REACHABLE — Called from `runner.py:714` after scan completes
- **Gate 2a**: ATTACKER-CONTROLLED — Attacker can create fake results dirs with newer mtime
- **Gate 2b**: NO EFFECTIVE SANITIZATION — Only pattern match on `_VULNHUNT_RESULTS_` and mtime sorting
- **Gate 3**: NEW CAPABILITY — Attacker who can write to clone dir can plant fake results that get picked up as the scan output

### Root Cause
`_find_results_dir()` selects the most recently modified directory matching the pattern. An attacker with write access to the clone directory can create a fake results directory with a newer timestamp.

---

## Input #11: File system (cloned repo) — Prior Results Detection

### Disposition: CANDIDATE
- **Sink**: `runner.py:411-431` — `_check_no_prior_results()` raises `PriorResultsError` if existing results dirs found
- **Vuln Class**: CWE-306 Conditional Validation Bypass
- **Severity**: Medium
- **Gate 1**: REACHABLE — Called from `runner.py:611` before creating new results dir
- **Gate 2a**: ATTACKER-CONTROLLED — Attacker can create/purge results dirs to manipulate check
- **Gate 2b**: BYPASSABLE — Check only runs if `results_dir.mkdir(exist_ok=False)` succeeds. If attacker creates a results dir, mkdir fails with `FileExistsError` before check runs, or check passes but attacker's dir gets picked by `_find_results_dir()`
- **Gate 3**: NEW CAPABILITY — Attacker can manipulate prior results detection to either block legitimate scans (DoS) or inject fake results

### Root Cause
The prior results check and the results dir creation/selection are not atomic. An attacker with local FS access can race between these operations.

---

## Summary
- **CANDIDATE**: 3 (Clone reuse without validation, Fake results dir injection, Prior results check bypass)
- **SAFE**: 0
- **NO-MATCH**: 0
- **CROSS-CLASS**: 0