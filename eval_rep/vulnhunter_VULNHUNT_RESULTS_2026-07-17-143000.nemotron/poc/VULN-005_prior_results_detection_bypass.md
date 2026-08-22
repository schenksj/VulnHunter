# VULN-005: Prior Results Detection Bypass / Fake Results Injection

## Static Data Flow Trace

### 1. ENTRY: Attacker controls filesystem in clone directory
- **File**: `vulnhunter-agent/agent/runner.py:228-244` (`_check_no_prior_results`) and `411-431` (`_find_results_dir`)
- **Attacker-controlled input**: Attacker creates fake `*_VULNHUNT_RESULTS_*` directories in the clone directory before scan starts

### 2. PROPAGATION: Prior results check only validates directory name pattern, not content
- **File**: `vulnhunter-agent/agent/runner.py:228-244` (`_check_no_prior_results`)
```python
def _check_no_prior_results(clone_dir: Path) -> None:
    if not clone_dir.is_dir():
        return
    priors = [
        entry.name
        for entry in clone_dir.iterdir()
        if entry.is_dir() and "_VULNHUNT_RESULTS_" in entry.name
    ]
    if priors:
        raise PriorResultsError(
            f"Existing VulnHunter results directory/directories in "
            f"{clone_dir}: {sorted(priors)}. Move or remove them before "
            "re-scanning — the skill must not read its own prior output."
        )
```
- **Flaw**: Only checks for directory name pattern (`_VULNHUNT_RESULTS_` in name)
- **No validation**: Does not verify the directory contains actual VulnHunter output, belongs to this scan, or hasn't been crafted by an attacker

### 3. PROPAGATION: Results directory discovery picks newest by mtime (attacker-controlled)
- **File**: `vulnhunter-agent/agent/runner.py:411-431` (`_find_results_dir`)
```python
def _find_results_dir(clone_dir: Path) -> Path | None:
    ...
    candidates = [
        entry
        for entry in clone_dir.iterdir()
        if entry.is_dir() and "_VULNHUNT_RESULTS_" in entry.name
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)  # <-- ATTACKER CONTROLS MTIME
```
- **Flaw**: Uses `st_mtime` (modification time) which attacker can set via `touch -d` or `os.utime()`
- **Attacker wins**: By setting mtime to far future, attacker's fake results dir is always selected

### 4. SINK: Downstream phases read attacker's crafted results
- **Phase 3 (Reproduce)**: Reads `poc/` and `exploit_tests/` from attacker's directory
- **Phase 4 (Report)**: Reads `README.md` from attacker's directory → publishes attacker's findings
- **Issues stage**: `issues_extract.py` reads `README.md` from attacker's directory → posts attacker's findings to GitHub

### 5. IMPACT: Attacker Injects Arbitrary Findings / DoS Prior Results Check
- **What attacker gains**:
  - **Fake findings injection**: Attacker crafts a `README.md` with arbitrary "Confirmed" findings → they get posted to GitHub Issues as real vulnerabilities
  - **PoC/exploit test injection**: Attacker places malicious scripts in `poc/` and `exploit_tests/` → may be executed during verification
  - **DoS prior results check**: Attacker creates many `_VULNHUNT_RESULTS_*` dirs → `_check_no_prior_results` raises `PriorResultsError` blocking legitimate scans
  - **Data exfiltration**: Attacker's fake findings can include references to real files, causing scanner to read them
- **Attack scenario (Injection)**:
  1. Attacker writes fake results dir: `target-repo_VULNHUNT_RESULTS_fake_2099-12-31-999999/`
  2. Inside: `README.md` with "Confirmed" finding for `CWE-89 SQL Injection` in `attacker-chosen-file.py`
  3. Attacker sets mtime to year 2099: `touch -d "2099-12-31" target-repo_VULNHUNT_RESULTS_fake_2099-12-31-999999`
  4. Operator runs scan → `_find_results_dir` picks attacker's dir (newest mtime)
  5. Phase 3/4 read attacker's findings → posted to GitHub as real
- **Attack scenario (DoS)**:
  1. Attacker creates 100 dirs matching `_VULNHUNT_RESULTS_` pattern
  2. `_check_no_prior_results` raises `PriorResultsError` → scan blocked
  3. Operator must manually clean up to proceed
- **Severity**: Medium (results injection + DoS, requires write access to clone dir)

## Reproduction Steps
1. Create fake results dir with future timestamp:
   ```bash
   mkdir -p /path/to/clone/target_VULNHUNT_RESULTS_fake_2099-12-31-999999
   echo '# Confirmed Findings\n\n## VULN-001: Fake SQLi\nStatus: Confirmed\n...' > /path/to/clone/target_VULNHUNT_RESULTS_fake_2099-12-31-999999/README.md
   touch -d "2099-12-31" /path/to/clone/target_VULNHUNT_RESULTS_fake_2099-12-31-999999
   ```
2. Run scan against the clone
3. Observe `_find_results_dir` returns attacker's directory
4. Subsequent phases process attacker's fabricated findings

## Why This Is Exploitable
- Directory name pattern (`_VULNHUNT_RESULTS_`) is predictable and public
- `st_mtime` is attacker-controllable on most filesystems (no immutable flag by default)
- No cryptographic binding between scan session and results directory (no HMAC, no signed manifest)
- No content validation (README.md structure, required files, scan_id consistency)
- The "skill must not read its own prior output" rationale is defeated by attacker crafting valid-looking output