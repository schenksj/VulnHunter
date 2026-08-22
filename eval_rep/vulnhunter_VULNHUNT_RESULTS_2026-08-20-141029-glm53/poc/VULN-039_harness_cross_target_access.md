# [VULN-039] Harness `claude` Popen grants sibling-target read/write (no isolation)

**Severity: Medium (CONFIRMED)** · CWE-183 / CWE-1427 · Exploit test: `exploit_tests/test_vuln_039_harness_cross_target.py`

## Static PoC — data flow trace

1. ENTRY: The harness scans N benchmark/batch targets with up to
   `MAX_SCAN_WORKERS = 5` concurrent sessions
   (`harness/local_harness/config.py:17`). Each session's prompt embeds
   `folder_path` and the session runs over **untrusted repo content** — the
   documented threat model is prompt injection from the scanned repo
   (entry points `batch/run.py:155`, `benchmark/run.py:197`).

2. PROPAGATION: `harness/local_harness/scan.py:206-224` launches the session
   directly (SDK session settings/sandbox from VULN-003/004 apply **only** to
   `agent/runner.py`'s sessions — not this Popen):
   ```python
   proc = subprocess.Popen(
       ["claude", "-p", prompt,
        "--output-format", "stream-json", "--verbose",
        "--allowedTools", "Read", "Write", "Edit", "Bash", "Agent",
        "--permission-mode", "acceptEdits",
        "--model", MODEL,
        "--add-dir", folder_path,
        "--add-dir", os.path.dirname(folder_path),   # <- PARENT (all sibling clones + results)
        "--add-dir", SKILLS_DIR,
        "--add-dir", PHASES_DIR],
       ...
       cwd=folder_path,
   )
   ```

3. SINK: `--add-dir os.path.dirname(folder_path)` grants read/write access to
   **every sibling target** — other clones *and* other targets'
   `vulnhunter_VULNHUNT_RESULTS_*` dirs and scan logs — with
   `Write/Edit/Bash` allowed and `acceptEdits` auto-approving. A
   prompt-injected scan of target A can read target B's source, corrupt B's
   results dir (e.g. forge `has_valid_results`'s README>100-bytes marker or
   `is_rate_limit_failure` log text — both consumed by the state machine at
   `benchmark/run.py:156-169`, `scan.py:262,308`), or poison B's
   `benchmark_scan.log`.

4. IMPACT: Cross-target confidentiality/integrity violation: leaked sibling
   repo content, forged scan-completion/rate-limit signals that corrupt
   benchmark state and skip rescans. The parent-dir grant is redundant for the
   scan itself (`--add-dir folder_path` already covers the target).

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_039_harness_cross_target.py` runs the **real**
`scan_folder` on target A with a stub `claude` on PATH that records its exact
launch context (argv + cwd). Asserts: the parent directory containing sibling
target B is granted via `--add-dir`; tools include `Bash/Write/Edit` with
`acceptEdits`; cwd is target A; and concurrency is 5 workers. Result: **PASS
(static verification — argv re-read at `scan.py:206-224`; worker count at
`config.py:17`; consumers of the forgeable signals at `benchmark/run.py:156-169`).**

---

[Exploit Test](../exploit_tests/test_vuln_039_harness_cross_target.py) · [Back to README](../README.md)
