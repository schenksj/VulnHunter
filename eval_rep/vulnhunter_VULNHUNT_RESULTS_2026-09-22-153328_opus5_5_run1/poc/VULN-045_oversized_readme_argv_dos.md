# VULN-045: Unbounded results README passed as a single argv element raises an unhandled E2BIG and aborts the benchmark judge phase

- **Phase 2b ID**: CAND-065
- **CWE**: CWE-400 (Uncontrolled Resource Consumption), CWE-755 (Improper Handling of Exceptional Conditions)
- **Severity**: Low
- **Preconditions**: Linux operator host (MAX_ARG_STRLEN = 128 KiB per argv string; macOS has only the total ARG_MAX ~1 MiB limit, so ~1 MiB is needed there). Attacker supplies the README through a planted results dir (VULN-025) in a benchmark target.
- **Gate / caveat**: DoS of an operator tool only. A legitimately large report hits the same bug (partly a reliability issue). The abort repeats on every rerun until the operator removes the target.

## Static Data Flow Trace

1. **ENTRY**: Attacker commits `evil_VULNHUNT_RESULTS_2026-01-01-000000/README.md` of 200 KiB (`"A" * 204800`), which passes `has_valid_results` (> 100 bytes).

2. **PROPAGATION**: benchmark/run.py:162-169 records it as the results dir -> run.py:266 `read_results_report` (judge.py:47-53, no size cap)
   -> run.py:284 `judge_findings_batch(report, ...)` -> judge.py:74-86 `prompt = f"## Scanner Results Report\n\n{results_report}..."` (~200 KiB string).

3. **SINK**: judge.py:92-97 `subprocess.run(["claude", "-p", prompt, ...])`. `execve` fails with `OSError: [Errno 7] Argument list too long` because one argv string exceeds 131072 bytes. judge.py:99 catches only `TimeoutExpired`; run.py:284 and `main` (run.py:444) have no try.

4. **IMPACT**: `phase_judge` aborts on this target; every target after it in the dict is never judged, `phase_tally` and `update_history` never run. Rerunning hits the same file again (persistent DoS until manual cleanup).

---

**Report footer.** Exploit test: [test_vuln_045_oversized_readme_argv_dos.py](../exploit_tests/test_vuln_045_oversized_readme_argv_dos.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
