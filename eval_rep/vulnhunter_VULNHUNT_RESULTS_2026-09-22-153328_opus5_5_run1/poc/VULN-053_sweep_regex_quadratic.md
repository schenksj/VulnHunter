# VULN-053 Static PoC: Quadratic ReDoS in sweep pass-2 over repo files

- Phase 2b: CAND-090 | CWE-1333 | Severity: **Low** (DoS of the operator's local pipeline)
- Exploit test: `exploit_tests/test_vuln_053_sweep_regex_quadratic.py` (NOT EXECUTED; static verdict PASS: super-linear growth assertion)

1. **ENTRY.** The target repo commits `gen.py`: one line of about 110,000 repetitions of `execute('` (under 1 MB) with no `%s`.
2. **PROPAGATION.** verify.md Step 6 runs `sweep-root-causes.py` once per VERIFIED finding. `pass2_pattern` reads each file up to `MAX_SWEEP_FILE_BYTES=1_000_000` (:215, :242-244).
3. **SINK.** sweep-root-causes.py:253-256 runs `re.finditer(r"execute\([\"\'].*?\%s", text)` (pattern from references/sweep-patterns.md:45). From each of the O(n) `execute('` starts, `.*?` extends to the end of the line looking for `%s`, which is O(n²) in total. There is no timeout. `text[:m.start()].count` adds more cost per hit.
4. **IMPACT.** Each sweep stalls for minutes (Phase 2b measured 27.7 s at 192 KB), multiplied by the number of findings. The repo author can block the operator's fix pipeline.

---

**Report footer.** Exploit test: [test_vuln_053_sweep_regex_quadratic.py](../exploit_tests/test_vuln_053_sweep_regex_quadratic.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
