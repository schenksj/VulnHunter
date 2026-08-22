# VULN-010: ReDoS in sweep-root-causes regex pass

## Static PoC

1. **ENTRY**: Attacker supplies a sweep `--patterns` file containing a
   catastrophic regular expression, e.g.:
   ```yaml
   patterns:
     - '(a+)+b'
   ```

2. **PROPAGATION**: `vulnhunter-fix/scripts/sweep-root-causes.py:269`
   loads `patterns_by_class` from that file and passes each pattern list to
   `pass2_pattern`.

3. **SINK**: At `sweep-root-causes.py:252-258` each pattern is applied directly
   to file contents:
   ```python
   for pat in patterns:
       try:
           for m in re.finditer(pat, text):
               line_no = text[:m.start()].count("\n") + 1
               hits.append((rel, line_no, pat))
       except re.error:
           continue
   ```
   There is no timeout, regex-complexity check, or linear-time engine. The
   only exception caught is a malformed pattern, not catastrophic backtracking.

## Impact

Scanning a repository for root causes with a malicious `--patterns` file can
consume CPU for minutes or hours per file, resulting in a denial of service
against the fix-generation pipeline and the machine running the sweep.

---

[Back to parent README](../README.md)

[View exploit test](../exploit_tests/test_vuln_010_sweep_redos.py)

