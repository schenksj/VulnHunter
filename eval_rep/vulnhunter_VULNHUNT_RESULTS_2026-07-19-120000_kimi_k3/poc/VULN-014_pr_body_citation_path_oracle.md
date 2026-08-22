[VULN-014] Static PoC: PR-body citation path-confinement oracle (CWE-22)

READ-ONLY AUDIT — static data flow trace, not executed.

Context: Gate 6 of run-gates.py in the delivery pipeline; the "file" half of
each (file:line) citation comes from the verification document under review
(attacker-influenceable pipeline content).

1. ENTRY: Verification doc contains a citation cell with:
     (../../secret/notes.txt:5)      or      (/etc/passwd:10)

2. PROPAGATION:
   -> vulnhunter-fix/scripts/validate-verification.py:49
      CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")
      The char class [^:()]+ permits "/", "..", and leading "/".
   -> :95-96   _extract_citations returns ("../../secret/notes.txt", 5)

3. SINK:
   -> :99-107  _check_citation_exists(worktree, file, line):
        p = worktree / file
      - relative "../../secret/notes.txt" escapes the worktree;
      - ABSOLUTE "/etc/passwd": pathlib semantics — worktree / "/etc/passwd"
        == Path("/etc/passwd"); the base is DROPPED entirely.
        p.is_file(); line <= sum(1 for _ in fh)
      No resolve()+relative_to confinement before either check.

4. IMPACT: File-existence / minimum-line-count ORACLE whose boolean result
   flips the gate's pass/fail (validate-verification is consumed by
   run-gates.py Gate 6). The attacker learns whether an arbitrary path on
   the operator host exists and has >= N lines. No file content is read
   into output — Low severity.


---

**Exploit test**: [exploit_tests/test_vuln_014_pr_body_citation_path_oracle.py](../exploit_tests/test_vuln_014_pr_body_citation_path_oracle.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
