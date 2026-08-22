# VULN-024 — Verification-table citation escapes the worktree (absolute path + `../` traversal)

> **NOT EXECUTED.** Read-only scan. Static trace + literal payload only.

| Field | Value |
|---|---|
| Severity | Low |
| CWE | CWE-22 / CWE-23 (path traversal), used as an evidence-validation bypass |
| Sink | `vulnhunter-fix/scripts/validate-verification.py:100` (`_check_citation_exists`), regex at `:49`, reached from `:262-266` |
| Attacker profile | AP-A via **M** (repo content → LLM → PR body) |
| Entry point | EP-11 — `run-gates.py` Gate 6 (`gate6_verification_table`, in `REQUIRED_GATES` at `run-gates.py:214`); also the standalone `validate-verification.py <pr_body.md> --worktree <path>` CLI |

## Payload

A single verification-table row in the LLM-authored PR body:

```markdown
| # | VULN-NNN | Stated vector closed? | Test exercises real attack? | Default fail-closed? | Residual risk documented? | All call sites covered? | Sweep complete? | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | VULN-001 | yes (/etc/hosts:1) | yes (/etc/hosts:1) | yes (/etc/hosts:1) | yes (/etc/hosts:1) | n/a | yes (/etc/hosts:1) | FULL |
```

Traversal variant, identical effect: `yes (../../../../etc/hosts:1)`.

Oracle variant: `yes (/Users/<op>/.ssh/known_hosts:4096:1)` is blocked by the
regex's `:` exclusion, but `yes (../../../.ssh/known_hosts:500)` is not — the
pass/fail of a chosen line number binary-searches the file's line count.

## Static data-flow trace

```
1. ENTRY: untrusted repo content -> fix-worker LLM -> .work/delivery/pr-body-VULN_001.md
   -> run-gates.py:132  args = [str(ctx.pr_body), "--worktree", str(ctx.repo_root)]

2. READ + PARSE:
   -> vulnhunter-fix/scripts/validate-verification.py:235  text = pr_body.read_text(...)
   -> vulnhunter-fix/scripts/validate-verification.py:240  _parse_table(text) -> rows

3. CELL CLASSIFIED "yes", CITATIONS EXTRACTED:
   -> vulnhunter-fix/scripts/validate-verification.py:255-258  for idx in range(2, 8); _cell_kind == "yes"
   -> vulnhunter-fix/scripts/validate-verification.py:262      _extract_citations(row[idx])
   -> vulnhunter-fix/scripts/validate-verification.py:95-96    m.group(1)
   -> vulnhunter-fix/scripts/validate-verification.py:49
        CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")
      The character class excludes only ":", "(", ")". It permits "/", "\", ".",
      "..", and a LEADING "/". It is a SHAPE validator, not a containment check.
      Capture: file = "/etc/hosts", line = 1.

4. SINK — join with no normalization and no containment assertion:
   -> vulnhunter-fix/scripts/validate-verification.py:99-107
        def _check_citation_exists(worktree: Path, file: str, line: int) -> bool:
            p = worktree / file                     # <-- SINK
            if not p.is_file(): return False
            with p.open(...) as fh: return line <= sum(1 for _ in fh)

      Concrete evaluation:
        Path("/w/repo") / "/etc/hosts"          == PosixPath("/etc/hosts")
            (pathlib.Path.__truediv__ DISCARDS the left operand when the right
             operand is absolute — no ".." is even required)
        Path("/w/repo") / "../../../../etc/hosts"  -> is_file() follows the ".."
             components at the OS level -> True

      There is no `.resolve()`, no `is_relative_to(worktree)`, no
      `os.path.commonpath` check anywhere between :96 and :107.

5. RESULT: _check_citation_exists returns True -> the `if not ...` at :263 is
   skipped -> no error appended -> validate() returns 0 (:287) -> Gate 6 passes.
```

## Observable effect

The docstring at `validate-verification.py:8` states the contract explicitly:
*"Cited files exist at the worktree path."* It does not hold. Two outcomes:

1. **Evidence-validation bypass (primary).** `:262-266` is the mechanism binding
   a `yes` verdict cell to real code in the reviewed worktree (REQ-GRA-012). Any
   path guaranteed to exist on the operator's machine — `/etc/hosts`,
   `/etc/passwd` — substantiates every `yes` cell in columns 3-8, and a
   fabricated verification table ships to GitHub under the operator's identity
   with Gate 6 green.
2. **Filesystem existence + line-count oracle outside the worktree.** `:101` and
   `:104-105` reveal existence and a line-count threshold for any path the
   operator's user can read; the diagnostic at `:264-266` lands on stderr, which
   `run-gates.py:314` prints into the gate result JSON.

Low because the check reveals only existence and a line-count bound (contents are
never echoed), and because the in-tree half of (1) is partly pre-existing —
`_check_citation_exists` verifies existence and line count but **never content**,
so `README.md:1` already satisfies a `yes` cell. The missing containment check is
nevertheless unambiguous: the traversal/absolute case makes the cited file not
exist in the branch **at all**.

## Correct behavior

`_check_citation_exists` must reject absolute paths and any `..` component, and
must assert `p.resolve().is_relative_to(worktree.resolve())` after the join.

---

**Exploit test:** [`exploit_tests/test_vuln_024.py`](../exploit_tests/test_vuln_024.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
