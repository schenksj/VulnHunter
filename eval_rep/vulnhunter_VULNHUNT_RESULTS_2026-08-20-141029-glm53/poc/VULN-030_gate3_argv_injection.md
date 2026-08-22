# [VULN-030] Gate 3 scope-check argv injection via `files_modified`

**Severity: Medium (CONFIRMED)** · CWE-88 · Exploit test: `exploit_tests/test_vuln_030_gate3_argv_injection.py`

## Static PoC — data flow trace

1. ENTRY: The vulnhunter-fix worker (an LLM session over untrusted issue/report
   content — the documented injection surface) writes `result.json` including
   `files_modified`. Gate 3 is the control that confines the delivered PR to
   the declared files (REQ-GAT-004).

2. PROPAGATION: `run-gates.py:84-91` splices the list **verbatim** into the
   child argv:
   ```python
   files = ctx.result.get("files_modified") or []
   args = ["--repo-root", str(ctx.repo_root), "--branch", ctx.branch,
           "--files-modified", *files]
   ```
   `run-gates.py:293` then runs `[sys.executable, str(script), *argv_tail]`.
   No entry is rejected for a leading `-`.

3. SINK: `check-scope.py:84-90` parses with `--files-modified` `nargs="*"`
   and `--base-ref` (default `main`): an entry like `--base-ref=fix/VULN-001`
   is consumed **as an option**, redirecting the scope diff:
   ```python
   [git, "-C", args.repo_root, "diff", "--name-only",
    f"{base_ref}...{args.branch}", "--"]          # check-scope.py:55-58
   ```
   With `base_ref == branch` the diff is empty → no "unexpected" files →
   **rc=0, gate passes** while the actual `main...branch` diff contains
   out-of-scope files. A `--help` entry is even simpler: the child prints
   usage and exits 0 — the gate passes having checked nothing.

4. IMPACT: The scope gate — the control confining the delivered PR to declared
   files — reports pass on a branch that modifies undeclared files. Combined
   with prompt injection (steer the worker's `files_modified`), this defeats
   PR-content confinement. Phase 2b records empirical confirmation by its
   agent (honest rc=1; injected `--base-ref=fix/VULN-001` → rc=0 silent pass).

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_030_gate3_argv_injection.py` builds a real git repo
whose fix branch modifies one declared + one undeclared file, then runs the
**real** `check-scope.py`: honest invocation fails (rc=1, correct), injected
invocation (`--base-ref=<branch>` smuggled inside `--files-modified`) passes
(rc=0), and a `--help` entry passes trivially. Also asserts the **real**
`run-gates._build_gate3_invocations` splices the payload verbatim into the
child argv. Result: **PASS (static verification — splice re-read at
`run-gates.py:85-91`, child execution at `:293`, argparse at
`check-scope.py:84-90`, diff at `:55-58`; Phase 2 empirical rc=1/rc=0 pair
recorded in `phase2b_output.md`).**

---

[Exploit Test](../exploit_tests/test_vuln_030_gate3_argv_injection.py) · [Back to README](../README.md)
