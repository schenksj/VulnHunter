# VULN-008: PR-Body Citation Cell Path Traversal Oracle

**Severity:** Low
**CWE:** 22
**Location:** `vulnhunter-fix/scripts/validate-verification.py:100`

## Static PoC (Data Flow Trace)

Static trace. READ-ONLY mode — exploit test written but NOT executed.

1. ENTRY: `validate-verification.py` is invoked by `run-gates.py` Gate
   6 (`_build_gate6_invocations`, `run-gates.py:132`) with `--worktree
   str(ctx.repo_root)`. `run-gates.py` is the production gate
   orchestrator. The attacker is the PR author (authenticated) and
   controls the PR-body markdown table cells.

2. PROPAGATION (citation extraction — the defect):
   `validate-verification.py:49`:
   ```
   CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")
   ```
   The `[^:()]` negation permits `/`, `..`, `\` — only `:`, `(`, `)`
   are excluded. So a PR cell `(../../etc/passwd:1)` yields
   `m.group(1) = "../../etc/passwd"`, `m.group(2) = "1"`.
   -> `:95-96`: `_extract_citations` returns `[("../../etc/passwd", 1)]`.
   -> `:99`: `_check_citation_exists(worktree, file, line)` called per
      citation.

3. SINK (path-join without containment):
   `validate-verification.py:99-107`:
   ```
   def _check_citation_exists(worktree: Path, file: str, line: int) -> bool:
       p = worktree / file                       # <-- worktree / "../../etc/passwd"
       if not p.is_file():
           return False
       try:
           with p.open("r", ...) as fh:
               return line <= sum(1 for _ in fh)  # line-count oracle
       except OSError:
           return False
   ```
   `p = worktree / "../../etc/passwd"` — pathlib resolves this OUTSIDE
   the worktree (no `resolve()` + prefix check). `p.is_file()` returns
   True for `/etc/passwd`; `p.open()` reads it; `sum(1 for _ in fh)`
   counts lines. Only the boolean `line <= count` surfaces via the
   error message (`:264`).

4. EXPLOITATION: The attacker probes for file existence + line-count.
   A crafted PR cell `(../../etc/passwd:1)` → if `/etc/passwd` has ≥1
   line (it always does), the citation "exists" (no error); if the
   target doesn't exist, `is_file()` returns False → a "citation not
   found" error. By varying the path and line number, the attacker
   builds an existence + line-count oracle for arbitrary paths. No
   file CONTENT is returned (only the boolean surfaces).

5. IMPACT: File-existence + line-count oracle for arbitrary paths
   outside the worktree. Attacker is authenticated (PR author). Single
   request. No content exfiltration. Low severity (correct).

## Contrast (hardened call site)

`vulnhunter-agent/agent/verify_extract.py:88-95`:
`_RESULTS_DIR_FORBIDDEN = ("..", "/", "\\")` — the codebase knows the
correct guard and applies it to results-dir values. `validate-
verification.py` does not.

## Co-parameter gap check

The `file` and `line` from the PR cell are the user-controlled
parameters. `line` is `int(m.group(2))` (int-typed, safe). `file` is
the exploited parameter. No gap.

## Expected vs Actual

- **Expected (secure):** Reject `..`/`/`/absolute paths in
  `_extract_citations` (mirror `verify_extract._RESULTS_DIR_FORBIDDEN`),
  AND add `p.resolve().is_relative_to(worktree.resolve())` containment
  check before `is_file()`/`open()`.
- **Actual (vulnerable):** `worktree / file` escapes the worktree with
  no containment check; `CITATION_RE` permits `/` and `..`.

---

*VulnHunter audit artifact.* See the [exploit test](../exploit_tests/test_vuln_008_pr_body_citation_path_traversal.py) and the [audit report](../README.md). Static trace — not executed under read-only mode.
