# [VULN-003] Static PoC: path traversal via unsanitized PR-body citation filename

**Severity**: Low
**CWE**: CWE-22
**Phase 2b ref**: VULN-001 (SG-3)
**Key locations**: `vulnhunter-fix/scripts/validate-verification.py:49,100,104`

## Preconditions
- `run-gates.py:184-187` GATE_ROUTING dispatches Gate 6 to `validate-verification.py`.
- The PR body is attacker-editable in CI, so a malicious PR author controls the citation
  text parsed by `CITATION_RE`.

## Data Flow Trace

1. ENTRY: Attacker edits a PR body to include a crafted citation whose `file` group
   contains traversal/absolute-path content. `CITATION_RE` at
   `vulnhunter-fix/scripts/validate-verification.py:49` is
   `re.compile(r"\(([^:()]+):(\d+)\)")` — the file group `[^:()]+` allows `../` and
   absolute paths (only `:`, `(`, `)` are excluded).
   Concrete payload in PR body: `(../etc/passwd:1)`
   -> `_extract_citations` returns `[("../etc/passwd", 1)]`

2. PROPAGATION: `file` is joined onto the worktree with NO `resolve()` + prefix check:
   -> `vulnhunter-fix/scripts/validate-verification.py:100`  `p = worktree / file`
   Concrete: `worktree / "../etc/passwd"` → resolves to `<repo_root>/etc/passwd` (or
   further up with more `..` segments).

3. SINK: `p.open("r")` reads the file if it exists:
   -> `vulnhunter-fix/scripts/validate-verification.py:104`
      `with p.open("r", encoding="utf-8", errors="replace") as fh: return line <= sum(1 for _ in fh)`
   The function returns a boolean (line-count check), so impact is a file-existence +
   line-count oracle only — NO content exfiltration (the file contents are never
   returned, only counted).

4. IMPACT: File-existence and line-count oracle. An attacker can determine whether a
   file exists relative to the worktree and how many lines it has. No content is
   exfiltrated. This is a Low-severity information disclosure / defense-in-depth gap.

---

**Exploit test**: [`../exploit_tests/test_vuln_003_citation_path_traversal.py`](../exploit_tests/test_vuln_003_citation_path_traversal.py) — PASS (static, not executed; read-only audit)
**Back to**: [`../README.md`](../README.md)
