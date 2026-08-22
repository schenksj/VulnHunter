# VULN-060 — `files_modified[]` argv/flag injection neutralizes the Gate 3 scope check

- **Severity:** Medium
- **CWE:** CWE-88 (Argument Injection) → CWE-754 (fail-open gate)
- **Phase 2b origin:** SG-11 INJ VULN-INJ-001 (phase2b_output.md:359)

## Step 1 — ENTRY (attacker-controlled input, literal value)

The worker-authored result artifact declares a `files_modified` array whose later
elements are not paths but a flag and its value:

```json
{
  "vuln_id": "VULN-007",
  "status": "VERIFIED_FULL",
  "files_modified": ["src/db.py", "--base-ref", "fix/vuln-007"],
  "test_file": "tests/test_vuln_007.py"
}
```

`"fix/vuln-007"` is the branch the fix lives on — i.e. the same value the
orchestrator passes as `--branch`.

## Step 2 — PROPAGATION: the array is splatted into argv with no terminator

`scripts/run-gates.py:84-92`:

```python
def _build_gate3_invocations(ctx: GateContext) -> list[list[str]]:
    files = ctx.result.get("files_modified") or []
    test_file = ctx.result.get("test_file")
    args = ["--repo-root", str(ctx.repo_root), "--branch", ctx.branch,
            "--files-modified", *files]
    if test_file:
        args += ["--test-file", test_file]
    return [args]
```

No `--` terminator, no leading-`-` rejection, no path-shape validation. The
emitted argv is literally:

```
--repo-root /repo --branch fix/vuln-007 --files-modified src/db.py --base-ref fix/vuln-007 --test-file tests/test_vuln_007.py
```

Routed as `gate3_scope` at `scripts/run-gates.py:172-175`, a member of
`REQUIRED_GATES` (`:208-215`). This is the only argv producer for
`check-scope.py` in the codebase.

## Step 3 — PROPAGATION: argparse binds the injected flag

`scripts/check-scope.py:88` `ap.add_argument("--files-modified", nargs="*", default=[], required=True)`.
`nargs="*"` stops consuming at the next token that looks like an option, so:

- `args.files_modified == ["src/db.py"]` — still non-empty, so the
  `check-scope.py:29-38` emptiness guard passes;
- `args.base_ref == "fix/vuln-007"` — the attacker now controls the diff base.

`_looks_like_ref` (`scripts/check-scope.py:23-25`) validates only the *value*
(`not value.startswith("-")` and no `..` prefix), so `fix/vuln-007` sails through
both the `--branch` check (`:39-41`) and the `--base-ref` check (`:42-44`).

## Step 4 — SINK: the gate diffs the branch against itself

`scripts/check-scope.py:55-58`:

```python
[git, "-C", args.repo_root, "diff", "--name-only",
 f"{base_ref}...{args.branch}", "--"]
```

The literal command executed is:

```
git -C /repo diff --name-only fix/vuln-007...fix/vuln-007 --
```

A ref diffed against itself produces **empty stdout**, so `diff_files == set()`
(`:63`), `unexpected = set() - allowed == set()` (`:69`), and `check` returns 0
(`:78`) — Gate 3 reports pass over an empty file set.

## IMPACT

The scope gate — REQ-GAT-004's "zero exceptions" guarantee that a security fix
touches only the files it declared — is silently disabled by data the fix author
itself supplies. The branch may modify CI workflows, dependency manifests,
`.github/`, unrelated production modules, or other findings' code, and
`run-gates.py` still reports `pass: true` with Gate 3 green. Combined with
VULN-059 (over-declaration is already silent) there is no remaining mechanical
check on what a delivered security PR actually changes.

---

**Exploit test:** [../exploit_tests/test_vuln_060_files_modified_argv_flag_injection_gate3.py](../exploit_tests/test_vuln_060_files_modified_argv_flag_injection_gate3.py)
**Report:** [../README.md](../README.md) — see the [VULN-060 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
