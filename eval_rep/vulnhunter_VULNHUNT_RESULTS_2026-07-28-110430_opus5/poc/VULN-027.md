# VULN-027 — Column-7 caller-coverage check is skipped entirely for a row with no `VULN-<digits>` marker

> **NOT EXECUTED.** Read-only scan. Static trace + literal payload only.

| Field | Value |
|---|---|
| Severity | Low |
| CWE | CWE-306 (missing enforcement for a critical function) / conditional validation bypass |
| Sink | `vulnhunter-fix/scripts/validate-verification.py:270` (`if vuln_id:`) |
| Attacker profile | AP-A via **M** (repo content → LLM → PR body) |
| Entry point | EP-11 — `run-gates.py` Gate 6 (`REQUIRED_GATES`, `run-gates.py:214`) |

## Payload

A well-formed 9-column row whose **column 2 omits the `VULN-<digits>` marker** —
e.g. writing the finding id with a non-digit suffix, an en-dash, or a bare
descriptive label:

```markdown
| # | VULN-NNN | Stated vector closed? | Test exercises real attack? | Default fail-closed? | Residual risk documented? | All call sites covered? | Sweep complete? | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | VULN-ABC | yes (README.md:1) | yes (README.md:1) | yes (README.md:1) | yes (README.md:1) | yes | yes (README.md:1) | FULL |
```

`VULN-ABC` (or `VULN–001` with a U+2013 en-dash, or `finding one`) does not match
`VULN-(\d+)`. Column 7 claims `yes` with **no caller enumeration at all**.

## Static data-flow trace

```
1. ENTRY: untrusted repo content -> fix-worker LLM -> pr-body.md
   -> run-gates.py:132 -> validate-verification.py:235/240 -> rows == [the row above]

2. VULN-ID EXTRACTION FAILS SILENTLY:
   -> vulnhunter-fix/scripts/validate-verification.py:249  vuln_re = re.compile(r"VULN-(\d+)", re.IGNORECASE)
   -> vulnhunter-fix/scripts/validate-verification.py:251  m = vuln_re.search(row[1])   -> None
   -> vulnhunter-fix/scripts/validate-verification.py:252  row_label = "row 1 (no VULN id)"
   -> vulnhunter-fix/scripts/validate-verification.py:253  vuln_id = None
      No error is appended for the missing / malformed identifier. The literal
      string "no VULN id" is baked into the row LABEL, proving the authors
      anticipated the state — but it is treated as a display case, not a fault.

3. SINK — the entire column-7 branch is conditioned on the id:
   -> vulnhunter-fix/scripts/validate-verification.py:270
        if vuln_id:
            sidecar = _load_sidecar_for_vuln(...) if sidecars_dir else None
            result  = _load_result(result_path)
            _check_column7(row[6], sidecar, result, errors, row_label)
      vuln_id is None -> the whole block is skipped -> _check_column7 NEVER RUNS.

4. THE FAIL-CLOSED PATH IS BYPASSED:
   Had _check_column7 run, the payload would have been rejected at
   validate-verification.py:155-157:
        if not sidecar:
            errors.append(f"{row_label}: column 7 says 'yes' but no triage sidecar available")
   — precisely the defence added by "peer review re-review blocker #3"
   (comment at :271-278), which made the check run even without --sidecars-dir.
   That fix closed the missing-sidecar hole but left the missing-VULN-id hole
   directly above it.

5. THE OTHER COLUMN-7 EXEMPTION COMPOUNDS IT:
   -> validate-verification.py:258  `if not _extract_citations(row[idx]) and idx != 6:`
      Column 7 (idx == 6) is exempt from the REQ-GRA-012 citation requirement
      *because* _check_column7 is supposed to substantiate it instead. With
      _check_column7 skipped, column 7 is substantiated by nothing whatsoever —
      a bare "yes" with no citation and no caller list passes.

6. PASS: errors == [] -> validate-verification.py:287 return 0 -> Gate 6 PASS.
```

## Observable effect

Mistyping (or deliberately malforming) the finding identifier in column 2 turns
off REQ-GRA-013 and REQ-GRA-020 enforcement for that row: the
`All call sites covered? = yes` claim is delivered with no caller enumeration, no
sidecar cross-check against `callers_of_sink`, no `(grep_fallback)` annotation
requirement, and no citation — and Gate 6 still returns 0.

Two independent harms:
1. A fabricated coverage claim ships in a PR under the operator's identity.
2. A row with a missing/malformed VULN id passes validation at all — the table
   is supposed to bind each verdict to a specific finding, and an unbindable row
   is accepted as valid.

Low because it requires the LLM to emit a non-conforming id, which a
well-behaved worker would not do — but nothing in the pipeline prevents or even
reports it.

## Correct behavior

A row whose column 2 does not yield a `VULN-<digits>` id must be a hard error,
and the column-7 substantiation must run unconditionally (falling back to the
existing `if not sidecar: error` deny path when the id cannot be resolved).

---

**Exploit test:** [`exploit_tests/test_vuln_027.py`](../exploit_tests/test_vuln_027.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
