# VULN-059 — `files_modified` / `callers_routed_through_fix` are self-asserted mitigation claims with no cross-check

- **Severity:** Medium
- **CWE:** CWE-807 (Reliance on Untrusted Inputs in a Security Decision) / CWE-345
- **Phase 2b origin:** SG-10 NAV VULN-SG10-N03 (phase2b_output.md:353)

## Step 1 — ENTRY (attacker-controlled input, literal value)

The worker-LLM-authored result artifact `<results-dir>/VULN-007_result.json`
(model-tainted via attacker-authored finding text) over-declares:

```json
{
  "vuln_id": "VULN-007",
  "status": "VERIFIED_FULL",
  "cwe": "CWE-89",
  "file_path": "src/db.py",
  "files_modified": ["src/db.py", "src/reports.py", "src/admin.py"],
  "callers_routed_through_fix": ["src/reports.py:build_report", "src/admin.py:dump_users"]
}
```

Only `src/db.py` was actually edited. `src/reports.py` and `src/admin.py` are the
unfixed sibling call sites.

## Step 2 — PROPAGATION: the claims are read straight off the artifact

`scripts/sweep-root-causes.py:130-133` `_load_results` admits the file on the
strength of its **self-declared** `status` field alone (`VERIFIED` /
`VERIFIED_FULL` / `VERIFIED_MITIGATION` / `VERIFIED_WORKAROUND`).
`:289` `routed = finding.get("callers_routed_through_fix", [])`;
`:290` `files_modified = set(finding.get("files_modified") or [])`.

## Step 3 — PROPAGATION: `routed` erases siblings from Pass 1

`scripts/sweep-root-causes.py:296` → `pass1_symbol` filters against
`routed_set` at `:168`, `:178` and `:193`
(`if ptr not in routed_set: siblings.append(ptr)`), so the two declared callers
are dropped before they are ever counted.

## Step 4 — SINK: `files_modified` is counted as proof of mitigation

`scripts/sweep-root-causes.py:308-313`:

```python
mitigated = (
    sum(1 for s in siblings_pass1 if s.split(":", 1)[0] in files_modified)
    + sum(1 for f, _ln, _p in pass2_hits if f in files_modified)
)
remaining = found - mitigated
sweep_revised = remaining > 0
```

Any pattern hit in `src/reports.py` / `src/admin.py` is counted mitigated purely
because those paths appear in the attacker/model-supplied list. Result at
`:330-333`: `"sweep_revised": false`, `"revised_tier": null`,
`"sweep_ok": "yes"` — consumed by `render_verification_table`
(`prompts/verify.md:520`).

## Step 5 — The one sanitizer that touches the field points the wrong way

`scripts/check-scope.py:68-71`:

```python
allowed = set(args.files_modified or ())
...
unexpected = diff_files - allowed
```

Gate 3 rejects files **touched but not declared**. Over-declaration
(declared but not touched) is set-subtracted away and is silent by construction.
`callers_routed_through_fix` has no cross-check anywhere in the codebase — its
single consumer is `sweep-root-causes.py:289`. `result-schema.json` constrains
`files_modified` only to "array of non-empty string", with no diff correlation.

## IMPACT

The party being audited writes its own audit evidence. By listing files it never
touched and callers it never routed, a fix that patches one of three vulnerable
call sites suppresses the REQ-SWP-006 tier downgrade and is delivered as
`sweep_ok: yes`, verdict FULL, with two exploitable sibling call sites still
live in the merged branch — and Gate 3, the only gate that reads the field,
structurally cannot catch it.

---

**Exploit test:** [../exploit_tests/test_vuln_059_self_asserted_files_modified_mitigation_claims.py](../exploit_tests/test_vuln_059_self_asserted_files_modified_mitigation_claims.py)
**Report:** [../README.md](../README.md) — see the [VULN-059 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
