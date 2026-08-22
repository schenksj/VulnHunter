# VULN-035 — CWE outside the 30-entry routing table silently skips Pass 2 while still reporting `graph+regex`

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-306 (Missing check for a critical function) — silent no-op of the pattern pass |
| **Sink** | `vulnhunter-fix/scripts/sweep-root-causes.py:278` |
| **Attacker** | AP-A via trust-M |
| **PoC file** | `poc/VULN-035.md` |
| **Test** | `exploit_tests/test_vuln_035.py` |

## The defect

```python
# sweep-root-causes.py:34-44
CWE_CLASS_ROUTING = {
    287: "authz", 290: "authz", 306: "authz", 639: "authz",
    862: "authz", 863: "authz", 915: "authz",
    22: "injection", 78: "injection", 79: "injection", 89: "injection",
    94: "injection", 352: "injection", 434: "injection", 502: "injection",
    601: "injection", 611: "injection", 918: "injection",
    295: "crypto", 326: "crypto", 327: "crypto", 328: "crypto",
    330: "crypto", 345: "crypto", 347: "crypto",
    117: "resource", 200: "resource", 362: "resource", 400: "resource",
    532: "resource",
}

# sweep-root-causes.py:277-278
cwe_int = _cwe_int(finding.get("cwe", ""))
cwe_class = CWE_CLASS_ROUTING.get(cwe_int) if cwe_int else "config"   # <-- :278
```

Note the asymmetry at `:278`: an **unparseable** CWE (`cwe_int is None`) falls back
to the concrete class `"config"`, but a **parseable but unmapped** CWE returns
`None` from `.get()` with no default and no error.

`None` then flows to:

```python
# sweep-root-causes.py:299-300
patterns = patterns_by_class.get(cwe_class, [])      # patterns_by_class.get(None, []) -> []
pass2_hits = pass2_pattern(repo_root, patterns, exclude_files=pass1_files)
```

`patterns_by_class` is built by `_load_patterns` from `references/sweep-patterns.md`
(`:75-109`), keyed by class name strings. `None` is never a key, so `patterns == []`.
`pass2_pattern` (`:218-259`) iterates `for pat in patterns` — an empty list means
the entire Pass-2 regex scan is a **no-op that returns `[]`**, indistinguishable in
the output from "scanned the whole repo and found nothing."

Meanwhile the row still asserts a two-pass sweep:

```python
# sweep-root-causes.py:319-322
"pattern": "graph+regex" if not fallback_only else "regex-only",
"found": found,
"captured": found,
"captured_annotation": "(regex-only)" if fallback_only else "",
```

`"pattern": "graph+regex"` is emitted from `fallback_only` (a *graph backend*
property) and is completely decoupled from whether the regex pass actually ran.
There is no `cwe_class`-unmapped branch anywhere in `sweep()` and no warning on
any stream.

## Concrete attacker input

Any of the CWEs this scan itself assigns are outside the table. A
`*_result.json` in the results dir:

```json
{
  "vuln_id": "VULN-001", "status": "VERIFIED_FULL",
  "file_path": "src/app.py",
  "cwe": "CWE-59",
  "root_cause": "symlink followed without containment check",
  "sink_symbol": "src/app.py:walk",
  "completeness_tier": "FULL", "residual_vectors": [], "tier_judgment": {},
  "callers_routed_through_fix": [], "callers_not_routed": []
}
```

`CWE-59` (link following) is absent from the table. So are, among others:
`CWE-93` (delimiter injection), `CWE-116`, `CWE-284`, `CWE-732` (permissions),
`CWE-798` (hardcoded credentials), `CWE-1236` (formula injection), `CWE-88`
(argument injection), `CWE-77`, `CWE-1333` (ReDoS), `CWE-352` is present but
`CWE-384`, `CWE-613` are not. The set covered is 30 CWEs; MITRE's Top-25 alone
does not fit inside it.

`cwe` is constrained by `result-schema.json:108` to `^CWE-\d+$` — a *shape*
constraint, not a membership constraint against `CWE_CLASS_ROUTING`. Any integer
passes validation and lands here.

## Source → sink trace

1. **ENTRY**: the fix-writing LLM emits the `*_result.json` above with
   `"cwe": "CWE-59"`. Schema validation passes (`result-schema.json:108`,
   pattern `^CWE-\d+$`).

2. **PROPAGATION**:
   → `sweep-root-causes.py:270  findings = _load_results(Path(args.results_dir))`
   → `:130-133` — accepted on `status` alone
   → `:277  cwe_int = _cwe_int("CWE-59")` → `:47-49  re.match(r"CWE-(\d+)$", ...)` ⇒ `59`

3. **SINK**: `sweep-root-causes.py:278`
   → `cwe_int` is `59`, which is truthy, so the ternary takes the left branch
   → `CWE_CLASS_ROUTING.get(59)` — key absent ⇒ **`None`**
   → `cwe_class = None`

4. **PASS 2 SILENTLY DISABLED**:
   → `:299  patterns = patterns_by_class.get(None, [])` ⇒ `[]`
   → `:300  pass2_hits = pass2_pattern(repo_root, [], exclude_files=pass1_files)`
   → `:218-259` — the `for pat in patterns` loop body never executes ⇒ `[]`
   → the repo is never scanned for sibling instances of the symlink-following
     pattern.

5. **ATTESTATION STILL CLAIMS BOTH PASSES**:
   → `:302  found = len(siblings_pass1) + 0`
   → `:318  "cwe_class": None` (serialized as JSON `null` — the only trace, and no
     consumer branches on it)
   → `:319  "pattern": "graph+regex"` — `fallback_only` is `False`, so the row
     asserts the regex pass ran
   → `:322  "captured_annotation": ""` — no degradation note
   → `:341  "sweep_incomplete": not graph_ok` ⇒ `False`; `main()` exits **0**

6. **PROPAGATION TO THE VERDICT**: with `found == 0`,
   → `:333  "sweep_ok": _sweep_ok(0, 0)` → `"yes (n/a)"`
   → `delivery.py:267` → `:244` → `:245 _derive_verdict` → `:222-225 yes_or_na` ⇒ **`FULL`**

7. **IMPACT**: for every finding whose CWE falls outside the 30-entry table, the
   pattern pass — half the documented two-pass algorithm (REQ-SWP-001..009) — is
   skipped, sibling instances of the root cause elsewhere in the codebase are
   never located, and the artifact nonetheless attests `"pattern": "graph+regex"`,
   `sweep_ok: "yes (n/a)"`, exit 0. The `FULL → MITIGATION` downgrade never fires.
   The attacker's goal — ship a fix that closes one instance while leaving its
   siblings live, under a green completeness gate — is achieved by choosing (or
   merely happening to have) a CWE outside the table.

## Why this is not merely a code smell

`patterns_by_class.get(None, [])` is not defense — it is the mechanism of the
failure. No branch, log line, or output field distinguishes "no patterns for this
class" from "patterns ran and matched nothing", and `"pattern": "graph+regex"`
affirmatively misreports the second. The `"config"` default at the same line
proves an unmapped-CWE fallback was contemplated and applied only to the other
branch.

---

**Exploit test:** [`exploit_tests/test_vuln_035.py`](../exploit_tests/test_vuln_035.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
