# VULN-022 — Gate 2 strictness is chosen by the artifact being gated (self-attested tier/status/sweep)

> **NOT EXECUTED.** Read-only scan. Static trace + literal payload only.

| Field | Value |
|---|---|
| Severity | Medium |
| CWE | CWE-290 (security-signal spoofing) / conditional validation bypass |
| Sink | `vulnhunter-fix/scripts/run-gates.py:60-62` → `vulnhunter-fix/scripts/check-body-completeness.py:111-116` |
| Attacker profile | AP-A via **M** (repo content → fix-worker LLM → `result.json`) |
| Entry point | EP-11 — `run-gates.py` Gate 2, in `REQUIRED_GATES` (`run-gates.py:210`) |

## Payload

`group-001_result.json` — the *minimal* payload is to simply **omit** all three
fields:

```json
{
  "files_modified": ["src/crypto.py"],
  "test_file": "tests/test_crypto.py"
}
```

Explicit variant with the same effect:

```json
{
  "completeness_tier": "FULL",
  "status": "VERIFIED",
  "sweep_ran": false,
  "files_modified": ["src/crypto.py"]
}
```

…accompanying a PR body that contains **no `## Residual Risk`, no
`## Breaking Change`, and no `## Sweep Summary`** section, for a fix that is in
truth only a partial mitigation of a breaking interface change.

## Static data-flow trace

```
1. ENTRY: fix-worker LLM (AP-A-steered) authors result.json.

2. LOAD: run-gates.py:267  _load_json(..., strict=True) — json.loads only,
   no schema validation at this point.

3. SINK — the gate reads its own strictness parameter out of the gated artifact,
   defaulting each missing field to its WEAKEST legal value:
   -> vulnhunter-fix/scripts/run-gates.py:60   tier      = ctx.result.get("completeness_tier") or "FULL"
   -> vulnhunter-fix/scripts/run-gates.py:61   status    = ctx.result.get("status") or "VERIFIED"
   -> vulnhunter-fix/scripts/run-gates.py:62   sweep_ran = "true" if ctx.result.get("sweep_ran") else "false"
   -> vulnhunter-fix/scripts/run-gates.py:72-73
        args = ["--body", ..., "--kind", kind,
                "--tier", "FULL", "--status", "VERIFIED", "--sweep-ran", "false"]

4. THE THREE DISCLOSURE SECTIONS ARE DROPPED FROM THE REQUIRED SET:
   -> vulnhunter-fix/scripts/check-body-completeness.py:111-112
        if args.tier != "FULL":   required.append(CONDITIONAL_RESIDUAL)   # NOT taken
   -> vulnhunter-fix/scripts/check-body-completeness.py:113-114
        if args.status == "BREAKING_CHANGE": required.append(CONDITIONAL_BREAKING)  # NOT taken
   -> vulnhunter-fix/scripts/check-body-completeness.py:115-116
        if args.sweep_ran == "true": required.append(CONDITIONAL_SWEEP)   # NOT taken

5. Loop at check-body-completeness.py:118-123 checks only REQUIRED_ALWAYS
   (+ the PR verification table). No error. -> return 0 -> Gate 2 passes.

6. Partial argparse defence is scope-mismatched:
   - `--tier` HAS choices=("FULL","MITIGATION","WORKAROUND")
     (check-body-completeness.py:149) — so *garbage* fails closed, but the
     weakest legal value FULL is the DEFAULT applied on absence.
   - `--status` has NO `choices` (check-body-completeness.py:150) — any value
     other than the literal "BREAKING_CHANGE" removes the section.
   - `--sweep-ran` choices are ("true","false"); falsy -> "false".
```

## Observable effect

A worker that produced a WORKAROUND-grade or mitigation-only fix, or a breaking
interface change, self-declares (or simply omits) the tier and the gate stops
requiring the honesty disclosures. The PR ships under the operator's GitHub
identity with `pass: true` and **legitimately** missing `## Residual Risk`,
`## Breaking Change`, and `## Sweep Summary`.

An independent authority for the tier already exists and is **not consulted**:
`scripts/compute-completeness-tier.py` (invoked at `prompts/verify.md` Step 5)
computes the tier deterministically from the diff. `run-gates.py:60` reads the
model's self-declared field instead of that classifier's output.

Absent-input analysis: omitting all three fields yields the *weakest* required
set — the failure mode is fail-open.

## Correct behavior

Gate 2 must derive `tier`/`status`/`sweep_ran` from an authority other than the
gated artifact, and must fail closed (strictest set) when they cannot be
determined.

---

**Exploit test:** [`exploit_tests/test_vuln_022.py`](../exploit_tests/test_vuln_022.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
