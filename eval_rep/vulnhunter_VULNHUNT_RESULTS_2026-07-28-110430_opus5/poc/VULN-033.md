# VULN-033 — Path traversal / absolute-path override in the triage sidecar loader

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-22 (Path Traversal) |
| **Sink** | `vulnhunter-fix/scripts/sweep-root-causes.py:137` (`_load_triage_sidecar`, sink line `:146`) |
| **Attacker** | AP-A via trust-M (LLM-authored `vuln_id` in a `*_result.json`) |
| **PoC file** | `poc/VULN-033.md` |
| **Test** | `exploit_tests/test_vuln_033.py` |

## The defect

```python
# sweep-root-causes.py:137-153
def _load_triage_sidecar(triage_dir: Path | None, vuln_id: str) -> dict:
    if not triage_dir or not vuln_id:
        return {}
    path = triage_dir / f"{vuln_id}.json"       # <-- :146
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}
```

`vuln_id` is interpolated into a filesystem path with **no validation**: no
pattern check, no `resolve()`, no `is_relative_to(triage_dir)` containment.

The schema mismatch is the root cause. The two schemas disagree on `vuln_id`:

| Schema | `vuln_id` constraint | File |
|---|---|---|
| triage sidecar | `{"type": "string", "pattern": "^VULN-\\d+$"}` | `references/triage-schema.json:16-19` |
| worker result | `{"type": "string", "minLength": 1}` — **no `pattern`** | `references/result-schema.json:103` |

`_load_triage_sidecar` is called with the `vuln_id` from the **result** document
(`sweep-root-causes.py:283  finding.get("vuln_id", "")`), i.e. the unconstrained
one. Validating the result against `result-schema.json` therefore admits
`"../../../etc/hosts"` and `"/etc/passwd"` alike.

Two distinct primitives, both from `Path.__truediv__` semantics:

1. **Traversal** — `Path("/w/triage") / "../../../etc/hosts.json"` →
   `/w/triage/../../../etc/hosts.json`, which `is_file()` resolves normally.
2. **Absolute override** — `Path("/w/triage") / "/etc/passwd.json"` →
   **`/etc/passwd.json`**. `pathlib` discards the left operand entirely when the
   right operand is absolute. The `triage_dir` confinement evaporates.

## Concrete attacker payload

A `*_result.json` in the results dir (LLM-authored per `run-gates.py` /
`prompts/verify.md`; validated only against `result-schema.json`):

```json
{
  "vuln_id": "../../../../../../Users/<operator>/.ssh/known_hosts",
  "status": "VERIFIED_FULL",
  "file_path": "src/app.py",
  "cwe": "CWE-89",
  "root_cause": "x",
  "completeness_tier": "FULL",
  "residual_vectors": [],
  "tier_judgment": {},
  "callers_routed_through_fix": [],
  "callers_not_routed": []
}
```

Absolute-override variant:

```json
{ "vuln_id": "/etc/passwd" }
```

Sink-hijack variant (the highest-value one — see step 5):

```json
{ "vuln_id": "../../../../tmp/attacker_planted" }
```

## Source → sink trace

1. **ENTRY**: attacker repo content steers the fix-writing LLM to emit the
   `*_result.json` above into the results directory.
   (`result-schema.json:103` accepts it — `minLength: 1` only.)

2. **PROPAGATION**:
   → `sweep-root-causes.py:270  findings = _load_results(Path(args.results_dir))`
   → `:125-133` — the document is accepted because `status` is in
     `("VERIFIED", "VERIFIED_FULL", "VERIFIED_MITIGATION", "VERIFIED_WORKAROUND")`;
     `vuln_id` is never inspected here
   → `:283  triage = _load_triage_sidecar(triage_dir, finding.get("vuln_id", ""))`

3. **SINK**: `sweep-root-causes.py:146`
   → `path = Path("<work-dir>/triage") / "../../../../../../Users/<op>/.ssh/known_hosts.json"`
   → `:147  if not path.is_file()` — the traversal is resolved by the OS; for the
     absolute variant `path` is literally `/etc/passwd.json`
   → `:150  json.loads(path.read_text(encoding="utf-8"))`

4. **IMPACT 4a — existence + parseability oracle**: the branch taken at `:147`
   and `:151` is externally observable through the emitted row. A `{}` return
   with a placeholder sink versus a real `sink_symbol` distinguishes
   "file absent" / "file present but not JSON" / "file present and JSON" for any
   path on the operator's filesystem, one probe per `*_result.json`.

5. **IMPACT 4b — sink-symbol hijack (the security effect)**: when the traversal
   lands on any attacker-plantable JSON file containing a `sink_symbol` key, that
   value becomes authoritative:
   → `:284-288  sink = triage.get("sink_symbol") or ...` — the sidecar value wins
     over both the result's own `sink_symbol` and the placeholder
   → `:296  siblings_pass1 = pass1_symbol(graph or {}, sink, routed, repo_root=repo_root)`
   → a `sink_symbol` naming a symbol that does not exist yields `sinks == []`
     (`:183-184`) ⇒ `return []` ⇒ `found` drops to the Pass-2 count alone
   → `:312  remaining` falls, `:313  sweep_revised` becomes `False`,
     `:333  sweep_ok = "yes (n/a)"`
   → `delivery.py:222-225` ⇒ verdict **`FULL`**.
   Pass-1 sibling detection — the whole point of the sweep — is neutralized for
   that finding while the artifact reports `"pattern": "graph+regex"` (`:319`).

6. **ATTACKER GOAL ACHIEVED**: a file outside `triage_dir` is actually read, and
   the value read from it steers the sweep to under-report sibling
   vulnerabilities under a `FULL` attestation.

## Why this is not merely a code smell

No containment check exists between `:146` and `:150`. `_load_results` at
`:121-134` filters on `status` only. The `is_file()` test at `:147` is a
liveness check, not a security boundary — it is evaluated on the already-escaped
path.

---

**Exploit test:** [`exploit_tests/test_vuln_033.py`](../exploit_tests/test_vuln_033.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
