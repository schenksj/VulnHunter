# VULN-023 — Gate 5 (anti-merge) silently disabled by omitting one sidecar key; excluded from `REQUIRED_GATES`

> **NOT EXECUTED.** Read-only scan. Static trace + literal payload only.

| Field | Value |
|---|---|
| Severity | Low |
| CWE | CWE-306 (missing authentication/enforcement for a critical function) / absent-input fail-open |
| Sink | `vulnhunter-fix/scripts/run-gates.py:109-110` with `run-gates.py:208-215` and the routing-drift trap at `:300-311` |
| Attacker profile | AP-A via **M** (repo content → LLM → `graph_context/VULN-NNN.json`) |
| Entry point | EP-11 — `run-gates.py` |

## Payload

`.work/<repo>/graph_context/VULN-001.json` written **without** the `anti_merge`
block (or with the block present but missing `files_grouped`):

```json
{
  "callers_of_sink": ["src/a.py:handler"],
  "confidence": "high"
}
```

Equivalent, even cheaper variants: write invalid JSON to the sidecar path, delete
the file, or simply have the orchestrator not pass `--sidecar` at all
(`run-gates.py:250` declares it optional).

## Static data-flow trace

```
1. ENTRY: LLM/tool writes the sidecar under .work/ (AP-A-influenced content).

2. NON-STRICT LOAD — any failure degrades to {} instead of erroring:
   -> vulnhunter-fix/scripts/run-gates.py:277  sidecar loaded with strict=False
   -> vulnhunter-fix/scripts/run-gates.py:218-228  _load_json returns {} for a
      missing / unreadable / JSON-corrupt path when strict is False.

3. SINK — the builder returns an EMPTY invocation list:
   -> vulnhunter-fix/scripts/run-gates.py:108   anti_merge = (ctx.sidecar or {}).get("anti_merge") or {}
   -> vulnhunter-fix/scripts/run-gates.py:109-110
        if not anti_merge or "files_grouped" not in anti_merge:
            return []      # no-op — "no grouping decision recorded"

4. ZERO INVOCATIONS => NO OUTCOME KEY:
   -> run-gates.py:286-295  the dispatch loop iterates over an empty list, so
      `outcomes` never gains a `gate5_anti_merge` entry and
      anti-merge-check.py is never executed.

5. THE ZERO-INVOCATION TRAP DOES NOT FIRE:
   -> vulnhunter-fix/scripts/run-gates.py:208-215  REQUIRED_GATES deliberately
      omits "gate5_anti_merge" (comment at :203-207 justifies it as "a no-op for
      single-finding PRs").
   -> run-gates.py:300-311  the routing-drift guard only inspects REQUIRED_GATES,
      so it does not notice gate 5's absence.

6. VACUOUS PASS:
   -> run-gates.py:313  all(...) over `outcomes` passes vacuously with respect to
      the gate that never ran. Overall result: pass: true.
```

## Observable effect

Deleting one JSON key (or corrupting one file under `.work/`) removes the only
mechanical enforcement of REQ-GAT-006 grouping
(`references/remediation-rigor.md:50`). An over-merged cluster PR — many distinct
findings bundled into one un-reviewable change — reaches `gh pr create` under the
operator's identity with all gates green and no diagnostic anywhere in the JSON
that `run-gates.py:314` prints. The operator sees `pass: true` and cannot tell
that gate 5 never ran.

`anti-merge-check.py` itself is sound (negative counts rejected at `:52-60`,
`--strict` maps `allowed=false` to rc 1 at `:87-88`) — the defect is entirely in
the caller. This is the *only* gate in `GATE_ROUTING` (`run-gates.py:162-192`)
with no required-invocation guarantee.

## Correct behavior

"No grouping decision recorded" must mean "cannot verify → deny", not "no
violation". Gate 5 must contribute an invocation (or an explicit recorded
skip-with-reason) on every run, and the absence must be visible in the result.

## Note on the exploit test

The two properties this finding turns on are both **statically assertable**
(per phase3 "Configuration-provable findings"): `_build_gate5_invocations`
returns `[]` for an empty/`anti_merge`-less sidecar, and `gate5_anti_merge` is
absent from `REQUIRED_GATES`. The test asserts the secure inverse of both.

---

**Exploit test:** [`exploit_tests/test_vuln_023.py`](../exploit_tests/test_vuln_023.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
