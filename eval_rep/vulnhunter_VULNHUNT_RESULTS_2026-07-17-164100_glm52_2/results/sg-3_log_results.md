# SG-3 LOG Trace Agent Results

**Class group**: race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow.

**Inputs assigned**: #27 (CLI args), #28 (config.json collaborators), #29
(second-order scan-result/finding JSON).

---

## Input #27 — CLI args (argparse Namespace: paths, branch, base_ref, findings paths)

**LOG-class disposition: NO-MATCH**

None of the CLI args reach LOG-class sinks. All scripts are single-invocation
CLI tools — no concurrency (no race conditions), no caching of auth/credential
state (no cache isolation), no IAM policy / OAuth scope / capability grant
generation (no credential scope), no user-controlled regex patterns (no
ReDoS), no unbounded allocation from attacker-controlled count/size (no
resource exhaustion), no pickle/yaml.load/unserialize (json.loads is safe in
Python — produces only basic types, no object reconstruction), no hardcoded
secrets or disabled TLS validation, no integer-overflow-relevant arithmetic
(Python arbitrary-precision ints), no prototype pollution (Python, not JS).

**Cross-class flags (non-LOG sinks reached):**

- CROSS-CLASS (#27, `check-committed-test-naming.py:80,117`, suspected class:
  INJ) — `--base` arg reaches `git rev-parse --verify --quiet <cand>` and
  `git diff <ref>...HEAD` without a flag-injection guard. argv is a list (no
  shell), but a `--`-prefixed value may be honored as a git flag. CWE-88
  candidate. Contrast `check-scope.py:23-25` which has `_looks_like_ref`.
- CROSS-CLASS (#27, `validate-verification.py:100,104`, suspected class: NAV)
  — PR body citation `file` extracted via `CITATION_RE=([^:()]+):(\d+)`
  (:49) reaches `p = worktree / file` → `p.open("r")`. Second-order: the CLI
  arg is the path to the PR body file; the PR body CONTENTS are
  attacker-controlled in CI. CWE-22 candidate.
- CROSS-CLASS (#27, `run-gates.py:293`, suspected class: INJ) — subprocess
  dispatch `[sys.executable, script, *argv_tail]`. The `argv_tail` is built
  from JSON-loaded `result`/`sidecar` fields (input #29), not directly from
  CLI args. Attributed to #29 below.

**Absent-input analysis for #27:**
- `check-committed-test-naming.py --base` has `default="main"` — if omitted,
  uses "main". No security bypass.
- `run-gates.py --result` is `required=True` — if omitted, argparse errors. Fail
  closed.
- `run-gates.py --sidecar` `default=None` — if omitted, `_load_json(None)` returns
  `{}`. Best-effort; no security bypass.
- `validate-verification.py --sidecars-dir` `default=None` — if omitted, sidecar
  is None and `_check_column7` fails closed on any 'yes' cell it cannot verify
  (lines 270-281, fixed from a previous fail-open bug). No bypass.
- `preflight.py check_backend_isolation()` — if CLOUD_LLM_ENV_VARS absent, check
  passes (correct: no cloud LLM = isolation OK). Fail-closed for the security
  property.

No CVB (Conditional Validation Bypass) findings.

---

## Input #28 — config file (config.json / collaborators.json)

**LOG-class disposition: NO-MATCH**

Config file read for collaborator list. Does not reach any LOG-class sink.
No crypto operations, no concurrency, no caching, no resource exhaustion,
no credential-scope-relevant policy generation, no deserialization beyond
json.loads (safe in Python), no integer overflow, no prototype pollution.

No cross-class sinks reached either — the collaborator list is consumed for
identity validation, not passed to subprocess args, file paths, or regex
patterns.

**Absent-input analysis for #28:**
- If config.json is absent, collaborator list is empty. No security bypass —
  just reduced functionality (collaborator checks would reject all). Fail
  closed.

No CVB findings.

---

## Input #29 — second-order: scan-result/finding JSON

**LOG-class disposition: NO-MATCH**

The second-order JSON content (findings, result.json, sidecar JSON) reaches
the following data flows, none of which hit LOG-class sinks:

1. **json.loads** (parse_results.py:373; sweep-root-causes.py:116,127,150;
   build_graph.py:145; cluster_score.py:157; run-gates.py:224;
   validate-verification.py:115,124; query.py:35; build.py:89) — Python's
   `json.loads` produces only basic types (dict, list, str, int, float, bool,
   None). No `object_hook` / `object_pairs_hook` anywhere. NOT a dangerous
   deserialization sink. No pickle, yaml.load, or marshal usage.

2. **Regex matching** — Finding JSON field values (cwe, vuln_id,
   sink_symbol, files_modified, callers_routed_through_fix) are matched
   AGAINST hardcoded regexes (`CWE-\d+`, `VULN-\d+`, etc.) or used in set
   operations. The attacker controls the matched TEXT, not the PATTERN. All
   hardcoded regexes are simple alternations / negated character classes /
   literal strings with no catastrophic backtracking:
   - `table_pattern` (parse_results.py:56-63): two `(.+?)` groups separated by
     `\s*\|` — polynomial O(N^2) backtracking, not exponential. Not ReDoS.
   - `CRITICAL_RE` (check-severity-mask.py:61): `\bcritical\w*` — single
     quantifier, no nesting. Safe.
   - `CITATION_RE` (validate-verification.py:49): `([^:()]+):(\d+)` — negated
     char class, no backtracking. Safe.
   - `_HAND_WAVE_RE` (delivery.py:40-42): `re.escape`'d alternation. Safe.
   - All ROTATION_PATTERNS, TRANSPORT_APPROVED/DENIED, CALL_PATTERN_LANG
     regexes: simple patterns, no nested quantifiers. Safe.
   - `pass2_pattern` (sweep-root-causes.py:254): patterns come from trusted
     `sweep-patterns.md` file, not from finding JSON. The finding's CWE only
     SELECTS which pattern list to use. Not attacker-controlled patterns.

3. **Resource exhaustion** — No unbounded allocation from attacker-controlled
   count/size. `pass2_pattern` has a 1MB per-file cap
   (`MAX_SWEEP_FILE_BYTES`). Collection fields in JSON are bounded by file
   size. `files_modified` spread into argv in `_build_gate3_invocations`
   (run-gates.py:88) is bounded by OS argv length limits. No recursive
   parsing (json.loads has no entity expansion / billion laughs).

4. **Crypto** — No hardcoded secrets, no weak algorithms in use, no disabled
   TLS validation in the codebase. `hashlib.sha256` used for idempotency
   keys (delivery.py:342, parse_results.py:43, build.py:73) — for
   identification, not security. `crypto-trust-chain-checkers.py` is a
   checker that DETECTS weak crypto in fix diffs; it does not implement
   crypto. `preflight.py check_backend_isolation()` correctly refuses to run
   when cloud LLM env vars are set.

5. **Race conditions** — All scripts are single-invocation CLI tools. No
   concurrent state, no shared resources, no check-then-act across requests.

6. **Cache isolation** — `build_or_load` (build.py) uses a content-hash cache
   key for the graph document, not for auth/credential/session state. No
   cache isolation failure.

7. **Credential scope** — `delivery.py` generates branch names
   (`compute_masked_branch_name`) and idempotency keys, not IAM
   policies/OAuth scopes/capability grants. No over-permissioning.

8. **Integer overflow** — Python arbitrary-precision integers.
   `cluster_score.py` does `weight_for(sev) * int(count)` — no overflow
   possible. No allocation-size or array-index arithmetic from user input.

9. **Prototype pollution** — Python, not JavaScript. N/A.

**Cross-class flags (non-LOG sinks reached):**

- CROSS-CLASS (#29, `sweep-root-causes.py:146`, suspected class: NAV) —
  `vuln_id` from finding JSON (`finding.get("vuln_id", "")` at :283) reaches
  `triage_dir / f"{vuln_id}.json"` at :146 with NO VULN-\d+ regex constraint
  in this code path. An attacker-crafted finding JSON with
  `vuln_id: "../../../etc/passwd"` would construct a traversal path. CWE-22
  candidate. (Note: build_graph.py:67-70 constrains vuln_id via
  `VULN_ID_RE.search()` before path construction at :173 — but
  sweep-root-causes.py does NOT.)
- CROSS-CLASS (#29, `run-gates.py:293`, suspected class: INJ) — second-order
  argv built from JSON `result`/`sidecar` fields (`files_modified`,
  `test_file`, `completeness_tier`, `status`) in the gate builders
  (_build_gate2/gate3_invocations, :59-91) reaches
  `_run([sys.executable, script, *argv_tail])`. If a JSON field value starts
  with `--`, it may be honored as a CLI flag by the target script. CWE-88
  candidate.
- CROSS-CLASS (#29, `build_graph.py:173`, suspected class: NAV) —
  `sidecar['vuln_id']` reaches `sidecar_dir / f"{sidecar['vuln_id']}.json"`.
  Constrained by `VULN_ID_RE.search()` at :67-70 (only the `VULN-\d+` match
  is used, `.upper()`'d). Constraint holds — likely SAFE for NAV, but
  flagged for the NAV agent to confirm.

**Absent-input analysis for #29:**
- `run-gates.py --result` missing → `_load_json(strict=True)` raises
  `GateInputError` → return 2. Fail closed.
- `sweep-root-causes.py --results-dir` empty → `_load_results` returns `[]` →
  no findings → empty sweep. No security bypass.
- `validate-verification.py --result` missing → `_load_result(None)` returns
  `None` → `routed` is empty set → `_check_column7` flags missing callers as
  errors. Fail closed.

No CVB findings.

---

## Summary

| Input | LOG-class | Cross-class |
|-------|----------|-------------|
| #27 | NO-MATCH | CROSS-CLASS (INJ, check-committed-test-naming.py:80,117); CROSS-CLASS (NAV, validate-verification.py:100,104) |
| #28 | NO-MATCH | None |
| #29 | NO-MATCH | CROSS-CLASS (NAV, sweep-root-causes.py:146); CROSS-CLASS (INJ, run-gates.py:293); CROSS-CLASS (NAV, build_graph.py:173 — constrained) |

No LOG-class vulnerabilities found. All three inputs' dangerous sink
reaches fall into INJ (CWE-88: flag/argument injection) and NAV (CWE-22: path
traversal) class groups, flagged above for the respective trace agents.

No CVB (Conditional Validation Bypass) findings — all security-critical code
blocks fail closed when inputs are absent.
