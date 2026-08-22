# SG-6b — LOG trace results

Partition: `vulnhunter-fix/` standalone validators, `worktree-reset.py`, delivery/lint utilities.
Class group: Race conditions, cache isolation, credential scope, resource exhaustion,
prototype pollution, crypto, integer overflow (LOG).
Mode: READ-ONLY static analysis (Grep/Glob/Read only). Repo root `/Users/schenksj/tmp/x/vulnhunter`, commit `8c2e20a`.

---

## Disposition table

| # | Input | Disposition |
|---|---|---|
| 66 | `worktree-reset.py` CLI args | **CANDIDATE** ×3 (VULN-L01, L02, L03) + **CROSS-CLASS** (`--repo-work-root`) + SAFE (`--reason`/`--vuln-id`, `--retry-number`, `--branch-baseline`) |
| 70 | `parse-tier-judgment.py` primary / sidecar | **SAFE** (primary tightly schema-constrained; sidecar unvalidated but has **no consumer** — see notes) |
| 71 | LLM JSON artifacts → `validate-*.py` | **NO-MATCH** (validators are read-only: parse + `iter_errors` + print to stderr; no LOG-class sink) |
| 77 | `VULNFIX_SKILL_REEXEC` | **DESIGN-INTENT** (re-exec loop guard, not a security control; only AP-C/operator can set it) |
| — | `delivery.py` (SG-10, no external input) | **CANDIDATE** (VULN-L04) — reached from `prompts/deliver.md`/`verify.md` with LLM-supplied (M) row data |
| — | `*-lint.py` (SG-10, no external input) | **NO-MATCH** (operate only on the installed skill tree's own `.py`/`.md`; no attacker-writable source, read-only sinks) |

---

## Candidates

### [VULN-L01] `worktree-reset.py` never constrains `--worktree` to `--repo-work-root` — arbitrary linked-worktree destruction
- **Input**: #66 — `--worktree` (P/M; composed by the LLM per `prompts/verify.md:548`, which gives no argv template)
- **Class**: CWE-754 / CWE-73 (missing containment check on a destructive path) — path aspect is CROSS-CLASS(NAV/INJ, CWE-22)
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:60-86` (check), `:107` (`git reset --hard`), `:116-117` (`git clean -fdx`)
- **Gate 0**: Not design intent. The script's stated contract is "hard-resets a **worker's** worktree" (docstring :2-6) and it accepts `--repo-work-root`. It never uses `--repo-work-root` (or any root) to bound `--worktree`; `reset()` only reads it at :132 to pick the *log* directory. Refusing to reset outside the work root would remove no feature.
- **Gate 1 (reachable?)**: Production. `main()` at :142-151 is the `__main__` entry (:154). Invoked per `prompts/verify.md:548` ("Before every repair-loop retry, `python3 scripts/worktree-reset.py` hard-resets the worktree") and `references/remediation-rigor.md:127` (REQ-GAT-009). Non-test call sites confirmed; `tests/test_worktree_reset.py` excluded.
- **Gate 2a (attacker-controlled?)**: The argv is composed by the repair-loop model. Model output is trust tier **M**, derived from AP-A repository content and AP-B issue text that the same agent reads earlier in the pipeline (`_common.md` threat model). A prompt-injection payload in a scanned repo or issue comment steers the emitted `--worktree` value. No independent origin exists — the path is not derived from the manifest by code.
- **Gate 2b (sanitization?)**: The ONLY guard is `_unsafe_worktree_reason` (:60-86), which asks two questions: (a) is `worktree` the toplevel of *a* git work tree, and (b) is it a *linked* (not main) worktree. Neither is a containment check. `worktree.resolve()` is computed at :72 solely for the equality comparison and is never compared against `args.repo_work_root`, `.work/`, `Path.cwd()`, or any allow-list. Any linked worktree anywhere on the operator's filesystem passes.
- **Gate 3 (new capability?)**: `git clean -fdx` removes **untracked and ignored** files — `.env`, credential files, local build artifacts, uncommitted work — in an unrelated project the operator happens to have a linked worktree for; `git reset --hard` discards committed work back to `--branch-baseline`. `_common.md` Gate-3 baseline is explicit: "Neither baseline includes causing the tool to write outside its work dirs." Irreversible deletion outside the work dirs is a new capability. Only `PROTECTED_PATTERNS` (:25) are excluded, and those are vulnhunter's own artifacts, not the victim directory's.
- **Entry Point**: EP-11 CLI `worktree-reset.py --worktree <path> --branch-baseline <sha> --vuln-id ... --retry-number N --reason ...`
- **Data Flow**: LLM-composed argv → `main():144 add_argument("--worktree")` → `reset():90 Path(args.worktree)` → `_unsafe_worktree_reason():60` (linked-worktree-root check only) → `_git(str(worktree), "reset", "--hard", ...)` :107 → `_git(str(worktree), "clean", "-fdx", ...)` :117
- **Root Cause**: The safety predicate answers "is this a linked worktree?" but never "is this *our* worktree?". `--repo-work-root` is accepted but used only for log placement (:132), so the parameter that could bound the operation does not.
- **Exploitability**: Single invocation, no race, no timing. Requires the operator to have at least one linked worktree outside `.work/` (common for developers), or the attacker to name the vulnhunter work root of a *different* concurrent scan.

### [VULN-L02] Main-worktree guard fails **open** when `git rev-parse --git-dir` / `--git-common-dir` errors or times out
- **Input**: #66 — `--worktree`
- **Class**: CWE-754 (improper check for unusual/exceptional condition on a security-critical path)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:75-86`
- **Gate 0**: Not design intent — this is a safety check being skipped, which the shared rules exclude from Gate 0.
- **Gate 1 (reachable?)**: Same production path as VULN-L01.
- **Gate 2a (attacker-controlled?)**: The worktree path (and, via the checked-out tree, the repository state `git` inspects) is M/AP-A-influenced.
- **Gate 2b (sanitization?)**: None. The guard is wrapped in `if git_dir.returncode == 0 and common.returncode == 0:` (:77). Any non-zero return — including the fabricated `returncode=-1` the timeout handler synthesizes at :48-52 — falls straight through to `return None` (:86), i.e. "safe to reset". Contrast the toplevel check at :70-71, which IS fail-closed. The two sibling checks disagree on failure semantics inside the same function.
- **Gate 3 (new capability?)**: When it fires, `git reset --hard` + `git clean -fdx` run against the **MAIN** checkout — the exact outcome the comment at :83-85 says it exists to prevent ("reset would destroy the primary checkout"). Destroying the primary checkout is not in the AP-A/AP-B baseline.
- **Entry Point**: EP-11 CLI.
- **Data Flow**: `_unsafe_worktree_reason():75-76` (`--git-dir`, `--git-common-dir`) → rc != 0 → guard block at :77 skipped → `return None` :86 → `reset()` proceeds to :107/:117.
- **Root Cause**: The guard is written as "prove it IS the main worktree, else allow" instead of "prove it is NOT the main worktree, else refuse."
- **Exploitability**: Lower than L01 — needs `--show-toplevel` to succeed while `--git-dir`/`--git-common-dir` fail (subprocess timeout at the 120 s bound, resource exhaustion / fd pressure, or a git build lacking `--git-common-dir`). Real fail-open, narrow trigger.

### [VULN-L03] TOCTOU between the worktree safety check and the destructive reset
- **Input**: #66 — `--worktree`
- **Class**: CWE-367 (time-of-check/time-of-use race)
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:98` (check) vs `:103,107,117` (use)
- **Gate 0**: Not design intent.
- **Gate 1 (reachable?)**: Same production path as VULN-L01.
- **Gate 2a (attacker-controlled?)**: The repair loop **executes the scanned repository's test suite** inside this same worktree before calling reset, so AP-A has concurrent code execution on the host with write access to the worktree's own directory tree.
- **Gate 2b (sanitization?)**: None. `_unsafe_worktree_reason` calls `worktree.resolve()` (:72, :80) but the resolved value is **discarded** — every subsequent git invocation re-passes the *unresolved* `str(worktree)` (:103, :107, :117). Three subprocess round-trips (:69, :75, :76) plus a fourth (`git status`, :103) elapse between check and reset. Swapping a symlink component of `--worktree` in that window redirects both destructive commands. There is no `O_NOFOLLOW`, no fd pinning, no re-validation after the check.
- **Gate 3 (new capability?)**: Same outcome as L01 (destruction outside the work dirs) obtained without the attacker needing to control the argv — only repo content.
- **Entry Point**: EP-11 CLI.
- **Data Flow**: `reset():98 _unsafe_worktree_reason(worktree)` → [attacker swaps a symlink in the path] → `:107 _git(str(worktree), "reset", "--hard", ...)` → `:117 _git(str(worktree), "clean", "-fdx", ...)`
- **Root Cause**: Path is validated by value, not pinned by handle; the resolved path computed during validation is thrown away.
- **Exploitability**: Requires a concurrent writer (attacker-repo test process) and winning a multi-hundred-millisecond window. Chain/race required → tier reduced.

### [VULN-L04] `_column7_cell` skips the caller-coverage check whenever sidecar confidence is not `"high"`
- **Input**: SG-10 `delivery.py` library API — `graph_callers`, `routed_callers`, `sidecar_confidence` supplied by the verify-phase model (M) from the triage sidecar / worker result
- **Class**: CWE-863 (incorrect authorization/verification check — condition inverted-scope) as a verification-integrity flaw
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:185`
- **Gate 0**: Not design intent. The `(grep_fallback)` annotation (REQ-GRA-020) is documented as a *label* on a low-confidence cell — `references/remediation-rigor.md:123` says "low-confidence cells carry `(grep_fallback)` annotation", not "low-confidence cells skip verification". Removing the confidence condition removes no feature.
- **Gate 1 (reachable?)**: Production. `render_verification_table` → `render_verification_row` → `_column7_cell` (:243). Imported by `prompts/verify.md:524`, `references/remediation-rigor.md:123`, `prompts/sweep.md:35`; `scripts/sweep-root-causes.py:8` names it as its consumer. Not test-only.
- **Gate 2a (attacker-controlled?)**: `sidecar_confidence` traces to `triage-schema.json` `confidence`, which is `"low"` exactly when the graphifyy AST backend failed and grep fallback ran (REQ-GRA-006). A repository whose sources the AST backend cannot parse — trivially arranged by AP-A, who controls the scanned repo's file contents and extensions — forces `confidence == "low"` deterministically.
- **Gate 2b (sanitization?)**: Inside `delivery.py`, none: `if not routed.issuperset(set(graph)) and sidecar_confidence == "high": return "no"` (:185). With `confidence == "low"` the superset test is short-circuited away and control falls to :191-199, which emit `yes (grep_fallback) (caller1) (caller2) …` — an affirmative coverage claim the function never verified. `_derive_verdict:222-225` then treats any cell starting with `yes` (`is_yes`, :212) as satisfying `callers_covered`, yielding **`FULL`**.
  Partial downstream control, cited in-codebase: `scripts/validate-verification.py:218-226` re-checks column 7 under low confidence with a *token* match (`_tokenize_caller`), which is looser than the superset test and only fires when Gate 6 runs with `--sidecars-dir` (`prompts/verify.md:552`). It bounds but does not remove the renderer defect, and it is a different file requiring a different fix.
- **Gate 3 (new capability?)**: The attacker obtains a PR whose audit table asserts "All call sites covered? yes" and whose Verdict reads `FULL` while `result.callers_routed_through_fix` provably omits call sites — i.e. an incomplete fix ships as a complete one, and the reviewer-facing evidence artifact corroborates it. Suppressing an integrity control on the tool's own output is not in the AP-A baseline ("can publish repository content the operator chooses to scan").
- **Entry Point**: Phase 4 (Verify) Step 7 / Phase 5 (Deliver) table assembly.
- **Data Flow**: attacker repo content → graphifyy AST parse fails → grep fallback → `triage-schema.json:confidence = "low"` → `render_verification_table():271 r.get("sidecar_confidence")` → `render_verification_row():243` → `_column7_cell():185` superset test short-circuited → `:191-199` returns `"yes (grep_fallback) …"` → `_derive_verdict():224 yes_or_na(callers_covered)` → `:225 return "FULL"`
- **Root Cause**: Confidence (a provenance label) is conflated with authorization to skip the check. The correct behavior under low confidence is a weaker-but-present match (as `validate-verification.py` does), not no match.
- **Exploitability**: Deterministic once grep fallback is induced; no race, no timing.

---

## CROSS-CLASS

- **CROSS-CLASS (#66, `vulnhunter-fix/scripts/worktree-reset.py:132-136`, suspected class: NAV — CWE-22 path traversal / arbitrary file write)**
  `--repo-work-root` is taken verbatim into `log_root = Path(args.repo_work_root or worktree.parent)` (:132) → `log_path = log_root / "retry_log.jsonl"` (:133) → `log_path.parent.mkdir(parents=True, exist_ok=True)` (:134) → append-open + write (:135-136). No normalization, no containment, no symlink check, and `parents=True` creates the whole directory chain. An M-controlled value yields arbitrary directory-tree creation plus an append of attacker-influenced JSON to any path the process can write. The LOG-class aspect (log injection) is separately SAFE — see below. Routing the path-traversal aspect to the NAV group.

- **CROSS-CLASS (`vulnhunter-fix/scripts/worker-preamble-sync-lint.py:103`, suspected class: NAV — CWE-22, informational)**
  `source_path = REPO_ROOT / "prompts" / source_name` where `source_name` is `START_RE` group 1, pattern `[^:\s]+` — `..` segments are permitted, so a SYNC sentinel of the form `<!-- SYNC:../../../etc/hosts:blk:start -->` escapes `prompts/`. Bounded to a read + `_extract_blocks` parse; the sentinel source is the installed skill tree's own markdown (**P**, not attacker-writable per `_common.md`), so this does not reach a Gate-2a pass in this partition. Recorded for NAV's awareness only.

---

## SAFE / NO-MATCH detail

**#66 — `--reason`, `--vuln-id` (log injection): SAFE.**
Both land in the `entry` dict at `:122-130` and are serialized with `json.dumps(entry)` at `:136`, which escapes `\n`, `\r`, and `"` per RFC 8259. One JSON object per line is preserved, so a newline in `--reason` cannot forge a second `retry_log.jsonl` record. Confirmed there is additionally **no reader** of `retry_log.jsonl` anywhere in the repo (only the writer at `worktree-reset.py:133` and `tests/test_worktree_reset.py:150`), so no second-order consumer exists. Sanitizer matches sink context (JSON encoder → JSON sink).

**#66 — `--branch-baseline`: SAFE (git-option injection).**
`_looks_like_sha_or_ref` (:55-57) rejects empty and leading-`-` values, and `:107` appends a literal `--` after the ref, terminating option parsing. argv is a list — `subprocess.run` with no `shell=True` (:41-44). The value reaches only `git reset --hard <ref> --` within the already-selected worktree; a bogus ref makes git exit non-zero and `reset()` returns 2. No LOG-class capability beyond what VULN-L01 already grants.

**#66 — `--retry-number`: SAFE (CWE-190).**
`type=int` (:147); Python integers are arbitrary-precision, and the value is only JSON-serialized (:126). No allocation, index, or loop bound is derived from it.

**#70 — `parse-tier-judgment.py` `primary`: SAFE.**
Validated against `result-schema.json#/$defs/tierJudgment` (`:49-51`, `:109-115`). Verified the `$def` is genuinely restrictive, not permissive: `additionalProperties: false`; `phase` enum `["plan","verify",null]`; `final_tier` `oneOf` `completenessTier`/null; `rationale` `minLength: 1`; all five fields in `required`; plus three `allOf`/`if-then` cross-field rules enforcing the REQ-HON-013..016 invariants (invoked=false ⇒ all four null; invoked=true + string tier ⇒ non-empty rationale and null failure_reason; invoked=true + null tier ⇒ non-empty failure_reason). No path- or identifier-typed field exists in this `$def`. Errors cause `return 1` before the sidecar write — fail-closed ordering (`:110-115` precedes `:117`).

**#70 — `parse-tier-judgment.py` `sidecar`: SAFE (no sink), noted below.**
The sidecar is extracted at `:77-82` and written at `:117-121` with **zero schema validation** — the docstring's "schema-conformant JSON" claim covers only `primary`. I traced every consumer: `TIER_JUDGMENT_SIDECAR` and `--sidecar-out` appear only in this script, `prompts/tier_judgment.md:49-55` (the producer-side instruction), and `tests/test_contract_end_to_end.py`. **No code reads the written sidecar file.** Per the shared store rule I exhausted the readers rather than stopping at the store boundary; the set is empty, so no second-order flow exists today. This is a latent gap, not a current vulnerability — if a consumer is ever added, `sidecar` is unvalidated LLM (M) content. `--sidecar-out` itself is an operator/model-chosen output path (Gate 0: caller-supplied output location is the feature).
`SIDECAR_RE` (`:37-40`) was checked for ReDoS: `<!--\s*TIER_JUDGMENT_SIDECAR:\s*(\{.*?\})\s*-->` under `DOTALL` has no nested quantifier and no overlapping alternation; the lazy `.*?` bounded by literal `\}` and `-->` backtracks linearly. Not catastrophic.

**#71 — `validate-finding.py`, `validate-result.py`, `validate-fix-plan.py`, `validate-triage.py`, `validate_findings_draft.py`: NO-MATCH.**
Every one is `json.loads(Path(path).read_text())` → `Draft202012Validator(...).iter_errors(payload)` → `print(..., file=sys.stderr)` → exit code. No subprocess, no filesystem write, no eval/exec, no deserialization beyond `json` (which constructs only dict/list/str/int/float/bool/None), no crypto, no shared cache or state. `validate-fix-plan.py:29-39` builds a `referencing.Registry` from two **hardcoded** sibling filenames (`result-schema.json`, `fix_plan-schema.json`) — the `$ref` resolver cannot be steered to a network or attacker path by payload content, so no schema-`$ref` SSRF. The only payload-derived data that leaves the process is embedded in stderr diagnostics.
I also verified the recon lead's concern that the schemas might be vacuously permissive. They are not: `finding-schema.json` requires `[id,title,cwe,severity,status]` with `^VULN-\d+$` / `^CWE-\d+$` patterns and a severity enum; `fix_plan-schema.json` requires seven fields with `minItems: 1` on `files_to_change` and enums on the tier fields; `triage-schema.json` sets `additionalProperties: false` at top level with a `confidence` enum and a `^[^:]+:.+$` item pattern on `callers_of_sink`; `result-schema.json`'s `findingResult` requires nine fields and carries `if/then` rules binding `completeness_tier == FULL` to `residual_vectors: maxItems 0` and to non-hollow `discrimination_evidence` (`pre_fix_result: "fail"`, `post_fix_result: "pass"`).
Two shape gaps worth naming, neither reaching a LOG sink: `result-schema.json` and `finding-schema.json` set top-level `additionalProperties: true` (unknown keys silently accepted), and `validate-finding.py:47-54` returns `rc = 0` for `{"findings": []}` — a vacuous pass on an empty array.
CWE-400 (unbounded collections) considered and rejected: the arrays in these schemas have no `maxItems`, but the payloads are local files produced by the tool's own pipeline and read by a short-lived validator process; there is no request boundary and no cross-trust-boundary amplification. Any DoS is bounded by the operator's own disk.

**#77 — `VULNFIX_SKILL_REEXEC`: DESIGN-INTENT.**
`_skill_bootstrap.py:49-57`. The variable's sole purpose is the documented re-exec loop guard (`:47-48`, `:54-55`). Pre-setting it to `"1"` suppresses the interpreter switch, which is a **compatibility** mechanism, not a security control — the re-exec exists so native `.abi3.so` modules built for cpython-3.11 resolve (`:1-25`). Suppression yields an `ImportError` on `jsonschema`, i.e. fail-closed on availability. The interpreter path `_VENV_PY` is derived from `os.path.abspath(__file__)` (`:33-35`), **not** from any environment variable, so the env var cannot redirect `os.execv`. Per `_common.md`, environment is AP-C — the same privilege as running the binary — so there is no boundary crossed. Applying the shared absent-input analysis: when the variable is absent the re-exec **does** fire (the intended path), so omission fails toward more validation, not less.

**SG-10 `*-lint.py` (`prompt-lint.py`, `heading-sync-lint.py`, `safe-phrase-sync-lint.py`, `worker-preamble-sync-lint.py`): NO-MATCH.**
None takes an external input. All four read files under `REPO_ROOT = Path(__file__).resolve().parent.parent` — the installed skill tree, which `_common.md` lists as operator-owned and explicitly outside attacker control. `heading-sync-lint.py:52-75` and `safe-phrase-sync-lint.py:24-36` use `ast.parse` + `ast.walk` with `isinstance(..., ast.Constant)` extraction — **parse only, never `eval`/`exec`/`literal_eval` on the tree**, so no code execution from the parsed `.py`. Sinks are `print` to stderr and an exit code. `prompt-lint.py:69` accepts `--prompts-dir` but only stats and reads `.md` files from it.
Regex ReDoS reviewed across all four: `_BREAKING_HEADING` (`heading-sync-lint.py:49`) is anchored with a single trailing `.*`; the `<!--.*?-->` scans at `:126,128` are lazy and literal-bounded; `START_RE`/`END_RE` (`worker-preamble-sync-lint.py:35-36`) use the negated class `[^:\s]+` with no overlap. No nested quantifiers, no catastrophic backtracking.

**SG-10 `delivery.py` — remaining surface beyond VULN-L04: SAFE.**
- `_HAND_WAVE_RE` (`:40-42`) is built from `re.escape`'d literals joined by `|` — no metacharacter reaches the pattern, no ReDoS.
- `check_tier_residual_consistency` (`:107-124`) is correctly bidirectional (FULL⇒empty, non-FULL⇒non-empty) and matches `result-schema.json` R-1/R-2; `render_residual_risk_section:134-137` calls it **before** the `tier == "FULL"` early return, so the FULL path is still validated.
- `_derive_verdict` (`:202-231`) was checked for the OR/AND and negation errors in the LOG class list. `is_no` is exact equality, so an unrecognized cell value (e.g. `"No — 3 callers missed"`) matches neither `is_yes` nor `is_no` and falls through to `return "NEEDS_REWORK"` (`:231`) — **fail-closed**, correct.
- `cwe_to_descriptor` (`:317-326`) defaults to `general-hardening` for unmapped CWEs — fail-safe.
- `compute_idempotency_key` (`:329-342`) — evaluated as a crypto finding and **rejected**. SHA-256 truncated to 16 hex chars (64 bits) is used purely as a dedup/correlation marker (`scripts/check-idempotency.py:20`, `scripts/issue_intake.py:35`), never as a secret, MAC, or authorization token. Suppressing delivery of a *specific* existing finding requires a 64-bit **second preimage** (~2^64), not a birthday collision; a self-collision between two attacker-chosen findings confers nothing. No Gate 3 capability.

---

## Class-specific sweeps (LOG) — negative results

- **Prototype pollution (CWE-1321)**: N/A. Partition is 100% Python; no JS/TS files, no deep-merge utility, no `__proto__`-reachable assignment.
- **Deserialization**: no `pickle`, `marshal`, `shelve`, `yaml.load`, `eval`, `exec`, or `literal_eval` anywhere in the partition. Only `json.loads` and `ast.parse` (parse-only, see above).
- **Cache / state isolation**: no cache, memo, or shared-state store in this partition. The only persisted state is the append-only `retry_log.jsonl`, which has no reader.
- **Credential / policy scope**: no IAM policy, token, scope, or capability artifact is generated here. No credential-issuing function, so the mandatory access-type-leakage sweep has no subject.
- **Integer overflow (CWE-190)**: the only arithmetic on external values is `total - 20` and `ordered[:20]` in `delivery.py:196-197` (list lengths, non-negative by construction) and `--retry-number`. Python ints are unbounded.
- **Race conditions**: check-then-act found and reported (VULN-L03). No read-modify-write on shared state, no fire-and-forget async, no threads/asyncio, no thread-pool executor in this partition. `retry_log.jsonl` is opened `"a"` (`worktree-reset.py:135`) with a single sub-`PIPE_BUF` write, so concurrent appends do not interleave.
- **Rate-limit / counter scope**: no counter, no rate limiter, no attempt tracker in this partition.
- **CWE-532 (secrets in logs)**: no `password`/`token`/`secret`/`key`/`ssn`-named variable is logged. `worktree-reset.py:122-138` emits only timestamp, vuln id, retry number, worktree path, baseline sha, reason, and dirty-file names. The validators print schema paths and jsonschema messages; a jsonschema message can echo an offending payload value to stderr, but the payloads here are the tool's own findings artifacts, not credentials.
- **TLS / weak algorithms**: no network client, no TLS configuration, no `verify=False`, no MD5/SHA1/DES/RC4. The sole hash is SHA-256 (`delivery.py:342`).
- **Insecure randomness**: no `random`, `os.urandom`, or `secrets` usage in the partition.
- **Absent-input analysis** (shared file, mandatory): `--repo-work-root` absent → `worktree.parent` fallback (`worktree-reset.py:132`), which narrows the write, not widens it. `--sidecar-out` absent → no write at all (`parse-tier-judgment.py:117`). `--in` absent → stdin (`:100-101`). `VULNFIX_SKILL_REEXEC` absent → re-exec fires (the intended path). All four `--worktree`/`--branch-baseline`/`--vuln-id`/`--reason` are `required=True` (`:144-148`), so argparse exits 2 on omission. **No conditional-validation-bypass (CVB) candidate** — no security block in this partition is gated on the presence of an optional input.
