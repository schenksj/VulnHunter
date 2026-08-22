# SG-6 LOG Trace Agent Results

Partition: SG-6 — fix graph CLI + gate scripts (inputs #44, #49, #50)
Class group: LOG (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow, logic flaws)
Date: 2026-08-20
Empirical tests: PoCs executed under /tmp/sg6test (argparse option injection, regex backtracking benchmarks)

## Disposition Summary

| Input | Disposition | Detail |
|---|---|---|
| #44 | CANDIDATE ×3 + CROSS-CLASS ×2 | VULN-S6-001 (gate-3 option injection bypass), VULN-S6-002 (ReDoS in fallback graph builder), VULN-S6-003 (token-collision coverage bypass); CROSS-CLASS(INJ) ×2 |
| #49 | SAFE | boolean perf knob, bounded workers, no security dependency |
| #50 | SAFE (with defense-in-depth caveat) | blocklist incomplete vs graphify backend surface, but no cloud-LLM sink reachable from the audited call path |

---

## Candidates

#### [VULN-S6-001] Gate 3 (scope) bypass via argparse option injection through `result.json:files_modified`
- **Input**: #44 — fix-skill CLI args / findings-derived artifacts. Concretely `group-NNN_result.json` `files_modified` (worker-authored, 2nd-order attacker-influenced per partition threat model).
- **Class**: CWE-636 (Argument Injection into a child CLI parser) / CWE-641 — logic-flaw validation bypass of a security gate (LOG class group).
- **Severity**: Medium (compensating control for an untrusted worker can be silently disabled by data; would be High if worker prompt-injection is assumed as the baseline threat, which the gate suite's own existence implies).
- **Location**: vulnhunter-fix/scripts/run-gates.py:85-91 (`_build_gate3_invocations`), run-gates.py:293 (`_run([sys.executable, str(script), *argv_tail])`); sink: vulnhunter-fix/scripts/check-scope.py:84-90 (argparse `--files-modified nargs="*"`) and check-scope.py:55-58 (git diff).
- **Gate 0 (intended behavior?)**: No. Gate 3 exists to enforce that the delivered PR modifies only declared files; skipping/steering it via data values is not a designed feature. Gate 0 explicitly does not apply to a security check being conditionally skipped.
- **Gate 1 (reachable?)**: Yes. run-gates.py is invoked at delivery: prompts/verify.md:531 (Step 8 "Mechanical delivery gates") and prompts/deliver.md:485 ("All seven gates must report `pass: true`" before the `gh` PR-creation call). Gate 3 is in REQUIRED_GATES (run-gates.py:208-215).
- **Gate 2a (attacker-controlled?)**: `files_modified` is authored by the fix worker (skill LLM) whose output is 2nd-order attacker-influenced (scanned-repo content / prompt injection — the pipeline's stated threat). The schema permits arbitrary non-empty strings: references/result-schema.json:137-140 (`items: {"type": "string", "minLength": 1}` — no path-shape pattern). A hostile repo can also contain a file literally named `--help` / `--base-ref=...` that legitimately lands in files_modified.
- **Gate 2b (sanitization?)**: None. run-gates.py:88 splices list elements verbatim into the child argv (`["--files-modified", *files]`). In the child, argparse's `nargs="*"` stops collecting at any option-like token and parses it as an option: `--help` fires the help action (SystemExit 0) before any validation; `--base-ref=<ref>` / `--branch=<ref>` override the diff refs. The `_looks_like_ref` guard (check-scope.py:39-44) only sees the final parsed values and passes valid refs trivially. **Empirically verified** (not assumed): in a test repo whose `fix/VULN-001` branch contains an out-of-scope commit:
  - honest invocation `--files-modified src_app.py` → rc=1, "scope violation: fix/VULN-001 modifies '.github_workflow_evil.yml'" (gate works);
  - `files_modified=["src_app.py","--base-ref=fix/VULN-001"]` → git diff becomes `fix/VULN-001...fix/VULN-001` (empty) → rc=0, **silent pass with zero output**;
  - `files_modified=["--help"]` → rc=0 (vacuous pass via argparse help).
  run-gates.py:313 treats rc==0 as gate pass → prints `"pass": true` → delivery proceeds.
- **Gate 3 (new capability?)**: Yes. Without the injection there is no other way to make Gate 3 pass on an out-of-scope branch (it fails closed on honest input — proven). The attacker (via an influenced worker, or a hostile repo filename) gets the scope gate — the control that confines the delivered PR to declared files — to report pass while the branch contains arbitrary undeclared changes (e.g., workflow/backdoor files), falsifying the gate-outcome audit artifact the operator relies on before pushing under their GitHub credentials.
- **Entry Point**: `run-gates.py --pr-body ... --result <group-NNN_result.json> --branch ... --repo-root ...` (delivery phase).
- **Data Flow**: scanned repo content → worker fix phase → `group-NNN_result.json` `files_modified` (arbitrary strings, result-schema.json:139) → run-gates.py:86 `files = ctx.result.get("files_modified") or []` → run-gates.py:88 `args = ["--repo-root", ..., "--branch", ctx.branch, "--files-modified", *files]` → run-gates.py:293 `subprocess.run([sys.executable, str(script), *argv_tail])` → check-scope.py:88-89 argparse parses injected `--base-ref`/`--branch`/`--help` → check-scope.py:55-58 `git diff --name-only <base>...<branch> --` with attacker-steered refs → empty diff → check-scope.py:69-79 `unexpected = ∅` → rc=0 → run-gates.py:313-315 `pass: true`.
- **Root Cause**: Untrusted list elements are spliced into a child process argv without rejecting option-shaped tokens; the child's argparse interprets them as options, overriding the diff refs or short-circuiting via `--help`.
- **Exploitability**: High practicality — one string appended to `files_modified`. Requires worker output to be influenced (prompt injection from hostile repo — the threat the gates exist for) or a repo file named like an option.
- **Fix direction**: reject entries starting with `-` in `_build_gate3_invocations` (and gate 5/2 builders for symmetry), or pass the file list via a non-argv channel (stdin/JSON file). Note argparse `--` terminator alone is insufficient (trailing values become unrecognized positionals → exit 2 — that fails closed but breaks honest filenames are unaffected; simplest is explicit `-` prefix rejection). Secondary hardening note: check-scope.py:23-25 `_looks_like_ref` contains a dead condition — `".." not in value.split("..", 1)[0]` is always True (the split prefix cannot contain the delimiter), so the intended `..`-range rejection never fires; not independently exploitable (`..`-containing refs make git error → rc 2, fail closed) but should be fixed to `.." not in value`.

#### [VULN-S6-002] ReDoS (exponential backtracking) in grep-fallback Java call-pattern regex — hostile scanned repo hangs graph build
- **Input**: #44 — 2nd-order attacker-influenced scanned-repo file content, reached through the graph-build phase over the scanned repo.
- **Class**: CWE-1333 (Inefficient Regular Expression Complexity) / CWE-400 (resource exhaustion).
- **Severity**: Low (local DoS of the remediation pipeline by the scanned-repo author; no data compromise).
- **Location**: vulnhunter-fix/vulnhunter_fix/graph/fallback.py:28 — `CALL_PATTERN_LANG["java"] = re.compile(r"^\s*(?:public|private|protected|static)?\s*[\w<>,\s]+\s+(\w+)\s*\(")` — applied per line at fallback.py:58-59 in `build_fallback_graph`.
- **Gate 0 (intended behavior?)**: No. Nothing in the design intends unbounded matching time; the codebase deliberately DoS-hardens elsewhere (1 MB per-file cap in sweep-root-causes.py:215; 30 s grep timeout fallback.py:131; 60 s gate timeout run-gates.py:231-242), showing this defense class is intended to exist here too.
- **Gate 1 (reachable?)**: Yes. `build_fallback_graph` ← build.py:323 (`build_graph`) ← build.py:334 (`build_or_load`) ← scripts/build_graph.py:127 ← prompts/plan.md:72 (Phase 2 Plan, production). The fallback triggers whenever graphify import fails, the backend-isolation check trips (cloud env vars set — build.py:106-113), detect finds no code files, or extract raises. Note: input #50's check (operators with e.g. ANTHROPIC_API_KEY set) actively routes runs onto this fallback path.
- **Gate 2a (attacker-controlled?)**: Yes — the scanned-repo author controls file content; processing untrusted repos is the tool's defined attacker profile (b) in the partition threat model.
- **Gate 2b (sanitization?)**: None on this path: no file-size cap and no timeout around the fallback line-matching loop (contrast sweep's `MAX_SWEEP_FILE_BYTES` and the grep subprocess timeout). **Empirically verified**: hostile line `" "*(n/2) + "a"*(n/2) + "!"` matched with the exact production regex:
  - n=400 (400-byte line): 6.25 s
  - n=600: >30 s (killed)
  - growth ~2× per ~50 characters (exponential; a 10 KB line never completes — a 5-minute run produced no result)
  The optional keyword group plus the overlapping classes (`[\w<>,\s]` vs `\s+` vs `\w+`) let the whitespace run be partitioned combinatorially. The sibling patterns (`python`/`go`/`typescript` anchored on a required `def`/`func`/`function` keyword) and `_ENCLOSING_FN_RE` (lazy outer quantifier) were benchmarked on the same and related shapes and stayed fast (≤0.03 s at n=1000); the Java pattern is the vulnerable one because its keyword group is optional.
- **Gate 3 (new capability?)**: Yes, qualitatively distinct from the baseline. A repo author can already slow the pipeline linearly by shipping a huge repo (every file is hashed, build.py:74-81). Exponential backtracking converts a ~600-byte file into an indefinite hang — unbounded CPU from bounded input — which the linear-size baseline cannot achieve. The pipeline stalls in Phase 2 with no timeout to recover it.
- **Entry Point**: `build_graph.py --repo-root <hostile repo> --work-dir ...` (prompts/plan.md:72), any fallback trigger.
- **Data Flow**: hostile repo file `*.java` → `iter_source_files` (config.py:77-93) → `build_fallback_graph` loop fallback.py:45-58 `pat.match(line)` → catastrophic backtracking in CALL_PATTERN_LANG["java"] (fallback.py:28) → process hangs.
- **Root Cause**: regex with an optional prefix group and multiple overlapping greedy/lazy consumers of the same character classes, matched against untrusted file content with no size cap or timeout.
- **Exploitability**: Trivial — one small hostile `.java` file in the scanned repo plus any fallback trigger (missing graphify, or any cloud-LLM env var set).
- **Fix direction**: anchor the Java pattern on a required keyword (drop the `?`), or bound per-line length before matching (e.g., skip lines > N KB), matching the sweep path's existing cap.

#### [VULN-S6-003] Column-7 caller-coverage token collision under low confidence (basename + symbol discards directory)
- **Input**: #44 — finding/sidecar/routed data (sidecar `callers_of_sink` from grep over the scanned repo; `result.callers_routed_through_fix` from the worker).
- **Class**: CWE-697 (Comparison of Incomplete Data) — match-key collision on attacker-influenced fields (cache-key collision-resistance pattern from the LOG class file).
- **Severity**: Low.
- **Location**: vulnhunter-fix/scripts/validate-verification.py:139-142 (`_tokenize_caller` reduces `file:symbol` to `(Path(file).name, symbol.lower())`), used at :219-221.
- **Gate 0 (intended behavior?)**: Partially — REQ-GRA-020 documents token-based matching as the designed low-confidence fallback (and requires the `(grep_fallback)` annotation). But the basename granularity specifically (dropping the directory component) is a collision the design does not acknowledge, and it defeats the check's stated purpose (prove all call sites covered). Flagged for Phase 2b to adjudicate design-intent vs defect.
- **Gate 1 (reachable?)**: Yes — Gate 6 runs `validate-verification.py` at delivery (run-gates.py:184-187, prompts/verify.md:531).
- **Gate 2a (attacker-controlled?)**: Yes — graph callers come from `grep_callers_of` over the scanned repo; the repo author controls directory layout and file names (e.g., `a/login.py` and `b/login.py` both calling the sink).
- **Gate 2b (sanitization?)**: The strict (confidence=high) path compares full `file:symbol` strings (validate-verification.py:210-216). The low-confidence path has no disambiguation: `_tokenize_caller` maps both `a/login.py:authenticate` and `b/login.py:authenticate` to `("login.py", "authenticate")`, so a routed list containing only the fixed one satisfies coverage for the unfixed sibling (missing = graph_tokens − routed_tokens = ∅ at validate-verification.py:220-221).
- **Gate 3 (new capability?)**: The verification table records "All call sites covered? yes" while an unfixed same-basename call site ships — without the collision the missing token would fail the gate (fail-closed behavior verified at validate-verification.py:174-179 for the no-sidecar case).
- **Entry Point**: Gate 6 in run-gates.py (delivery).
- **Data Flow**: hostile repo file layout → grep callers in sidecar (`build_graph.py` / sweep) → sidecar `callers_of_sink` → validate-verification.py:159 → `_tokenize_caller` (basename, lower(symbol)) vs routed tokens from result.json:208 → collision masks unfixed sibling.
- **Root Cause**: coverage match key discards the directory component of caller paths, so distinct callers controlled by the scanned-repo author collide.
- **Exploitability**: Requires grep-fallback confidence (common per run history) plus deliberately colliding filenames in the hostile repo; the fix worker must fix only one of the two.
- **Fix direction**: include the full relative path (or at least parent dir + basename) in the low-confidence token.

---

## CROSS-CLASS Flags (for INJ agent)

1. **CROSS-CLASS (input #44, sink vulnhunter-fix/scripts/run-gates.py:293 + check-scope.py:55-58, suspected class: INJ)** — untrusted `result.json` fields (`files_modified`, and via them `--branch`/`--base-ref` overrides) reach a `subprocess.run` argv list. My LOG-side analysis of the validation-bypass impact is VULN-S6-001 (empirically proven rc=0 bypass); the INJ agent should independently evaluate the argv-injection surface (including the other gate arg builders: gate 2 single-value flags fail closed on option-shaped values; gate 5 count strings land in value position and error closed).
2. **CROSS-CLASS (input #44, sink vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127-131, suspected class: INJ)** — `grep_callers_of` embeds a symbol (derived from finding locations) into a regex passed to a grep subprocess. Preliminary LOG-side read: `re.escape(symbol_name)` at fallback.py:119 plus argv-list invocation (no shell) appears to neutralize regex/argument injection — flagged for INJ confirmation, not independently cleared.

---

## SAFE Dispositions (LOG class sinks only)

- **#44 — sidecar filename writes**: sidecar path is `graph_context/{vuln_id}.json` where `vuln_id` is regex-constrained to `VULN-\d+` (build_graph.py:67-70, `VULN_ID_RE.search(...).group(0).upper()`); no path traversal into the sidecar write at build_graph.py:173-174.
- **#44 — unbounded findings list / repo-size DoS (linear)**: an attacker inflating the findings count or repo size slows a local CLI the operator chose to run on hostile input; the same outcome is already achievable via repo size alone (content hash reads every file, build.py:74-81) — Gate 3 same-outcome elimination. Existing caps/limits cited: MAX_SWEEP_FILE_BYTES (sweep-root-causes.py:215), grep timeout 30 s (fallback.py:131), gate subprocess timeout 60 s (run-gates.py:231-242). The exponential variant is filed separately as VULN-S6-002.
- **#44 — cache/sidecar write races**: `_save_cache` (build.py:99-101) and sidecar writes (build_graph.py:174) are non-atomic; two concurrent runs can interleave. A torn cache file fails JSON parse in `_load_cache_if_valid` (build.py:89-91) → rebuild (self-healing, cost = duplicate work). A torn sidecar fails `_load_sidecar_for_vuln` (validate-verification.py:110-117) → Gate 6 errors closed on 'yes' cells (validate-verification.py:155-157). No security invariant violated; last-writer-wins between two valid same-hash docs is harmless.
- **#44 — cache key design (build_or_load)**: content hash is SHA-256 over sorted relative paths + file bytes with `\0` separators (build.py:63-82) — delimiter-safe (no concatenation collision), order-independent, and complete for a graph that is a pure function of repo content; `schema_version` is checked (build.py:94). Observations (non-security): `graphify_version` is not part of cache validity (a graphify upgrade within the pinned range serves a stale graph — data quality only, and preflight pins the range, preflight.py:334); `root_dir` is not in the key but the cache path is per-repo by convention (config.py:56-61) and operator-controlled — not attacker-steerable (Gate 2a fails).
- **#44 — hash-vs-extract TOCTOU**: the content hash is computed at build.py:330 before graphify extracts at build.py:142; a repo mutated between the two yields a cached doc whose hash doesn't match its actual content. Exploiting this requires concurrent writes to the operator's filesystem mid-build — outside the attacker profile (scanned-repo author has no FS write). Downstream gates re-validate citations against the live worktree (validate-verification.py:99-107). No capability gained.
- **#44 — integer overflow (CWE-190)**: all arithmetic in scope is Python arbitrary-precision (grep line numbers at fallback.py:146, anti-merge ratios at anti-merge-check.py:62-65 with negative-count rejection at :52-60, `_parse_source_location` int conversion at build.py:201-211). N/A.
- **#44 — crypto**: `compute_vulnfix_key` (parse_results.py:34-43) is SHA-256 truncated to 16 hex chars (64-bit idempotency marker); birthday collision needs ~2^32 distinct findings — infeasible, and a collision merely creates a duplicate GitHub issue, not a bypass. No hardcoded secrets, no TLS-disabling options, no weak-algorithm use in any scope file.
- **#44 — prototype pollution**: Python codebase — N/A by construction.
- **#49 — `GRAPHIFY_PARALLEL` (build.py:51)**: boolean config knob (values `1/true/yes`, `0/false/no`, else platform default) feeding `graphify.extract(code_files, parallel=...)` (build.py:142). Worker count is bounded by `cpu_count` or the separate `GRAPHIFY_MAX_WORKERS` env (graphify/extract.py:12984-12994); parallel is already the default on non-Darwin, so the knob enables nothing beyond default behavior. No security decision, gate, or trust boundary depends on it; per the partition threat model the only nominal "attacker" is the local operator (full trust). Not an unbounded-allocation sink.
- **#50 — `CLOUD_LLM_ENV_VARS` presence check (preflight.py:311-353, config.py:24-30, 64-70; consumed at build.py:106-113)**: SAFE with a defense-in-depth caveat. The 5-name blocklist is **incomplete** relative to graphify 0.8.51's actual cloud-backend env surface — `GOOGLE_API_KEY` (gemini `env_keys`, graphify/llm.py:99), `AZURE_OPENAI_API_KEY`+`AZURE_OPENAI_ENDPOINT` (llm.py:148-152), `OLLAMA_BASE_URL` (llm.py:86, no key required), AWS credential chain for bedrock (llm.py:1270-1272), and the `claude-cli` backend which needs no env var at all (llm.py:162-174) — so config.py:66-68's "Empty list means AST-only isolation is guaranteed" overstates the check. However, the isolation actually derives from the call path, not the check: vulnhunter-fix invokes only `graphify.detect.detect` (build.py:127) and `graphify.extract` (build.py:142/148/151) — the deterministic tree-sitter extractor (graphify/extract.py:1 "Deterministic structural extraction ... using tree-sitter"; entry `extract()` at extract.py:13091). `graphify.llm` is imported only by `prs.py`, `__main__.py`, and `dedup.py` (grep across the installed package), none of which are reachable from build.py's calls. No cloud-LLM sink is reachable regardless of which env vars are set or absent → no exploitable gap; the incomplete blocklist is a hardening opportunity (add the missing names or reword the guarantee).

---

## Absent-Input Analysis (mandatory)

- **#44 `--findings` omitted**: build_graph.py:136-137 returns early after the graph build — a feature gate, not a security block; downstream Gate 6 then fails closed on any 'yes' coverage cell with no sidecar (validate-verification.py:174-179, fixed per the cited peer-review blocker). Fails closed. No CVB.
- **#44 findings JSON with missing fields** (`location`, `id`): `_sink_symbol_from_finding` falls back to `files[0]` (build_graph.py:54-61) producing placeholder queries that return empty; a missing VULN id raises ValueError → collected into `errors` (build_graph.py:170-172) and no sidecar is written → Gate 6 fails closed. No CVB.
- **#49 `GRAPHIFY_PARALLEL` unset**: platform-default performance choice only; no security-relevant block is gated on it. No CVB.
- **#50 cloud env vars unset**: the isolation check passes and the AST build proceeds; verified above that no LLM sink is reachable from the audited call path regardless — fail-safe by construction rather than by the check. No CVB. (Conversely, when the vars ARE set the check forces the grep fallback — which is precisely the reachability path for VULN-S6-002; noted in that candidate.)

## Completeness Check

All three assigned inputs (#44, #49, #50) have dispositions: #44 → 3 candidates + 2 cross-class flags + SAFE notes covering all remaining LOG sinks (sidecar writes, cache key/races, integer overflow, crypto, prototype pollution); #49 → SAFE; #50 → SAFE with caveat. Authentication branch enumeration: N/A (local CLI entry points, no authentication). Every row resolved; no input left without a disposition.
