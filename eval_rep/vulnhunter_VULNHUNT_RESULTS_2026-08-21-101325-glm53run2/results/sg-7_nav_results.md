# SG-7 NAV (Navigation/Auth) Trace Results

- **Partition:** SG-7 — vulnhunter-fix lint/validator scripts (`vulnhunter-fix/scripts/`)
- **Input:** #39 — CLI args to fix scripts (argparse: `--repo-root`, `--body`, `--branch`, `--base`, `--strict`, `--kind`, `--tier`, `--sidecars-dir`, `--emit-sidecar`, `--sidecar-out`, positional paths, flag values). Trust level: **local** (requires shell on the operator workstation). 2nd-order: file contents the args select (scan-derived output, per SG-6 threat model).
- **Method:** input-driven forward trace of #39 through all 24 in-scope scripts; mandatory Request Body Gate and Resource ID Gate evaluations; absent-input (fail-open vs fail-closed) analysis on every validation-gating arg; authorization-helper coverage audit; caller analysis via `run-gates.py`, `prompts/*.md`, `SKILL.md` for Gate 1 reachability.
- **Class sinks found in partition:** none of HTTP/auth/session/CSRF/identity-header/outbound-credential type exist (CLI scripts, no network APIs — confirmed by sweep and by grep for `session|csrf|x-authenticated|on_behalf|impersonat|can|has|require_role|authorize` helper patterns: **0 matches**). The only NAV-relevant "security decisions" are the gate scripts' exit codes, which gate PR delivery. The analysis therefore centers on conditional validation bypass (fail-open gates).

---

## Candidates

### [VULN-SG7-NAV-001] Anti-merge delivery gate is fail-open: advisory exit code + structurally dead strict path
- **Input**: #39 — `--strict` flag (anti-merge-check.py) and `--sidecar`/sidecar content (run-gates.py Gate 5 input; 2nd-order file content per partition threat model)
- **Class**: CWE-306: Missing / fail-open conditional validation (Conditional Validation Bypass pattern)
- **Severity**: Low (local-trust tooling; impact is delivery-process integrity, not a cross-principal data/capability boundary)
- **Location**: `vulnhunter-fix/scripts/anti-merge-check.py:87-89` (advisory default); enabling structure at `vulnhunter-fix/scripts/run-gates.py:101-120, 208-215` and `vulnhunter-fix/references/triage-schema.json:14`
- **Gate 0 (intended behavior?)**: Partially, and does not clear the finding. The docstring (:17-24) documents a dual-mode design: advisory (exit 0 always, verdict in payload) vs `--strict` (exit 1 on `allowed:false`). But per the shared rules, a security check that is conditionally skipped is a vulnerability in the validation, not a feature — and the strict mode intended for delivery ("peer review: mechanical enforcement, not prose") is structurally unreachable (below).
- **Gate 1 (reachable?)**: Yes — production. `prompts/plan.md:115-121` invokes `anti-merge-check.py` (advisory mode) in the Plan phase; `run-gates.py:180-183` routes it as Gate 5 at delivery; `prompts/verify.md:528-540` (Step 8) and `references/remediation-rigor.md:127` make `run-gates.py` `pass: true` a hard pre-`gh` condition ("anti-merge `--strict` ... Any failing gate halts delivery").
- **Gate 2a (attacker-controlled?)**: Yes, per the partition threat model: the local executor chooses whether `--strict` is passed (#39), and 2nd-order scan-derived content determines whether the sidecar carries an `anti_merge` block at all. Omitting either skips the enforcement.
- **Gate 2b (sanitization?)**: None. Two independent fail-opens:
  1. **Advisory default** — `anti-merge-check.py:87-89`: `if args.strict and not allowed: return 1` / `return 0`. Without `--strict`, a disallowed grouping (`allowed: false`) still exits 0. Any caller gating delivery on the exit code gets a vacuous pass.
  2. **Structurally dead strict path** — run-gates.py passes `--strict` (`run-gates.py:114`) *only when the sidecar carries an `anti_merge` block* (`run-gates.py:108-110` returns `[]` otherwise), and Gate 5 is deliberately excluded from `REQUIRED_GATES` (`run-gates.py:208-215`), so a zero-invocation Gate 5 neither runs nor trips the vacuous-pass guard at `run-gates.py:300-311`. Grep across the entire repo confirms **nothing writes `anti_merge`** — no script, no prompt, no template; only tests construct it (`tests/test_run_gates.py:132`). Moreover `triage-schema.json:14` (`"additionalProperties": false`) defines no `anti_merge` property, and `prompts/plan.md:87-94` requires every sidecar to pass `validate-triage.py` — so a schema-valid sidecar *cannot* carry the block. Every production run of `run-gates.py` therefore reports "all seven gates pass" with Gate 5 contributing nothing, despite `references/remediation-rigor.md:127` claiming anti-merge `--strict` mechanically halts delivery. The REQ-GAT-006 split requirement is enforced only by prompt prose (`plan.md:115` "split the group ... if `allowed: false`") consumed by the very agent being gated.
- **Gate 3 (new capability?)**: The attacker (local executor, or 2nd-order scan/worker content steering delivery) gains delivery of an over-grouped multi-finding cluster PR that the pipeline's own documentation claims is mechanically blocked (`remediation-rigor.md:127`, REQ-GAT-006). The check cannot be pre-authorized by its own absence: the vacuous-pass guard the codebase added for exactly this class of bug (synthesized review S5/B1, `run-gates.py:297-311`) deliberately exempts Gate 5. Bounded impact: process-integrity of the fix-delivery pipeline (under-reviewed cluster PR), no data exfiltration or privilege change — hence Low.
- **Entry Point**: `python3 scripts/anti-merge-check.py --files-grouped N --files-split M [--strict]` (Plan phase, `prompts/plan.md:118`); `python3 scripts/run-gates.py --sidecar <path> ...` (delivery, `prompts/verify.md:531-540`)
- **Data Flow**: (a) #39 `--strict` omitted → `anti-merge-check.py:87` branch skipped → exit 0 despite `allowed:false` (`:78`, `:80-86`) → caller's delivery gate passes. (b) sidecar (2nd-order) lacks `anti_merge` (guaranteed by `triage-schema.json:14` + no writer) → `run-gates.py:109-110` returns `[]` → Gate 5 emits zero invocations → not in `REQUIRED_GATES` (`:208-215`) → `outcomes` lacks `gate5_anti_merge` → `all_pass = all(o["rc"] == 0 ...)` (`:313`) is vacuously true for Gate 5 → `run-gates.py` prints `pass: true` → delivery proceeds (`verify.md:548`, `deliver.md:140,485,490`).
- **Root Cause**: The anti-merge verdict's only enforcement channel (exit code) is gated behind an opt-in flag, and the strict delivery invocation is gated behind a sidecar field that the schema forbids and no producer writes — a conditional check that fails open at two layers instead of failing closed.
- **Exploitability**: No exploitation required for limb (b) — it is the default state of every production run. For limb (a), any invocation that gates on exit code without `--strict` silently passes. Practical impact bounded to delivery-pipeline integrity in local-trust tooling.
- **Suggested fix**: Fail closed at both layers: (1) default `anti-merge-check.py` to strict (invert the flag to `--advisory`) or exit non-zero with an explicit `--advisory` acknowledgment; (2) add `anti_merge` to `triage-schema.json` (or route Gate 5 counts from an artifact the schema admits), have the Plan phase write it, and add `gate5_anti_merge` to `REQUIRED_GATES` so a zero-invocation Gate 5 fails the run instead of vacuously passing.

---

## SAFE (input #39, NAV-class sinks only)

1. **validate-finding.py / validate-fix-plan.py / validate-result.py / validate-triage.py / validate_findings_draft.py** — argv positional path → `Path(path).read_text()` → JSON-schema validation → exit code. No auth, identity, session, or scope sink exists. Absent input fails closed (`len(argv) != 2` → rc 64, e.g. `validate-finding.py:65-67`); unreadable/unparseable file → rc 2/3; schema errors → rc 1. Operator-named paths are Gate 0 feature parameters (the script's entire purpose is to read the file you point it at).
2. **validate-verification.py** — the strongest NAV surface (delivery gate) and it now **fails closed on absent optional args**, verified line-by-line:
   - `--sidecars-dir` absent (`:294` default None) → sidecar None → `_check_column7` errors on any `yes` cell (`:155-156`) — the historically fail-open gating on `sidecars_dir` was fixed (comment `:270-281`, "peer review re-review blocker #3"; regression-tested at `tests/test_run_gates.py:242-245`).
   - `--result` absent (`:295` default None) → `routed` = ∅ (`:208`) → strict match missing = all graph callers (`:211-216`); token match missing = all tokens (`:219-221`). Fails closed.
   - `--worktree` absent (`:293` default `Path.cwd()`) → citations resolve against the wrong tree → `does not resolve at worktree` errors (`:263-266`). Fails closed.
   - Missing/corrupt sidecar file → `_load_sidecar_for_vuln` returns None (`:110-117`) → `yes` cells error. Missing/corrupt result file → `_load_result` returns None (`:120-126`) → coverage match fails. Fails closed.
   - Sidecar `confidence` absent/invalid → explicitly defaults to the *conservative* "low" token mode with an error-free pass only after full token-match + `(grep_fallback)` annotation checks (`:159-168`, `:218-230`).
   - (The citation-path containment gap at `:99-107` is CWE-22 — already dispositioned by the INJ agent as VULN-SG7-001; not re-emitted here. Dedup.)
3. **check-body-completeness.py** — every conditional-section driver is `required=True` with `choices=` (`--kind/--tier/--sweep-ran` at `:147-151`; `--status` required). Omitting any arg → argparse usage error (rc 2), fail-closed. `--enforce-strings`/`--forbid-strings` are additive strictness (absence still runs all REQUIRED_ALWAYS + conditional-section checks, `:108-123`); run-gates documents the enforce-strings pass as deliberately redundant (`run-gates.py:63-66`).
4. **check-scope.py** — `--files-modified` required AND explicitly rejected when empty (`:31-38`, "a result with empty files_modified indicates ... a fabricated result artifact") → rc 1, fail-closed. `--branch`/`--base-ref` must survive `_looks_like_ref` (`:39-44`), which rejects `-`-prefixed (option-injection-shaped) values. No NAV sink (see CROSS-CLASS note on the `..` clause).
5. **check-idempotency.py** — `--body` required; missing vulnfix-key marker always errors (`:32-33`), independent of `--kind`. `--kind` defaults to `pr` and the tracking-only report-id check (`:35-36`) fires only under `--kind tracking`, which no production caller passes (see Observations) — a coverage gap, not a fail-open of a running check.
6. **check-severity-mask.py** — zero paths → usage rc 64 (`:106-108`); non-regular file → recorded as a violation → rc 1 (`:89-90`). Fails closed.
7. **compute-completeness-tier.py** — the classifier is fail-closed by construction: absent `--plan`/`--result` → `{}` (`:62-66`) → `full.test_discriminates` cannot fire (`:164-174` requires method + assertion_target + pre=fail/post=pass) and `full.callers_routed_through_fix` requires a non-empty routed set (`:157-159`, 12-seg review S3) → FULL unreachable → `LLM_REVIEW` (`:214-224`), the conservative escalation tier. "NEVER silently selects FULL" holds under input absence.
8. **crypto-trust-chain-checkers.py** — `TrustChainResult` booleans default False (`:42-45`); absent/unreadable `--diff` → rc 2; reference YAML load failure → `SystemExit` (`:337-341`). `--emit-sidecar` only relabels the JSON emitted on stdout (`:366-367`) — a mislabeling vector within the local trust domain (operator composes the sidecar; no cross-principal identity is asserted). `--repo-root` is accepted but unused (`:354`).
9. **parse-tier-judgment.py** — `--in` absent → stdin (a read, not a decision); malformed primary/sidecar → rc 2 (`:103-107`); schema-invalid tier judgment → rc 1 (`:110-115`). `--sidecar-out` absent → no write; present → operator-chosen destination (Gate 0 feature parameter).
10. **prompt-lint.py** — `--prompts-dir` absent → default in-repo prompts dir (`:69`); pointing it elsewhere yields *more* violations (missing CWE-class files, `:40-42`), i.e. misdirection fails closed, not open.
11. **validate_pr_body.py** — `--expected-issues` required and digit-validated (`:84-93`); missing body file → rc 1 (`:108-110`); missing/extra `Closes #N` → rc 1 (`:71-81`). An empty expected set passes vacuously, but an empty cluster is not a meaningful delivery and the value derives from 2nd-order `work.json` — noted for SG-6, not a #39-driven fail-open.
12. **language-detect.py / cluster_score.py** — pure computation over a directory walk (suffix-only, no file contents read, `:101-108`) / JSON scoring to stdout (`:157-168`). No NAV sinks; no security-relevant conditionals.

## NO-MATCH (input #39 does not reach NAV-class sinks)

- **#39 → heading-sync-lint.py** — takes no CLI arguments at all (`main()` ignores argv); reads only fixed in-repo paths.
- **#39 → safe-phrase-sync-lint.py** — no CLI arguments; reads two fixed in-repo files.
- **#39 → worker-preamble-sync-lint.py** — no CLI arguments. (Content-driven no-op when SYNC markers are absent, `:96-99` — 2nd-order, see Observations.)
- **#39 → issue_intake.py** — library module, no argv surface; called via `python3 -c` from `prompts/parse_issues.md:110-129`. Pure regex + SHA-256 marker functions; no NAV sink for #39. (Marker-trust design noted under Observations.)
- **#39 → check-committed-test-naming.py (NAV lens)** — `--base` absent → default "main" → auto-detect chain (`:63-82`); only when *nothing* resolves does it degrade to a HEAD-only scan with a loud stderr WARNING and rc 0 (`:85-111`). The check is not skipped — it degrades in scope, the trade-off is documented in-source, and the production orchestrator supplies `--default-branch` (run-gates Gate 7, `run-gates.py:140-157`; instructed at `verify.md:538,542-546`). No trust boundary is crossed against the defined attacker (local executor = the gated actor, who can commit anything directly). Recorded as DESIGN-INTENT (documented degraded mode), echoed for Phase 2b visibility — concur with the INJ agent's independent assessment.

## CROSS-CLASS

- **CROSS-CLASS (#39, `check-scope.py:55-58`, suspected class: INJ — correction note)**: `subprocess.run([git, "-C", repo_root, "diff", ..., f"{base_ref}...{args.branch}", "--"])`. The INJ agent recorded this SAFE citing `_looks_like_ref` (`:23-25`). Correction for the record: the `".." not in value.split("..", 1)[0]` clause is a **tautology** — the first split segment can never contain `..` — so ref values containing `..` (e.g. `foo..bar`) are accepted, not rejected as the docstring implies. This does not flip the disposition: argv-list (no shell), `-`-prefix rejection intact (no git option injection), local-trust attacker who can run git directly. No re-classification requested; noted so the guard is not relied on as a defense it is not.
- **CROSS-CLASS (#39 2nd-order, `check-severity-mask.py:101`, `validate-verification.py:216,225,265,268`, suspected class: LOG)** — raw file-content echoes into stderr diagnostics; already recorded by the INJ agent's CROSS-CLASS (LOG) entries; not duplicated.
- No other #39 flows reach INJ/LOG sinks that the INJ agent's sweep did not already cover (their sweep: 0 shell/eval/network/XML/SQL sinks partition-wide; all subprocess argv-list).

## DESIGN-INTENT

- **#39 operator-named paths/flags across all validators** — Gate 0: every `--body`/`--diff`/`--plan`/`--result`/`--repo-root`/positional-path arg is a feature parameter (the script's designed purpose is to read exactly what the operator points it at). No authorization boundary is crossed by the choice; the local executor already holds shell.
- **#39 → anti-merge-check.py advisory default** — documented dual-mode design (`:17-24`); folded into VULN-SG7-NAV-001 rather than dismissed, because the strict mode's reachability fails structurally (see candidate).
- **#39 → check-committed-test-naming.py `--base` fallback** — documented degraded-mode warning, production supplies the ref (see NO-MATCH entry).

---

## Absent-input analysis (mandatory)

Every #39 arg that gates a security-critical block (delivery-gate conditionals), evaluated for fail-open vs fail-closed:

| Script / arg | Omitted → behavior | Verdict |
|---|---|---|
| validate-verification.py `--sidecars-dir` | any `yes` col-7 cell errors (`:155-156`) | **fail closed** (prior fail-open fixed, `:270-281`) |
| validate-verification.py `--result` | routed=∅ → coverage match fails (`:208-221`) | **fail closed** |
| validate-verification.py `--worktree` | citations unresolvable at cwd → errors (`:263-266`) | **fail closed** |
| check-body-completeness.py `--kind/--tier/--status/--sweep-ran` | argparse `required=True` + `choices` → rc 2 (`:147-151`) | **fail closed** |
| check-scope.py `--files-modified` (empty) | explicit fabricated-result error → rc 1 (`:31-38`) | **fail closed** |
| check-idempotency.py `--body` | rc 2 (`:27-29`); key check unconditional (`:32-33`) | **fail closed** |
| check-severity-mask.py (no paths) | usage rc 64 (`:106-108`) | **fail closed** |
| compute-completeness-tier.py `--plan`/`--result` | `{}` → FULL unreachable → LLM_REVIEW (`:62-66, 157-174, 214-224`) | **fail closed** |
| crypto-trust-chain-checkers.py `--diff` | rc 2 (`:358-362`); booleans default False | **fail closed** |
| parse-tier-judgment.py `--in` / `--sidecar-out` | stdin read / no write; malformed → rc 2 (`:103-107`) | neutral (no decision) |
| prompt-lint.py `--prompts-dir` | default dir; wrong dir → *more* violations (`:40-42`) | **fail closed** |
| validate_pr_body.py `--expected-issues` | required, digit-validated → rc 2 | **fail closed** |
| **anti-merge-check.py `--strict`** | **exit 0 despite `allowed:false`** (`:87-89`) | **FAIL OPEN** → VULN-SG7-NAV-001 |
| **run-gates.py `--sidecar` / sidecar `anti_merge` block** (caller context, out of file scope) | **Gate 5 emits zero invocations; not in REQUIRED_GATES; `pass: true` vacuous for anti-merge** (`run-gates.py:108-110, 208-215, 313`) | **FAIL OPEN** → folded into VULN-SG7-NAV-001 |
| check-committed-test-naming.py `--base` | default "main" → auto-detect; unresolvable → degraded HEAD-only scan, WARNING, rc 0 (`:85-111`) | fail-open *coverage degrade*, documented + production supplies ref (DESIGN-INTENT) |
| pr-body-check.py `--body`/`--body-stdin` | rc 2 (`:104-106`) — but claim-less body → vacuous "OK" rc 0 (`:113-125`) | fail-open pattern, **eliminated at Gate 1: no production caller** (see Observations) |

**Companion-input check:** no case found where credential A is used unconditionally while A's validation only runs when companion B is present. The nearest analog (sidecar present but `anti_merge` absent → Gate 5 skipped) is captured in VULN-SG7-NAV-001.

## Mandatory post-trace audit: authorization helper coverage

Grep for `Can*` / `Has*Permission` / `check*Access` / `require*Role` / `authorize*` / `session` / `csrf` / identity-header patterns across `vulnhunter-fix/scripts/`: **0 matches** — no authorization helpers exist for any handler to omit, consistent with the Phase 1 all-NONE threat model. Per the Missing Auth Assessment (all-NONE): every in-scope entry point is **self-service initiation** (the local operator invoking lint/validation over their own scan outputs — the caller IS the subject), reads no resources scoped to distinct principals, and exposes no bearer-less identifier as an access control *within this partition* (the issue-marker scheme is noted below as an out-of-inventory observation). NOT findings under CWE-306/862 for this partition.

## Observations for aggregation (outside assigned input inventory / file scope)

1. **run-gates.py:60-62 (2nd-order, route to SG-6)** — `tier = ctx.result.get("completeness_tier") or "FULL"` and `status = ... or "VERIFIED"`: a result.json that is valid JSON but omits these fields silently weakens Gate 2's required-section set (no Residual Risk / Breaking Change sections). `result-schema.json:91-101` requires both fields, but the verify-phase ordering runs `run-gates.py` (Step 8) *before* `validate-result.py` (Step 9, `verify.md:526-559`), so the schema backstop is posterior to the gate run. CWE-306-adjacent; input is file content (SG-6's threat model).
2. **run-gates.py:250-252, 218-228 (2nd-order)** — `--sidecar` optional, non-strict `_load_json` returns `{`}` on missing/corrupt sidecar; combined with the dead Gate 5 this means the anti-merge input is absent *by default*. Folded into VULN-SG7-NAV-001.
3. **issue_intake.py:34-42, 56-83, 183-193 (input: GitHub issue bodies — not in this partition's inventory)** — the `vulnfix-key` marker is a SHA-256 prefix over public, guessable fields (`location|primary_cwe|root_cause`), i.e. a bearer-less forgeable identifier used as the sole binding between a harvested issue and a results dir (in-place mode). Mitigated in practice by the harvest filter `gh issue list --label vulnhunt` (`parse_issues.md:76-78`): applying a label requires repo write access, which already exceeds anything the markers protect. Route to whichever partition owns the issue-harvesting input (likely SG-6) for confirmation; not emitted as a candidate under the stated threat model.
4. **check-idempotency.py:35-36** — the tracking-issue `vulnfix-report-id` check never fires in production: run-gates Gate 4 passes only `--kind pr|issue` (`run-gates.py:94-98`); `--kind tracking` appears only in tests (`tests/test_gate_scripts.py:187,193`). Dead branch / idempotency-marker coverage gap.
5. **pr-body-check.py** — Gate 1: **no production caller** (referenced only by its own docstring and `tests/test_pr_body_check.py`; absent from all prompts, `run-gates.py` routing, and SKILL.md). Dead code; its claim-less-body vacuous pass (`:113-125`) is therefore not production-reachable.
6. **worker-preamble-sync-lint.py:96-99** — returns 0 when the consumer file carries no SYNC markers ("no-op until markers are added"): a content-driven fail-open (stripping markers disables the drift check). No #39 input reaches this script; 2nd-order/repo-content concern only.

## Completeness check

All 24 in-scope scripts were read in full; every use of input #39 was traced to a sink or to termination, both Request Body and Resource ID gates were evaluated (no HTTP bodies exist; resource IDs select only operator-local files/refs in a single-principal trust model — no ownership dimension to violate), the absent-input table covers every validation-gating arg, and the authorization-helper audit ran. Dispositions: **1 CANDIDATE** (VULN-SG7-NAV-001), **12 SAFE** entries (grouped by script), **5 NO-MATCH**, **2 CROSS-CLASS** entries (one INJ correction note, one LOG dedup reference), **3 DESIGN-INTENT** entries, **6 aggregation observations**. No input in the partition inventory is left without a disposition.
