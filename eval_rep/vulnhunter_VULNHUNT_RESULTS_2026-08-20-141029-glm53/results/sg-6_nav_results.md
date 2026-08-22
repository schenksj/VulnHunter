# SG-6 NAV Trace Results — fix graph CLI + gate scripts

Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution).
Inputs traced: #44 (fix-skill CLI args + findings JSON, 2nd-order attacker-influenced), #49 (`GRAPHIFY_PARALLEL` env), #50 (cloud-LLM env var presence check, `CLOUD_LLM_ENV_VARS`).

Threat model context (from partition): no network listeners; all entry points are local CLIs driven by the skill LLM. Attacker = (a) local operator (full trust) or (b) 2nd-order scanned-repo author whose content flows through scan output → findings JSON (#44). The "security checks" in this partition are the tool's own delivery gates (run-gates.py, sweep) and the backend-isolation preflight — gate-integrity bypasses are in-model attacks.

## Disposition Summary

| Input | Disposition | Detail |
|---|---|---|
| #44 | CANDIDATE ×3 + CROSS-CLASS ×3 + SAFE (rest) | VULN-001/002/003 below; cross-class INJ ×2, LOG ×1 |
| #49 | NO-MATCH | Parallelism knob only; reaches no NAV sink |
| #50 | SAFE | Fail-closed presence check on operator-config env |

---

## CANDIDATES

#### [VULN-001] Gate 2 enforcement silently degrades to weakest section set when result.json omits `completeness_tier` / `status` / `sweep_ran`
- **Input**: #44 — `group-NNN_result.json` content (worker-authored, 2nd-order attacker-influenced via findings), consumed by run-gates.py
- **Class**: CWE-306 (Conditional Validation Bypass — fail-open defaults on absent security-relevant fields)
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/run-gates.py:60-62 (`_build_gate2_invocations`)
- **Gate 0**: Partially exempt. The code's own comment (run-gates.py:263-265) states a missing/corrupt result "MUST halt, not silently default to tier=FULL/status=VERIFIED — the weakest set" — the designers explicitly consider silent FULL/VERIFIED defaulting a bug. The strict `_load_json` fix covered file-absence/corruption, but a **present, valid-JSON, field-hollow** result (`{}`, or any object omitting the three fields) still takes the fail-open default path. Contrast: sibling gate check-scope.py:30-38 fails closed on empty `files_modified` and explicitly names "a fabricated result artifact" as the threat.
- **Gate 1**: Reachable. run-gates.py is the production delivery gate — invoked at prompts/verify.md:531 (Step 8) and required again at prompts/deliver.md:485 before any `gh` call. Multiple production call sites.
- **Gate 2a**: Attacker-controlled (2nd-order). result.json is written by the worker LLM whose inputs derive from findings JSON (partition row #44: "2nd-order influence from scanned-repo authors flows in via findings content"). Omitting three JSON keys is fully within that influence.
- **Gate 2b**: No sanitization in run-gates.py. The defaults are `or "FULL"` / `or "VERIFIED"` / falsy→`"false"` — absent fields map to the *weakest* enforcement: tier=FULL → "## Residual Risk" NOT required (check-body-completeness.py:111 `if args.tier != "FULL"`); status=VERIFIED → "## Breaking Change" NOT required (line 113); sweep_ran=false → "## Sweep Summary" NOT required (line 115). The only downstream defense is the prompt-contract sequencing of validate-result.py (verify.md Step 9 — result-schema.json `$defs.findingResult.required` includes `status` and `completeness_tier`), which is LLM-executed, runs *after* Step 8, and is not invoked by run-gates.py itself. Per CVB rules, "the downstream validates" is not a dismissal.
- **Gate 3**: New capability: a MITIGATION-tier fix ships with no Residual Risk section, a breaking change with no Breaking Change section, a swept run with no Sweep Summary — with `run-gates.py` reporting `pass: true` and the Step-8 checklist box ticked. The operator's mechanical backstop (the only non-LLM check) green-lights a body it was configured to reject. Absent this hole, the gate blocks delivery (rc 1).
- **Entry Point**: `python3 scripts/run-gates.py --result .work/<repo>/.vulnfix-manifests/group-NNN_result.json ...` (verify.md Step 8 / deliver.md pre-gh gate suite)
- **Data Flow**: worker writes result.json omitting fields → run-gates.py:267 `_load_json(strict=True)` passes (file exists, valid JSON) → run-gates.py:60 `ctx.result.get("completeness_tier") or "FULL"` → :61 `or "VERIFIED"` → :62 falsy→`"false"` → `_args_for` builds Gate 2 argv → check-body-completeness.py:108-116 `required` omits CONDITIONAL_RESIDUAL/CONDITIONAL_BREAKING/CONDITIONAL_SWEEP → gate passes.
- **Root Cause**: Fail-open defaults on security-relevant gate-configuration fields. The strict-load hardening addressed file-level absence but not field-level absence.
- **Exploitability**: Requires the worker/verify phase to emit a field-hollow result.json and the prompt-driven Step 9 validation to be skipped, reordered, or satisfied after the fact. Low practical difficulty for an LLM already under 2nd-order influence; the exploit is pure omission.

#### [VULN-002] Root-cause sweep silently produces a vacuous "yes (n/a)" when the triage sidecar is missing or `--triage-dir` is omitted
- **Input**: #44 — per-finding triage sidecar files under `--triage-dir` and the `--triage-dir` argument itself; plus `vuln_id`/`sink_symbol` from `*_result.json` (worker-authored, 2nd-order attacker-influenced)
- **Class**: CWE-306 (Conditional Validation Bypass — security check skipped when input absent, fails open)
- **Severity**: Medium
- **Location**: vulnhunter-fix/scripts/sweep-root-causes.py:137-153 (`_load_triage_sidecar` returns `{}` on any absence), :270-287 (fallback chain), :353-354 (`--triage-dir` optional)
- **Gate 0**: Not exempt from the CVB rule — this is a security check (sibling-defect sweep, REQ-SWP-001..009) conditionally skipped. The module's own docstring (lines 17-22) admits "pass-1 anchoring is only correct when the sidecar exists," and the codebase already treats the analogous absence (missing graph) as fail-closed: sweep exits 3 with `sweep_incomplete` at lines 360-368 ("12-seg review S4"). The sidecar-absence case gets the opposite, silent treatment.
- **Gate 1**: Reachable. Invoked at prompts/verify.md:511 (Step 6, "Run against every VERIFIED finding") and prompts/sweep.md:23. Column 8 of the verification table is fed directly by this script (references/verification-table-rules.md:53).
- **Gate 2a**: Attacker-controlled (2nd-order). Sidecars exist only if plan step 1 ran build_graph.py WITH `--findings`; `--triage-dir` is an optional flag chosen by the LLM; per-VULN sidecar files can be absent (e.g., a VULN id present in results but missing a sidecar). All of these are omissions the worker/verify LLM can be influenced to make.
- **Gate 2b**: No defense. Chain: `triage = {}` → `sink = finding.get("sink_symbol") or f"{file_path}:{cwe}"` — the placeholder "never matches" (docstring line 22) → `pass1_symbol` returns `[]` → `found = 0 + pass2_hits` → `_sweep_ok(0, 0)` returns `"yes (n/a)"` → row emitted with no warning, no non-zero exit, and `sweep_incomplete` false (only tracks `graph_ok`). No sanitize/fail-closed exists between absence and the vacuous verdict.
- **Gate 3**: New capability: the sibling sweep — the tool's mechanism for catching unfixed instances of the same root cause and forcing the FULL→MITIGATION downgrade (REQ-SWP-006) — reports "complete" without having anchored on anything. A PR with unmitigated sibling defects ships at FULL tier with a green "Sweep complete? yes (n/a)" cell. The operator cannot distinguish "no siblings exist" from "anchoring input was missing"; no other code path provides that signal.
- **Entry Point**: `python3 scripts/sweep-root-causes.py --repo-root ... --results-dir ... --graph ... --patterns ... [--triage-dir ...] --out ...` (verify.md Step 6)
- **Data Flow**: sidecar file absent at `<triage-dir>/VULN-NNN.json` (or `--triage-dir` omitted) → sweep-root-causes.py:283 `_load_triage_sidecar` → `{}` → :284-287 sink falls to placeholder → :296 `pass1_symbol(graph, sink, ...)` matches nothing → :302 `found` excludes all pass-1 siblings → :333 `_sweep_ok` → `"yes (n/a)"` → sweep_summary.json row → verification-table column 8 (delivery.py render / verification-table-rules.md).
- **Root Cause**: Asymmetric fail-closed: missing graph halts (exit 3), but missing anchoring sidecar silently degrades to a vacuous pass instead of marking `sweep_incomplete` or warning.
- **Exploitability**: Trivial — omit `--triage-dir` (optional) or ensure a sidecar file is missing; the script emits success either way. One request, no chain.

#### [VULN-003] Sidecar `sink_symbol` trust signal is anchored on the unvalidated findings `location` — decoy anchor spoofs the Gate 6 caller-coverage verdict
- **Input**: #44 — findings JSON `location`/`sink`/`files[0]` fields (2nd-order attacker-influenced: scan-report content derives from LLM analysis of the attacker's scanned repo)
- **Class**: CWE-290 (Security Signal Spoofing — the sidecar's `callers_of_sink`/`confidence` are trust signals consumed by the delivery gate, computed from an attacker-influenced anchor with no binding to the finding's actual sink)
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/build_graph.py:54-61 (`_sink_symbol_from_finding`) → sidecar write at :92-103; consumed at vulnhunter-fix/scripts/validate-verification.py:159 (`graph_callers = sidecar.get("callers_of_sink")`)
- **Gate 0**: NAV-specific exemption applies (security-signal spoofing is exempt from Gate 0 dismissal). Additionally the flow is not the designed purpose: nothing in the design intends the verification anchor to be attacker-steerable; the tool simply never cross-checks it.
- **Gate 1**: Reachable. build_graph.py is plan step 1 (prompts/plan.md:72); the sidecar is the same artifact Gate 6 reads via `--sidecars-dir` (verify.md:536) and sweep reads via `--triage-dir` (verify.md:516). Both consumers are production paths.
- **Gate 2a**: Attacker-controlled (2nd-order). The scanned-repo author influences the scan report (classic vector: repo content/comments steering LLM extraction), whose `location` field becomes `sink_symbol`. No step validates that the anchor corresponds to the finding's root cause or exploit test target.
- **Gate 2b**: No sanitization binding the anchor to anything verified. build_graph.py blindly trusts the location string; validate-triage.py checks only type (`string|null`); `_check_column7` verifies the worker's `callers_routed_through_fix` ⊇ `callers_of_sink` — i.e., coverage of *whatever symbol the anchor names*. A decoy anchor (a leaf helper instead of the real sink) makes the gate verify the wrong caller set. Note the contrast: `vuln_id` in the same function IS constrained (`VULN_ID_RE`, build_graph.py:67-70) — the location field is not.
- **Gate 3**: New capability: a green "All call sites covered? yes" for a fix that leaves the real sink's callers unpatched — a false VERIFIED delivery. Baseline without the manipulation: Gate 6 enumerates the real sink's callers and blocks delivery until covered. The attacker (repo author under remediation) gains a mechanically-gated PR that their still-vulnerable callers survive.
- **Entry Point**: plan.md step 1 `build_graph.py --findings <findings.json>` → verify.md Step 8 Gate 6.
- **Data Flow**: scanned-repo content → vulnhunt scan report (LLM) → findings.json `location` → build_graph.py:54-61 `sink_symbol` → GraphQuery.callers_of → sidecar `sink_symbol` + `callers_of_sink` (graph_context/VULN-NNN.json, :92-103) → validate-verification.py:159-231 `_check_column7` strict/token match against worker claims → PR "verified".
- **Root Cause**: A security-critical verification signal (`callers_of_sink`) is computed from an attacker-influenced identifier with no integrity binding to the finding's actual vulnerability (no cross-check against root_cause text, exploit test target, or the worker's fix diff).
- **Exploitability**: Chain required (prompt-inject the scan phase into reporting a decoy location), then the pipeline mechanically propagates the deception. Low practicality, high payoff for a malicious-repo scenario; flagged at Low pending Phase 2b.

---

## CROSS-CLASS (reached sinks outside NAV class group)

1. **#44 → vulnhunter-fix/scripts/validate-verification.py:99-107** (`_check_citation_exists`): `p = worktree / file` where `file` comes from PR-body citation cells (worker/2nd-order influenced). Absolute paths (`worktree / "/etc/hosts"` → `/etc/hosts`) and `../` traversal escape the worktree; the existence/line-count check then validates against out-of-repo files, defeating the citation gate. **Suspected class: INJ (path traversal, CWE-22).**
2. **#44 → vulnhunter-fix/scripts/sweep-root-causes.py:145-146** (`_load_triage_sidecar`): `triage_dir / f"{vuln_id}.json"` where `vuln_id` comes from `*_result.json` — result-schema.json constrains `vuln_id` only as `string minLength 1` (no pattern, unlike triage-schema's `^VULN-\d+$`), and sweep applies no validation. `../../`-style ids read arbitrary `*.json` outside the work dir; parsed content (e.g., `sink_symbol`) flows into the sweep output. **Suspected class: INJ (path traversal read, CWE-22).**
3. **#44 → validate-* stderr diagnostics**: jsonschema/ValidationError messages embed attacker-influenced payload values and are printed raw to stderr — validate-finding.py:52,60; validate-fix-plan.py:65; validate-result.py:58; validate-triage.py:49; validate_findings_draft.py:99-114 (e.g., `id={f['id']!r}`); validate-verification.py:268,286 (row cell values). Multi-line payload values could spoof gate diagnostics read by the skill LLM. **Suspected class: LOG (output/log injection).** (build_graph.py:177-181 `errors` output is json.dumps-escaped → no LOG issue there.)

## SAFE (inputs or flows with cited guards)

- **#44 path arguments (`--repo-root`, `--work-dir`, `--findings`, `--out`, `--branch`, `--repo-root` in run-gates/sweep)**: chosen by operator/skill LLM from prompt templates, not from findings content; the threat model excludes attacker control of local FS targets absent a vulnerability. Gate 0: writing where the operator points the CLI is the tool's function. No NAV sink.
- **#44 findings `id`/`vuln_id` in build_graph.py:66-70**: regex-constrained (`VULN_ID_RE.search`, matched group used) before becoming a filename at :173 — no traversal, no mass-assignment surface.
- **#44 findings `location` → grep (fallback.py:119-131)**: `re.escape(symbol_name)` before regex embedding; argv list, no shell. Sanitizer matches the sink context.
- **#44 findings content → stdout JSON (build_graph.py:128-134, 177-181; parse_results.py:374)**: emitted through `json.dumps` (control characters escaped) — no output-injection capability.
- **#44 → run-gates.py Gate 6 without `--sidecars-dir`/`--result`**: fails closed (validate-verification.py:156-157 errors on any 'yes' coverage cell with no sidecar; :211-217 strict match fails with empty `routed`). Correct fail-closed direction.
- **#44 → run-gates.py Gate 3 without `files_modified`**: check-scope.py:30-38 rejects empty list, explicitly citing "fabricated result artifact" — fails closed.
- **#44 → run-gates.py Gate 5 sidecar-absent no-op (run-gates.py:108-110)**: DESIGN-INTENT — documented and tested (tests/test_run_gates.py:118-121, "single-finding PRs") for the no-block case; gate5 deliberately excluded from REQUIRED_GATES (:208-215); the plan-time anti-merge check (plan.md step 6) is the enforcement point. Caveat noted: for a *grouped* PR, omitting the recorded `anti_merge` block skips only the delivery-time re-check of LLM-recorded counts — same trust level as the counts themselves. Not emitted as a candidate.
- **#44 → preflight.py git plumbing (rev-parse/remote/diff/worktree/init)**: argv lists; inputs from git's own output or hardcoded; local probe effects only. No attacker-controlled argv reaches a sink.
- **#50 (preflight.py:342-353 + config.py:64-70)**: SAFE — presence check on operator-config env vars fails CLOSED (var set → CHECKS_FAILED → exit 1 at preflight.py:416-419; and build.py:106-113 independently falls back to grep mode on violation). Absence genuinely implies the isolation property (no usable cloud credential). Empty-string values pass the truthiness check but cannot authenticate, so the guaranteed property (AST-only, no cloud exfiltration path) holds. Value is used only for truthiness — no value-driven decision. Observation only: the `CLOUD_LLM_ENV_VARS` tuple is duplicated in preflight.py:311-317 and config.py:24-30; the load-bearing enforcement (build.py) uses config.py's copy, so drift would weaken only the advisory preflight, not the enforcement.
- **#49 (build.py:35-56)**: NO-MATCH — `GRAPHIFY_PARALLEL` selects ProcessPoolExecutor vs sequential extraction (macOS sandbox workaround); parsed to a bool consumed only by `graphify.extract(parallel=...)`. Reaches no NAV sink; absence falls to a platform default that gates no security check.

## Absent-Input Analysis (CVB) — summary

Security-critical blocks gated on input presence, evaluated for fail-open/fail-closed:

| Gating input | When absent | Verdict |
|---|---|---|
| result.json file (run-gates.py:266-271) | strict load raises → exit 2 | fails closed (fixed, S5/B2) |
| result.json `completeness_tier`/`status`/`sweep_ran` fields | weakest Gate 2 section set | **fails open → VULN-001** |
| result.json `files_modified` | Gate 3 argv empty → check-scope rejects | fails closed |
| `--sidecars-dir` (Gate 6) | every 'yes' column-7 cell errors | fails closed |
| `--result` for Gate 6 | routed={} → strict/token match fails | fails closed |
| `--sidecar` / `anti_merge` block (Gate 5) | gate no-op | design intent (single-finding PRs); see SAFE above |
| `--triage-dir` / per-VULN sidecar file (sweep) | placeholder anchor, `found=0`, "yes (n/a)" | **fails open → VULN-002** |
| `--default-branch` (Gate 7) | auto-detect + warn | documented degradation, fails toward stricter HEAD-only scan |
| cloud-LLM env vars (#50) | isolation check passes | property genuinely holds (fails closed in the right direction) |
| `GRAPHIFY_PARALLEL` (#49) | platform default | gates no security check |

Environment-classification env-var exception (Gate 1 for CVB): not applicable — none of these conditions key off `ENV`/`NODE_ENV`-style stage classification.

## Post-Trace Audit — Authorization Helper Coverage / Missing Auth Assessment

- No authorization helpers exist anywhere in the file scope (no `Can*`/`require*`/`authorize*` symbols, no principals, no sessions, no network listeners). Uniform absence across all handlers — no sibling-contrast gap to flag (CWE-862 requires a helper that siblings invoke; none exists).
- Missing Auth Assessment (all-NONE auth fields): every entry point is a local CLI where the caller IS the subject (operator running remediation on their own checkout/work-dir) — self-service, not cross-principal. preflight.py is a literal health/status check (exempt per class file). No bearer-less cross-principal resource access exists (no principals). No CWE-306 from missing auth on local CLIs; the NAV severity floor (network-exposed management endpoint) does not apply — no network interface exists in scope.
- CSRF: N/A — no HTTP surface; state changes are local file/git operations driven by the operator's own CLI invocations.
- Confused deputy / outgoing credentials: in-scope outbound calls are `git`, `gh --version`, `claude --version`, `grep` subprocesses with argv lists and no attached credentials, service tokens, or identity headers. Nothing to spoof or deputize.
- Mass assignment / Request Body Gate: applied to the DTO-analog artifacts (findings JSON, result.json, triage sidecars). Field-by-field review: build_graph.py's sidecar mapper copies NO caller field verbatim (all fields computed: vuln_id regex-extracted, confidence/backend derived from graph build, callers/blast_radius from graph queries); the only caller-controlled field reaching the sidecar is `sink_symbol` (→ VULN-003). result.json's enforcement-configuring fields (`completeness_tier`, `status`, `sweep_ran`) are the role-restricted analog — their absence-based weakening is VULN-001; their presence-based values are self-reports cross-checked by gates (documented design). No additional CWE-915 field-injection candidates.

## Second-Order Store Boundaries (traced to consumers)

- `graph_context/VULN-NNN.json` sidecars (written by build_graph.py) → read by validate-verification.py Gate 6 (VULN-003) and sweep-root-causes.py (VULN-002). Exhausted in scope.
- findings.json (written by parse_results.py / parse_issues Step 5a) → read by build_graph.py (traced), prompts/plan|implement|verify (LLM phases, no code sinks), prompts/parse_issues.md:626 validate-finding.py (traced — schema validation only).
- `vulnfix_key` (parse_results.py:34-43, content hash of location|primary_cwe|root_cause) → consumers scripts/issue_intake.py (marker extraction from issue bodies) and scripts/setup_worktree.py (16-hex validation) — outside this partition's file scope; key is tool-computed (sha256 prefix), not directly attacker-authored; noted for the partition covering those scripts.
- `vuln_files`/`files` PoC/exploit-test paths (parse_results.py:129-173, filenames from scan output) → consumed only by LLM prompt phases (out of code scope); no code sink in this partition.
- sweep_summary.json → verification-table column 8 (references/verification-table-rules.md:53, delivery.py render) — value path covered by VULN-002.

## Notes for Phase 2b

- VULN-001/002/003 all target gate/orchestrator integrity under the partition's stated 2nd-order threat model (skill LLM driven by attacker-influenced findings). None requires network access or privileges beyond the normal pipeline run.
- The fail-closed pattern the codebase already uses elsewhere (check-scope.py:30-38, sweep exit 3 on missing graph, Gate 6 sidecar-less 'yes' rejection) is the obvious fix template for all three: fail closed on absent anchoring/config inputs rather than defaulting to the weakest mode.
