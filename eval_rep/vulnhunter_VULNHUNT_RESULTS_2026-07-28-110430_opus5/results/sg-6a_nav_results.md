# SG-6a — NAV class results (fix gate dispatch chain)

**Scope:** `vulnhunter-fix/scripts/{run-gates,check-scope,check-severity-mask,check-body-completeness,check-idempotency,anti-merge-check,validate-verification,check-committed-test-naming,validate_pr_body,pr-body-check,compute-completeness-tier,crypto-trust-chain-checkers,_skill_bootstrap}.py`
**Class group:** NAV — CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution.

**Threat-model note (from `_common.md`):** every entry point is a local CLI process; there is no network listener, so classic CSRF/IDOR/session sinks do not exist in this partition. The NAV-relevant *security decision points* here are the seven **delivery gates**: they are the only mechanical controls standing between LLM-authored artifacts (`result.json`, triage sidecar, PR/issue body — trust **M**, steerable by **AP-A** repo content via prompt injection) and a `gh pr create` / `gh issue create` executed **under the operator's GitHub identity**. Gate-strictness inputs that the *gated party itself* supplies are therefore evaluated as conditional-validation-bypass / security-signal-spoofing / parameter-pollution sinks, per `phase2_class_nav.md`.

**Reachability (Gate 1, applies to all findings below):** `prompts/verify.md:531-543` ("Step 8 — Mechanical delivery gates") invokes `scripts/run-gates.py` with `--result .work/<repo>/.vulnfix-manifests/group-NNN_result.json` and `--sidecar .work/<repo>/graph_context/VULN-NNN.json`, and `prompts/deliver.md:485,490` makes `pass: true` the precondition for the `gh` call. Production path, non-test. Confirmed by grep (`run-gates` → `references/remediation-rigor.md:127`, `references/committed-test-naming-rule.md:3`).

---

## Disposition summary

| # | Disposition |
|---|---|
| 65 | **CANDIDATE** ×3 — VULN-601 (`check-scope.py:42-59` via `run-gates.py:87-91`), VULN-603 (`run-gates.py:108-110,208-215`), VULN-604 (`run-gates.py:60-81`) |
| 69 | **CANDIDATE** ×3 — VULN-602 (`validate-verification.py:71-72`), VULN-605 (`validate-verification.py:99-107`), VULN-606 (`validate-verification.py:255-268`) |
| 72 | **SAFE** — see below |
| 73 | **CANDIDATE** ×1 — VULN-607 (`crypto-trust-chain-checkers.py:220-241` + `compute-completeness-tier.py:98-176`); **CROSS-CLASS** note for ReDoS review |
| 77 | **SAFE / DESIGN-INTENT** — see below |

---

## CANDIDATES

### [VULN-601] Gate 3 (scope) fully bypassable by argument injection through `result.files_modified`
- **Input**: #65 — `result["files_modified"]` (LLM-authored `group-NNN_result.json`), trust **M**
- **Class**: CWE-88 (argument injection) → **security-control bypass / parameter pollution (NAV)**; dual-report to INJ
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/run-gates.py:85-91` (builder) → `vulnhunter-fix/scripts/check-scope.py:42-59,64-69` (sink)
- **Gate 0 (intended behavior?)**: No. Gate 3 exists precisely to *deny* a branch that touched files the fix did not declare (`check-scope.py:5-6` "Zero exceptions"). A control that the gated party can disable is a defect in the control, not a feature. Gate 0 explicitly does not apply to conditionally-skipped security checks.
- **Gate 1 (reachable?)**: Yes — `run-gates.py:286-293` dispatches `gate3_scope` unconditionally; `gate3_scope` is in `REQUIRED_GATES` (`run-gates.py:211`). Invoked from `prompts/verify.md:531`.
- **Gate 2a (attacker-controlled?)**: Yes. `files_modified` is written by the worker LLM (`prompts/worker_agent_common.md:370,400`) whose context is the untrusted target repository (AP-A). `run-gates.py:267` `_load_json` performs **no schema validation** — and even the schema that runs later at Step 9 (`references/result-schema.json:137-141`) constrains items only to `{"type":"string","minLength":1}`, with no pattern excluding a leading `-`.
- **Gate 2b (sanitization?)**: **None.** `run-gates.py:88` splats the list directly after `--files-modified` with **no `--` end-of-options separator**. `check-scope.py:88` declares `--files-modified` as `nargs="*"`, so argparse stops consuming at the first token that looks like an option and parses it as one. `_looks_like_ref` (`check-scope.py:23-25`) is applied to `--branch` and `--base-ref` *values*, not to the injected option name, and a benign-looking ref passes it.
- **Gate 3 (new capability?)**: Yes, concretely. `files_modified = ["src/a.py", "--base-ref", "<same-branch-name>"]` makes `check-scope.py:57` run `git diff --name-only <branch>...<branch> --`, which returns **empty**; `diff_files - allowed` is empty, `check()` returns 0 (`check-scope.py:79`) and Gate 3 reports pass. Every other gate operates on the PR/issue body, not on the branch's file set, so the branch may now modify **any file in the target repo** — `.github/workflows/*.yml`, `setup.py`, CI config — and still reach `gh pr create` under the operator's identity. The AP-A baseline ("can publish repo content the operator chooses to scan") does not include emitting arbitrary file modifications in a PR under the operator's GitHub identity; per `_common.md` the absence of an auth layer does not pre-authorize this.
- **Entry Point**: EP-11 `scripts/run-gates.py` (Verify Step 8).
- **Data Flow**: untrusted repo content → worker LLM → `group-NNN_result.json:files_modified` → `run-gates.py:267` `_load_json` (no validation) → `run-gates.py:85` `ctx.result.get("files_modified")` → `run-gates.py:88` `[..., "--files-modified", *files]` → `subprocess.run` `run-gates.py:293` → `check-scope.py:90` `ap.parse_args` (option re-parse) → `check-scope.py:42` `base_ref` → `check-scope.py:57` `f"{base_ref}...{args.branch}"`.
- **Root Cause**: Untrusted list elements are interpolated into a subprocess argv with no `--` separator and no per-element rejection of option-like values; the receiving parser exposes `--base-ref`/`--test-file`, both of which weaken the check.
- **Exploitability**: Single-shot, deterministic, no race. `run-gates.py:232-235` explicitly asserts "Any user input is argparse-validated inside the gate scripts" — the comment is the bug: argparse *interprets* option-like values, it does not reject them.
- **Related (same input, fails closed — not separate findings)**: `test_file` starting with `-` (`run-gates.py:90`) and a non-integer `anti_merge` count (`run-gates.py:112-119`) both make argparse exit 2, which `run-gates.py:313` treats as a failure. Correct behaviour; recorded here so the trace is exhaustive.

### [VULN-602] Verification-table rows with a mismatched cell count are silently dropped — all per-row checks skipped
- **Input**: #69 — LLM-authored PR-body markdown table
- **Class**: CWE-1284 / conditional validation bypass (NAV) — validation fail-open
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:69-73`
- **Gate 0**: No — this is the enforcement path for REQ-GRA-011..014, not a feature.
- **Gate 1**: Yes — Gate 6, in `REQUIRED_GATES` (`run-gates.py:214`), dispatched at `run-gates.py:132-137`.
- **Gate 2a**: Yes — the PR body is written by the same LLM whose claims the table is supposed to substantiate (AP-A-steerable).
- **Gate 2b**: None. `if len(cells) == len(header_cells): rows.append(cells)` — a row with a different cell count is **discarded without an error**. It never reaches the citation check (`:255-268`) or the column-7 caller-coverage check (`:270-281`). If *every* data row is malformed, `rows` is empty, `errors` is empty, and `validate()` returns 0 (`:287`).
- **Gate 3**: Attacker gains delivery of a PR whose verification table displays unsubstantiated `yes` claims (GitHub renders extra trailing cells by truncating to the header width, so the row still looks normal to a human reviewer) while Gate 6 reports pass. New capability: fabricated verification evidence shipped under the operator's identity with the mechanical honesty gate green.
- **Data Flow**: repo content → LLM → `pr-body-VULN_NNN.md` → `run-gates.py:132` → `validate-verification.py:235` `read_text` → `:56` `_parse_table` → `:71-72` silent drop.
- **Root Cause**: Malformed input is skipped instead of being an error; the parser fails open.

### [VULN-603] Gate 5 (anti-merge) is silently disabled when the sidecar omits `anti_merge`, and is deliberately excluded from `REQUIRED_GATES`
- **Input**: #65 — `sidecar["anti_merge"]` (LLM/tool-authored `graph_context/VULN-NNN.json`)
- **Class**: CWE-306 / conditional validation bypass (NAV) — absent-input fail-open
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/run-gates.py:108-110` with `run-gates.py:208-215`
- **Gate 0**: Gate 0 does not apply — the "designed behaviour" is a security check being conditionally skipped.
- **Gate 1**: Yes — `gate5_anti_merge` is in `GATE_ROUTING` (`run-gates.py:180-183`).
- **Gate 2a**: Yes — the sidecar is a produced artifact in `.work/`; `run-gates.py:277` loads it **non-strict**, so a missing, unreadable, or JSON-corrupt sidecar yields `{}` (`_load_json:219-228`).
- **Gate 2b**: None. `if not anti_merge or "files_grouped" not in anti_merge: return []`. Zero invocations → `outcomes` gains no key for `gate5_anti_merge` → and because gate 5 is intentionally omitted from `REQUIRED_GATES` (`run-gates.py:203-215`), the routing-drift guard at `:300-311` does not fire. `all(...)` at `:313` passes vacuously over the missing gate.
- **Gate 3**: Deleting one key (or corrupting one JSON file) removes the only mechanical enforcement of REQ-GAT-006 grouping (`references/remediation-rigor.md:50`), allowing an over-merged cluster PR bundling many findings into one un-reviewable change to pass delivery. The same construction disables the gate whenever the sidecar path is simply not passed (`--sidecar` is optional, `run-gates.py:250`).
- **Root Cause**: "No grouping decision recorded" is treated as "no violation" rather than "cannot verify → deny", and the required-gate list encodes that as acceptable.

### [VULN-604] Gate 2 strictness is selected by the *self-attested* `completeness_tier` / `status` / `sweep_ran` fields instead of the deterministic classifier's output
- **Input**: #65 — `result["completeness_tier"]`, `result["status"]`, `result["sweep_ran"]`
- **Class**: CWE-290 security-signal spoofing / conditional validation bypass (NAV)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/run-gates.py:60-81` → `vulnhunter-fix/scripts/check-body-completeness.py:108-116`
- **Gate 0**: Does not apply (security check gated on a value the checked party supplies).
- **Gate 1**: Yes — Gate 2 is in `REQUIRED_GATES` (`run-gates.py:210`).
- **Gate 2a**: Yes — all three fields come from the LLM-authored result JSON, loaded with no schema validation at `run-gates.py:267`.
- **Gate 2b**: Partial only. `--tier` has `choices=("FULL","MITIGATION","WORKAROUND")` (`check-body-completeness.py:149`), so a *garbage* tier fails closed — but the **weakest legal value (`FULL`) is the default** applied when the field is absent (`run-gates.py:60`), and it is exactly the value that removes `## Residual Risk` from the required set (`check-body-completeness.py:111-112`). `--status` has **no `choices`** (`:150`); any value other than the literal `BREAKING_CHANGE` removes `## Breaking Change` (`:113-114`, `run-gates.py:69-70`). `sweep_ran` falsy removes `## Sweep Summary` (`:115-116`).
- **Gate 3**: A worker that produced a partial/mitigation-only fix, or a breaking interface change, self-declares `completeness_tier: "FULL"` / `status: "VERIFIED"` and the gate stops requiring the residual-risk and breaking-change disclosures — the PR ships under the operator's identity with the honesty sections legitimately absent and `pass: true`. Note that an *independent authority* for the tier exists and is not consulted here: `scripts/compute-completeness-tier.py` (`prompts/verify.md` Step 5) computes the tier deterministically; `run-gates.py:60` reads the model's field instead of that classifier's output. Absent-input analysis: omitting all three fields entirely yields the **weakest** required-section set (`FULL`/`VERIFIED`/`false`) — fail-open.
- **Root Cause**: The gate takes its strictness parameter from the artifact it is gating.

### [VULN-605] Citation existence check escapes the worktree — absolute and `../` paths satisfy the `file:line` substantiation requirement
- **Input**: #69 — `file` capture of `CITATION_RE` in the PR body
- **Class**: CWE-22 path traversal used as **evidence-validation bypass (NAV)**; dual-report to INJ
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:49` (regex) → `:99-107` `_check_citation_exists`
- **Gate 0**: No — the check exists to prove a citation resolves *inside the audited worktree*.
- **Gate 1**: Yes — reached from `:262-266` for every `yes` cell in columns 3-8.
- **Gate 2a**: Yes — PR body is LLM-authored.
- **Gate 2b**: None. `CITATION_RE = r"\(([^:()]+):(\d+)\)"` excludes only `:`, `(`, `)` — `/`, `..` and a leading `/` all pass. `p = worktree / file` (`:100`): `Path("/w") / "../../etc/hosts"` escapes the worktree, and `Path("/w") / "/etc/hosts"` is `/etc/hosts` (pathlib discards the left operand for an absolute right operand). No `resolve()`, no `is_relative_to(worktree)` containment check.
- **Gate 3**: Any `yes` cell can be substantiated with a citation to a file that does not exist in the branch at all (e.g. `(/etc/hosts:1)`), defeating REQ-GRA-012 — the gate's entire purpose is to make `yes` claims falsifiable. Secondary: a boolean existence + line-count oracle for arbitrary host paths, bounded by the operator's own privileges.
- **Root Cause**: No containment check between the citation path and `--worktree`.

### [VULN-606] Verdict column (col 9) is never validated against columns 3-8; `no`/`n/a` cells are accepted with no consequence
- **Input**: #69 — verification-table cells
- **Class**: CWE-1284 / missing enforcement of a documented mechanical rule (NAV — validation bypass)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:255-268` (loop is `range(2, 8)`) and `:283-287`
- **Gate 0**: No — `references/verification-table-rules.md:55-67` states "The Verdict cell is mechanically computed, never free-text" and gives the REQ-GRA-014 derivation table, including `no` in column 3 or 4 ⇒ `NEEDS_REWORK`.
- **Gate 1**: Yes — Gate 6, required.
- **Gate 2a**: Yes — LLM-authored.
- **Gate 2b**: None. `row[8]` (Verdict) is read by nothing. `_cell_kind` accepts `no`/`n/a` for columns 3-8 and adds no error, and `_check_column7` returns immediately for a non-`yes` column 7 (`:152-153`).
- **Gate 3**: A table declaring `no` for "Stated vector closed?" while asserting Verdict `FULL` passes Gate 6 with rc=0, so the documented `NEEDS_REWORK` routing never fires and the finding is delivered as fixed. Equally, writing `no` in column 7 skips the entire caller-coverage substantiation path that REQ-GRA-013/020 is built to enforce.
- **Root Cause**: The derivation rule is documented in references but never implemented in the validator; the validator only rejects *uncited yes*, not *inconsistent verdicts*.

### [VULN-607] Trust-chain and completeness-tier signals are spoofable by inert tokens in the fix diff
- **Input**: #73 — unified diff (`added` lines)
- **Class**: CWE-290 security-signal spoofing (NAV)
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:220-241,266-283,296-302,323-333`; `vulnhunter-fix/scripts/compute-completeness-tier.py:98-176`
- **Gate 0**: These are "mechanical checkers" by design, but their four booleans are a **trust classification** consumed as a gate: `references/remediation-rigor.md` / `prompts/verify.md` Step 5 — "any `false` in `crypto_trust_chain` forces MITIGATION (REQ-CWE-007)" — and `compute-completeness-tier.py:131-136` turns them into a tier. Per the NAV Gate 0 exemption for security-signal spoofing, not dismissed.
- **Gate 1**: Yes — `prompts/verify.md` Step 5 invokes `compute-completeness-tier.py`; `crypto-trust-chain-checkers.py` populates the sidecar.
- **Gate 2a**: Yes — the diff is produced by the worker LLM operating on AP-A-controlled repository content.
- **Gate 2b**: Comment stripping only (`_strip_line_comment:158-166`) — string literals are deliberately kept as "legitimate code evidence" (`:163`). So an unused string constant `"AES-256-GCM"` on an added line sets `algorithm_approved=True` (`:236-240`) without any crypto being used; a `KEY_SOURCE_APPROVED:` annotation placed ≤2 lines above any line containing the word `key` sets `key_source_approved=True` (`:244-263,280-282`); `https://` anywhere in an added line sets `transport_encrypted=True` (`:305-333`). In `compute-completeness-tier.py`, adding any `def foo(` line suppresses `workaround.rate_limit_upstream_of_sink` (`:103-105`), and adding a `raise` suppresses `workaround.log_or_header_without_reject` (`:114-116`) — both promote a WORKAROUND to a higher tier.
- **Gate 3**: A WORKAROUND-grade or crypto-incomplete fix is classified FULL/approved, so the REQ-CWE-007 MITIGATION forcing and the `## Residual Risk` requirement never fire — the PR asserts a stronger remediation than was performed. Bounded (`compute-completeness-tier.py:206` still requires all three FULL signals, and the classifier never *silently* selects FULL), hence Low.
- **Root Cause**: Substring/regex presence over diff text is used as a trust signal with no binding between the matched token and the code path being fixed.

---

## Non-candidate dispositions

- **#72 — PR/issue body markdown to `check-body-completeness.py:102`, `check-severity-mask.py:91`, `check-idempotency.py:26`, `validate_pr_body.py:107`, `pr-body-check.py:103` — SAFE (as NAV sinks).** Each reads the body from an operator-supplied `--body` path (never from body content) and only regex-scans it; there is no NAV sink (no identity header, no resource ID, no auth decision). All fail-open behaviour these files exhibit is inherent to their remit and already enumerated under VULN-604 (which body sections are *required* is the only body-derived security decision, and its input is #65, not #72). `check-body-completeness.py:42-72` masks fenced code before heading detection, so heading spoofing inside a fence is blocked; `:88` anchors the heading so prefix matches are rejected; `check-severity-mask.py:23-43,64-85` normalises zero-width/homoglyph obfuscation and requires true containment for safe phrases. `pr-body-check.py` skips a comparison when the body states no claim (`:113,119`) — that is fail-open, but the script is a repo-local dev tool: grep shows it is neither in `GATE_ROUTING` nor invoked by any prompt, so it is out of the delivery path (recorded, not reported).
- **#77 — `VULNFIX_SKILL_REEXEC` (`_skill_bootstrap.py:52,56`) — DESIGN-INTENT / SAFE.** The env var is a re-exec loop guard, not a security control. Setting it to `1` only skips the venv re-exec (`:49-57`), whose failure mode is `ModuleNotFoundError`, not a weakened check; nothing downstream makes a trust decision on it. The exec target `_VENV_PY` is derived from `__file__` (`:33-35`), not from any input — controlling it already requires write access to the installed skill tree, i.e. code execution the attacker would have anyway (Gate 3: no new capability). Per `_common.md`, env is AP-C = same privilege as running the binary.
- **`check-committed-test-naming.py` (Gate 7) — noted, not a NAV candidate.** Its `--base`/`--repo-root` come from the operator's CLI, not from LLM artifacts, so #65 does not reach it. Its unresolvable-base path degrades to a HEAD-only scan (`:88-111`) rather than failing closed, but it warns loudly and the inputs that could force that state are not attacker-controlled in this partition.
- **`anti-merge-check.py` — SAFE on its own.** Negative counts are rejected (`:52-60`) and `--strict` maps `allowed=false` to rc 1 (`:87-88`). The exploitable weakness is in the caller, reported as VULN-603.
- **`validate_pr_body.py` — SAFE.** `--expected-issues` is operator-supplied and integer-parsed (`:84-93`); the body-derived values are integers from `_CLOSE_KEYWORD_RE` (`:44-52`) compared as a set. No sink.

## CROSS-CLASS referrals

- **CROSS-CLASS (input #65, `vulnhunter-fix/scripts/run-gates.py:88,90,111-119` → `check-scope.py:57`, suspected class: INJ)** — argument injection into subprocess argv (CWE-88): unvalidated LLM-authored list elements splatted into argv with no `--` separator. Reported here as VULN-601 because the realised impact is a security-gate bypass; INJ should confirm the CWE-88 mechanism and check the other builders (`run-gates.py:71-81,111-119,132-137`) for the same pattern.
- **CROSS-CLASS (input #69, `vulnhunter-fix/scripts/validate-verification.py:49,100`, suspected class: INJ)** — path traversal (CWE-22) via the citation regex; reported here as VULN-605 for its validation-bypass effect.
- **CROSS-CLASS (input #72/#73, `check-severity-mask.py:64-85`, `compute-completeness-tier.py:103-128`, `crypto-trust-chain-checkers.py:180-217`, suspected class: LOG)** — regex complexity / ReDoS review on model-supplied markdown and diffs. `_matches_safe_phrase` is O(text × phrases) with a `find` loop per match; no catastrophic backtracking was identified in the compiled patterns, but DoS analysis is LOG's remit.

## Post-trace audit: authorization-helper (gate-coverage) parity

Structural absence check across the seven gate entries in `GATE_ROUTING` (`run-gates.py:162-192`) vs `REQUIRED_GATES` (`:208-215`): **`gate5_anti_merge` is the sole gate with no required-invocation guarantee**, and its builder can return `[]` from attacker-influenced state. Filed as VULN-603 (CWE-306), independently of VULN-601. No other handler in the module omits a control its siblings apply.
