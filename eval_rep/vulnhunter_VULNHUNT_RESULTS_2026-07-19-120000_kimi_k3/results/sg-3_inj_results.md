# SG-3 INJ Trace Results

Partition: SG-3 (vulnhunter-fix scripts). Class group: INJ.
Target root: /Users/schenksj/tmp/x/vulnhunter

## Summary

| Input | Disposition |
|---|---|
| #19 CLI argv | DESIGN-INTENT (operator trust; all subprocess uses are argv-list form with flag-shape guards) |
| #20 Findings/results JSON | 2 CANDIDATE (CWE-22 path joins), remainder SAFE |
| #21 collaborators.json / config.json | DESIGN-INTENT (operator-only, not reachable from semi-trusted data) |

---

## CANDIDATEs

#### [VULN-CAND-001] Unvalidated `vuln_id` from result JSON joined into triage-sidecar path
- **Input**: #20 (findings/results JSON — `*_result.json` `vuln_id` field)
- **Class**: CWE-22: Path Traversal
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/sweep-root-causes.py:146 (`path = triage_dir / f"{vuln_id}.json"`)
- **Gate 0 (intended behavior?)**: No — sibling consumer build_graph.py:67-70 regex-constrains the same value to `VULN-\d+` before using it as a filename; sweep-root-causes.py applies no such constraint. Inconsistent validation, not a designed feature.
- **Gate 1 (reachable?)**: Yes — sweep-root-causes.py is the Phase 3c sweep CLI (partition marker PRODUCTION), invoked per the fix pipeline after result artifacts exist.
- **Gate 2a (attacker-controlled?)**: Yes per partition threat model — `vuln_id` is listed as an attacker-influenceable field (LLM-produced from scanned attacker repos). `_load_results` (sweep-root-causes.py:121-134) reads any `*_result.json` with a VERIFIED* status and passes `finding.get("vuln_id", "")` unvalidated.
- **Gate 2b (sanitization?)**: None. `triage_dir / f"{vuln_id}.json"` — a `vuln_id` of `../../../../tmp/x` resolves outside `triage_dir` (`.json` suffix is force-appended; NUL raises and crashes, not exploitable).
- **Gate 3 (new capability?)**: Weak. Read-only: target must exist, parse as a JSON dict; only its `sink_symbol` field is consumed (pass-1 graph anchoring, sweep-root-causes.py:283-296). `sink_symbol` then flows to `grep_callers_of` where it is `re.escape`d and passed as an argv element (vulnhunter_fix/graph/fallback.py:119-129) — no regex/shell injection. The sidecar content is NOT copied into the sweep output rows (rows carry only repo-derived siblings/hits), so there is no demonstrated content-exfil channel; impact is a file-existence/shape oracle plus sweep-tier manipulation. Recorded as CANDIDATE per the tier-boundary rule (attacker data reaching an unconstrained filesystem path construction); Phase 2b may eliminate on Gate 3.
- **Entry Point**: `sweep-root-causes.py --triage-dir <dir> --results-dir <dir>`
- **Data Flow**: `*_result.json` `vuln_id` (#20) → `_load_results` (sweep-root-causes.py:127) → `sweep()` line 283 `_load_triage_sidecar(triage_dir, finding.get("vuln_id", ""))` → line 146 `triage_dir / f"{vuln_id}.json"` → `path.is_file()` / `read_text` (line 147-150).
- **Root Cause**: Missing shape validation on `vuln_id` before path construction, inconsistent with build_graph.py's `VULN_ID_RE` extraction.
- **Exploitability**: Requires an attacker-influenced `*_result.json` in the results dir and a target `.json` file on the operator machine; low practical impact.

#### [VULN-CAND-002] Unconstrained citation path from PR body joined to worktree for file read
- **Input**: #20-adjacent (PR body markdown — content derived from findings JSON / LLM pipeline)
- **Class**: CWE-22: Path Traversal
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/validate-verification.py:100 (`p = worktree / file`)
- **Gate 0 (intended behavior?)**: No — citations are meant to reference files inside the worktree; nothing rejects `../` or absolute paths (`Path` join drops the base when `file` is absolute).
- **Gate 1 (reachable?)**: Yes — run as Gate 6 by run-gates.py (run-gates.py:123-137) in the delivery pipeline (PRODUCTION).
- **Gate 2a (attacker-controlled?)**: Indirect — the PR body is pipeline-generated from findings data that is attacker-influenceable per the threat model. `CITATION_RE = r"\(([^:()]+):(\d+)\)"` (line 49) permits any non-paren, non-colon characters including `/`, `..`.
- **Gate 2b (sanitization?)**: None — no `resolve()` + `relative_to(worktree)` check before `is_file()`/`open()`.
- **Gate 3 (new capability?)**: Weak. `_check_citation_exists` returns only a boolean (file exists and has ≥ N lines); content is never read into output — the gate emits pass/fail diagnostics only. This is a file-existence/line-count oracle, not data exfiltration. Recorded for Phase 2b adjudication.
- **Entry Point**: `validate-verification.py <pr_body> --worktree <path>` (via run-gates.py Gate 6)
- **Data Flow**: PR body text → `_extract_citations` (validate-verification.py:95-96) → `_check_citation_exists(worktree, file, line)` (line 262-263) → line 100-105 `worktree / file` → `is_file()` / line count.
- **Root Cause**: Trust-boundary assumption that PR-body citations are always worktree-relative; no confinement check on the joined path.
- **Exploitability**: Requires a malicious or manipulated PR body passing through Gate 6; impact limited to an existence oracle influencing gate pass/fail.

---

## SAFE dispositions (input #20 — per consumer)

- **build_graph.py:145-175** — SAFE. `vuln_id` is regex-extracted (`VULN_ID_RE`, line 39/67-70) before use in the sidecar filename (line 173), so the write path `sidecar_dir / f"{vuln_id}.json"` is constrained to `VULN-<digits>.json`. `sink_symbol` / `location` / `files[0]` flow only into `GraphQuery.callers_of` / `blast_radius` (in-memory dict lookups) or `grep_callers_of`, which `re.escape`s the symbol and passes it as a fixed argv element to `grep` (fallback.py:119-129) — no shell, no regex injection.
- **sweep-root-causes.py (other fields)** — SAFE. `cwe`, `callers_routed_through_fix`, `files_modified`, `file_path`, `sink_symbol` are used in string/set comparisons and regex routing only; pass-2 patterns come from the repo-shipped `sweep-patterns.md` (operator trust), not from findings JSON.
- **cluster_score.py:157** — SAFE. clusters.json fields (`name`, `members`, `severity_breakdown`) feed arithmetic, comparisons, and stdout JSON only; generic-name guard rejects placeholder names. No file/subprocess/template sink.
- **parse_results.py** — SAFE. VULN IDs are regex-extracted (`VULN-\d+`) before use; `find_related_files`/`discover_all_vuln_files` use substring matching on directory entry names (no path construction from attacker data). Regex parsing only; JSON to stdout.
- **run-gates.py** — SAFE. `result.json` fields (`files_modified`, `test_file`, `completeness_tier`, `status`, `anti_merge` counts) are passed to gate scripts as discrete argv elements (no shell). Downstream argparse constrains `--tier`/`--sweep-ran` to choices and `--files-*` to `type=int`; flag-shaped values in `files_modified` fail closed (check-scope.py:30-38 errors on empty list). Values are otherwise used in set-membership comparisons only.
- **check-scope.py** — SAFE. `_looks_like_ref` (line 23-25) rejects ref values starting with `-`; the diff range is a single argv element followed by `--`; `files_modified`/`test_file` never leave set comparison.
- **worktree-reset.py** — SAFE for #20 (no JSON input); see #19 note below.
- **validate-*.py (validate-finding, validate-result, validate-triage, validate-fix-plan, validate_findings_draft, validate_pr_body, parse-tier-judgment, compute-completeness-tier, check-body-completeness, check-idempotency, check-severity-mask, anti-merge-check, pr-body-check)** — SAFE. Pure jsonschema/regex validation; attacker-influenced content is compared, counted, or reported — never interpolated into a path, command, query, template, or redirect. `pr-body-check.py` runs pytest with a fixed argv list; the body is only regex-scanned.
- **vulnhunter_fix/delivery.py** — SAFE. Branch names are built from an allowlisted CWE-descriptor map plus a sha256-hex prefix (`compute_masked_branch_name`, line 345-355); residual vectors flow only into markdown strings rendered by the pipeline (no HTML/template execution context in scope).
- **vulnhunter_fix/graph/{build,query,config,schema}.py** — SAFE. Graph construction over repo source files; all regex inputs from findings are `re.escape`d; subprocess (`grep`) invoked in argv-list form.
- **issue_intake.py** — SAFE (within file scope). `vulnhunt-results-dir` marker value is extracted and used only for homogeneity comparison (line 143-165); no path/subprocess sink inside the module. (Its downstream use in prompt-layer Bash is outside this partition's file scope.)

## DESIGN-INTENT dispositions

- **#19 (CLI argv across all scripts)** — DESIGN-INTENT. Operator/skill-supplied paths, refs, and branches. Where argv reaches subprocesses it is always argv-list form (no shell), and security-sensitive ref parameters are explicitly guarded (`worktree-reset.py:55-57` `_looks_like_sha_or_ref`, `check-scope.py:23-25` `_looks_like_ref`). `worktree-reset.py` additionally refuses non-linked-worktree targets (line 60-86). `_skill_bootstrap.py` re-exec passes `sys.argv` verbatim to a fixed bundled interpreter path — operator-controlled invocation by design.
- **#21 (collaborators.json / config.json)** — DESIGN-INTENT. Operator-authored config; consumed in clone_repo.sh:68-91 where `username`/`role` are passed as discrete argv elements to `gh api` (no shell interpolation; heredoc passes values via `sys.argv`). Not reachable from semi-trusted findings data per the partition threat model.

## CROSS-CLASS flags

- **#20 → stderr/stdout string interpolation** (e.g., sweep-root-causes.py:171 `errors.append(str(exc))` embedding `finding!r`; run-gates.py outcome printing; validate scripts echoing field values) — attacker-influenced strings reach terminal/log output without control-character stripping. Suspected class: **LOG** (CWE-117 log injection). Low impact in a local-CLI context; flagged for the LOG partition agent.

## Absent-input analysis

- `_skill_bootstrap.py` re-exec guard (`VULNFIX_SKILL_REEXEC`) and `check_backend_isolation` env-var checks are presence/absence-based but are not security checks over the assigned inputs; omitting #19/#20/#21 artifacts causes fail-closed errors (argparse `required=True`, `GateInputError` on missing `--result` in run-gates.py:266-271, `_load_results` returning `[]` on missing dir). No conditional-validation-bypass candidates.
