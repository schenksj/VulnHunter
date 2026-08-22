# Partition SG-3 (fix-scripts) — Trace Agent Data

**Entry point**: `vulnhunter-fix/scripts/*.py` invoked via `main(sys.argv)` (argparse + `sys.argv`); also driven by CI gates / fix skill. PRODUCTION (no env gate).

**App-specific files (scope)**:
- `vulnhunter-fix/scripts/*.py` — ~30 CLI gate/validation/lint scripts:
  - `preflight.py` (subprocess `git`/`gh`/`claude --version` at :71,90,105,154,189,198,227,231,245)
  - `run-gates.py` (`GATE_ROUTING` strategy table :162-192; `_run([sys.executable, script, *argv_tail])` :293; second-order argv from JSON `result`/`sidecar` dicts)
  - `build_graph.py` (:107 argparse; `sidecar_dir / f"{sidecar['vuln_id']}.json"` :173; `VULN-\d+` regex :67)
  - `parse_results.py` (:369 argparse, :373 reads scan-result JSON)
  - `sweep-root-causes.py` (`CWE_CLASS_ROUTING` :34-44; `triage_dir / f"{vuln_id}.json"` :146; `json.loads` :116,127,150)
  - `validate-*.py` (jsonschema against vendored schemas); `validate-verification.py:100,104` — `file` from PR body via `CITATION_RE=([^:()]+):(\d+)` :49 → `p=worktree/file` → `p.open("r")`
  - `cluster_score.py` (:149, `json.loads` :157)
  - `worktree-reset.py:143`
  - `check-committed-test-naming.py` — `--base` to `git rev-parse --verify --quiet <cand>` :80 and `git diff <ref>...HEAD` :117 (**no** flag-injection guard; contrast `check-scope.py:23-25` `_looks_like_ref`)
  - `check-severity-mask.py:61` — `CRITICAL_RE = re.compile(r"\bcritical\w*")` (severity classification from finding content, second-order)
  - `pr-body-check.py:139`; `compute-completeness-tier.py:228`; `parse-tier-judgment.py:87`; `crypto-trust-chain-checkers.py:352`
  - `worker-preamble-sync-lint.py:102` — `source_name` from SYNC-marker regex in markdown → `REPO_ROOT/"prompts"/source_name` → `read_text`
- `vulnhunter-fix/vulnhunter_fix/` — `delivery.py` (`_CWE_DESCRIPTOR_MAP:286-314`; `compute_masked_branch_name:355` → `f"fix/code-quality-{descriptor}-{key_prefix}"`), `graph/{build.py:_RELATION_MAP:183-191, config.py, fallback.py:25-31 CALL_PATTERN_LANG + :127-130 `grep -E pattern root` with `re.escape`, query.py:35 json.loads, schema.py}`, `delivery.py`

**Shared infrastructure nodes used**: jsonschema validators (finding/manifest/verdict validation).

## Assigned inputs

| # | Source | Location | Variable | Entry | Trust |
|---|---|---|---|---|---|
| 27 | CLI args | many scripts (see above) | argparse `Namespace` (paths, branch, base_ref, findings paths) | each script `main(sys.argv)` | local |
| 28 | config file | `vulnhunter-fix/config.json` (`collaborators.json`); read by `clone_repo.sh:61` + scripts | collaborator list | fix flow | config |
| 29 | second-order: scan-result/finding JSON | `parse_results.py:373`; `sweep-root-causes.py:116`; `validate_findings_draft.py`; `build_graph.py` | file contents | validators | second-order |

## Phase-1 sink hints (candidates to evaluate; verify in source)

- **`validate-verification.py:100,104`** — **path traversal via PR-body citation**: `file` extracted from PR body via `CITATION_RE=([^:()]+):(\d+)` (:49) → `p = worktree / file` → `p.open("r")`. **Second-order attacker input (PR body) reaches a file-open sink.** CWE-22 candidate — verify the regex anchors/contains-checks against `../` and absolute paths.
- **`check-committed-test-naming.py:80,117`** — `--base` (operator-supplied) to `git rev-parse --verify --quiet <cand>` and `git diff <ref>...HEAD` with **no** flag-injection guard (contrast `check-scope.py:23-25` `_looks_like_ref`). argv is a list (no shell), but a `--`-prefixed value may be honored as a git flag. CWE-88 candidate (latent; operator trust).
- `run-gates.py:293` — `_run([sys.executable, script, *argv_tail])` — second-order argv built from JSON-loaded `result`/`sidecar` fields (`files_modified`, `test_file`, `completeness_tier`, `status`). Indirect dispatch + second-order argv. Verify fields don't reach a flag position or that scripts reject option-like values.
- `sweep-root-causes.py:146` — `triage_dir / f"{vuln_id}.json"` where `vuln_id` from finding JSON (constrained `VULN-\d+` upstream). Verify constraint holds.
- `build_graph.py:173` — `sidecar_dir / f"{sidecar['vuln_id']}.json"` (constrained `VULN-\d+` :67).
- `worker-preamble-sync-lint.py:102` — `source_name` from SYNC-marker regex in markdown → path read. Trusted repo file; low risk.
- `json.loads` second-order: `cluster_score.py:157`, `sweep-root-causes.py:116,127,150`, `vulnhunter_fix/graph/query.py:35`, `build.py:89`, validators.
- `check-severity-mask.py:61` — unanchored word-boundary severity regex on attacker-crafted finding content; verify whether it gates a security-relevant tier.

## Threat model (from Phase 1 Step 2)

- App-layer auth / caller identity binding / per-resource authorization: all `NONE` (local CLI tools operating on operator-supplied paths/branches).
- **Attacker profile**: operator invoking the scripts locally OR CI running gates on a PR (PR body / scan-result JSON is attacker-influenced in the CI case).
- **Attacker controls**: scan-result/finding JSON (#29), and in the CI case the PR body (which feeds `validate-verification.py` and `check-committed-test-naming.py --base`).
- **Attacker does NOT control**: the script argv flags directly (operator), `config.json` collaborators.

## Phase-1 prioritization note (3rd priority)
Top SG-3 candidates: (a) `validate-verification.py:100` path traversal via PR-body citation, (b) `check-committed-test-naming.py --base` flag-injection, (c) `run-gates.py` second-order argv dispatch, (d) `json.loads` on scan-result/LLM files.
