# SG-4 INJ Trace Agent Results

**Partition**: SG-4 (vulnhunter-fix)
**Class group**: INJ (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
**Codebase root**: /Users/schenksj/tmp/x/vulnhunter

---

## Disposition Summary

| # | Disposition | Class | Sink |
|---|---|---|---|
| 29 | CANDIDATE | CWE-22 Path Traversal | validate-verification.py:100 |
| 30 | NO-MATCH | — | — |
| 31 | NO-MATCH | — | — |
| 32 | SAFE | CWE-88 (eliminated Gate 3) | check-scope.py:55-58 |
| 33 | NO-MATCH | — | — |
| 34 | NO-MATCH | — | — |
| 35 | NO-MATCH | — | — |
| 36 | DESIGN-INTENT | — | clone_repo.sh:96,108 |
| 37 | DESIGN-INTENT | — | clone_repo.sh:44 |
| 38 | SAFE | — | setup_worktree.sh:107,109 |
| 40 | NO-MATCH | — | — |

---

## Input-by-Input Trace

### Input #29 — PR body cell text (`file`,`line`) → validate-verification.py:95
**Disposition: CANDIDATE (CWE-22 Path Traversal)**

- **Source**: PR-body verification-table cell; `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` at validate-verification.py:49. The `[^:()]` negation permits `/`, `..`, `\` — only `:`, `(`, `)` are excluded.
- **Sink**: `_check_citation_exists` at validate-verification.py:99-107: `p = worktree / file`; `p.is_file()`; `p.open()` then line-count. A crafted PR cell `(../../etc/passwd:1)` yields `p = worktree / "../../etc/passwd"` which pathlib resolves outside the worktree.
- **Gate 0 (intended behavior?)**: NOT intended. The validator's purpose is to confirm a cited source file exists *within the worktree*. Traversing out via `..` is not designed.
- **Gate 1 (reachable?)**: Production-reachable. `validate-verification.py` is invoked by `run-gates.py` Gate 6 (`_build_gate6_invocations`, run-gates.py:132) with `--worktree str(ctx.repo_root)`. run-gates.py is the production gate orchestrator.
- **Gate 2a (attacker-controlled?)**: Yes. PR body is authored by an external party (external-issue trust). The `file` value is extracted directly from the PR-body cell with no path validation.
- **Gate 2b (sanitization?)**: None. `CITATION_RE` only restricts the character class to exclude `:()` — it does NOT reject `/`, `..`, or absolute paths. No `resolve()` + prefix check. The pathlib `worktree / file` with a `..`-laden `file` escapes the worktree.
- **Gate 3 (new capability?)**: File-existence + line-count oracle for arbitrary paths on the process filesystem. `(../../etc/passwd:1)` confirms `/etc/passwd` exists and has ≥1 line; the boolean surfaces via the error message "citation ... does not resolve at worktree" (validate-verification.py:264). The attacker could not otherwise probe the CI/worker filesystem. New (limited) capability confirmed. No content exfiltration — only existence + line-count.
- **Severity**: Low — file-existence/line-count oracle only; no file content returned. Attacker is authenticated (PR author). Single request.
- **Entry Point**: run-gates.py Gate 6 → validate-verification.py (PR-body validation at delivery).
- **Data Flow**: PR body cell (external-issue) → `_parse_table` validate-verification.py:67-73 → `_extract_citations` :95-96 (`file` = `m.group(1)`, permits `/`/`..`) → `_check_citation_exists(worktree, file, line)` :99 → `p = worktree / file` :100 → `p.is_file()` :101 + `p.open()` :104 (arbitrary path outside worktree).
- **Root Cause**: `CITATION_RE`'s character class `[^:()]` does not reject path-separator or traversal sequences; the extracted `file` is joined to `worktree` without resolving and bounding to the worktree root.
- **Exploitability**: A PR author crafts a verification-table cell like `| yes (../../etc/passwd:1) |`. When run-gates.py runs Gate 6, the validator resolves the path outside the worktree. Practical for probing the CI worker filesystem; limited to boolean existence/line-count.

---

### Input #30 — PR body (`Closes #N`) → validate_pr_body.py:107
**Disposition: NO-MATCH**

The PR body is read via `read_text()` (validate_pr_body.py:107) and matched only by `_CLOSE_KEYWORD_RE = re.compile(r"\b(?:closes|fixes|resolves)\b[ \t]+#(\d+)")` (:44-47). The extracted values are issue *numbers* (ints) used in set comparison (`extract_closes` :50-52, `validate` :55-81). No INJ-class sink (no path, command, SQL, URL, HTML, or eval sink) is reached. The body text is consumed purely as a regex target.

---

### Input #31 — Issue body markers (`results_dir`) → issue_intake.py:82
**Disposition: NO-MATCH**

`results_dir` is captured by `_RE_RESULTS_DIR = re.compile(r"<!--\s*vulnhunt-results-dir:\s*([^\s<>]+)\s*-->")` (issue_intake.py:40-42). Traced forward through all consumers:
- `enforce_homogeneity` (issue_intake.py:143-165): string-compared for homogeneity only (set membership of `(owner, repo, results_dir)` tuples).
- `prompts/parse_issues.md:140-159`: written to `intake.json` as data; printed in `f"{owner}/{repo}::{results_dir}"` (stdout label, not a path op).
- `prompts/parse_issues.md:431-442`: used solely as a **cache key** (string) in `publish_repo_aliases.json` — `aliases.get(key) != url` comparison, no path join.
- The actual report filesystem path (`REPORT_PATH`) is derived from the `Full report:` URL in the issue body (parse_issues.md:349-412), NOT from the `results_dir` marker.

The `results_dir` marker never reaches a path-construction/file-operation sink. Phase 1 lead C-4 ("designed to be joined to a work root downstream") is **refuted** — the in-place flow derives report paths from the URL, and `results_dir` is an identifier/cache-key only. Contrast the hardened agent path (`agent/verify_extract.py`) which the lead cited; the vulnhunter-fix intake path does not join `results_dir` to a work root.

---

### Input #32 — findings.json/result.json/sidecar (`location`,`sink`,`files_modified`,`vuln_id`) → build_graph.py:145; run-gates.py:224; sweep-root-causes.py:127,150
**Disposition: SAFE (argument injection eliminated at Gate 3)**

Sub-flows:
1. **build_graph.py:145** (`findings_path.read_text()` → `finding.get("location")`/`"sink"` → `_sink_symbol_from_finding` :46-61 → `query.callers_of(sink_symbol)`): In `callers_of` (query.py:150-170), under grep backend the symbol is passed to `grep_callers_of` which `re.escape`s it before embedding in the grep regex (fallback.py:119). Under AST backend, the symbol is used for dict/node lookups only. No unsanitized INJ sink. NO-MATCH for this sub-flow.

2. **run-gates.py:88 / check-scope.py:55-58** (Phase 1 lead C-8): `result.files_modified` (external-report list) is spread via `*files` into check-scope.py's argv (`_build_gate3_invocations`, run-gates.py:85-88). An entry beginning with `--` is re-parsed as a flag by the child's argparse (CWE-88 argument injection). However:
   - The only subprocess in check-scope.py is `git diff --name-only` (check-scope.py:55-58), an **argv list (no shell)**, **read-only** operation.
   - `_looks_like_ref` (check-scope.py:23-25) validates `args.branch` and `base_ref` (rejects `-` prefix) once argparse assigns them.
   - `files_modified` values themselves only reach `allowed = set(args.files_modified or ())` (check-scope.py:65) for set-difference comparison — they do NOT reach the git subprocess.
   - **Gate 3**: The attacker already controls `files_modified` (the scope *allowlist*). Whatever `git diff` returns, the attacker can set `files_modified` to match it, making the scope gate pass regardless. Argument injection grants no outcome the attacker couldn't already achieve by populating the allowlist. No new capability.
   - Eliminated at Gate 3.

3. **sweep-root-causes.py:127,150** (`_load_results` reads `*_result.json`; `finding.get("files_modified")` → set comparison :290; `finding.get("callers_routed_through_fix")` → set comparison; `sink_symbol` from triage sidecar → `pass1_symbol` → `grep_callers_of` with `re.escape`): No unsanitized INJ sink. NO-MATCH for this sub-flow.

---

### Input #33 — Fix diff (target repo code) → crypto-trust-chain-checkers.py:91; compute-completeness-tier.py:59; check-scope.py:57
**Disposition: NO-MATCH**

The fix diff content (external-repo) is read as text by `_read_diff` (crypto-trust-chain-checkers.py:117-120; compute-completeness-tier.py:56-59) and matched against **fixed, trusted regex patterns** loaded from reference YAML files (`ALGO_YAML`, `KEY_YAML`) / hardcoded pattern constants (`ROTATION_PATTERNS`, `TRANSPORT_APPROVED`, `HAND_WAVE_PATTERNS`). The diff is the *data* being scanned, never a regex source — no ReDoS from attacker-controlled regex. No path/command/SQL/eval sink is reached by diff content. check-scope.py:57 runs `git diff` (subprocess) using operator-supplied `base_ref`/`branch` (validated by `_looks_like_ref`), not the fix-diff content. No INJ-class sink reached by input #33.

---

### Input #34 — `--patterns` regex file → sweep-root-causes.py:82
**Disposition: NO-MATCH**

`_load_patterns` (sweep-root-causes.py:73-109) reads regex strings from the `--patterns` file (local trust). These are run via `re.finditer(pat, text)` (sweep-root-causes.py:254) over scanned-repo text (external-repo). ReDoS (CWE-1333) requires an **attacker-controlled regex**; here the regex is operator-local (trust = local) and the attacker controls the *text*, not the pattern. An attacker who controls only the scanned text cannot inject a catastrophic regex. The per-file byte cap (`MAX_SWEEP_FILE_BYTES = 1_000_000`, :215) and `re.error` swallow (:257) further bound impact. CWE-1333 (ReDoS) is not in the INJ class group (SQL/command/path/SSRF/XSS/redirect/XXE/LDAP/API-query/eval/upload). No INJ-class sink reached.

---

### Input #35 — Graph cache `graph.json` (`GraphDocument`) → build.py:89; query.py:35
**Disposition: NO-MATCH**

`graph.json` is an internal artifact written by `build_or_load`/`build_graph` from external-repo source files (parsed by graphify AST or grep fallback). Traced forward: `GraphDocument.from_dict` (query.py:33-36) → `GraphQuery` primitives operate on nodes/edges via dict lookups and graph traversal (query.py:39-268). When `backend=="grep"`, `callers_of` delegates to `grep_callers_of(self._source_root, symbol.split(":")[-1])` (query.py:159) where the symbol is `re.escape`'d before embedding in the grep regex (fallback.py:119) and the grep subprocess uses an argv list (no shell). Graph node fields (`file`, `name`, `qualified_name`) are used only as dict keys and string-comparison values. No INJ-class sink is reached unsanitized by graph-cache data.

---

### Input #36 — Shell `REPO_URL` positional → clone_repo.sh:8; check_repo_access.sh:8
**Disposition: DESIGN-INTENT**

`REPO_URL` → `OWNER_REPO` via sed (clone_repo.sh:27) → `git clone --depth 1 "https://github.com/${OWNER_REPO}.git"` (clone_repo.sh:96,108) and `gh api "repos/${OWNER_REPO}"` (check_repo_access.sh). Cloning a caller-supplied repo URL is the **entire designed purpose** of clone_repo.sh / check_repo_access.sh (Gate 0: "If I removed this input, would the application lose an intentional feature?" — yes). `${OWNER_REPO}` is a variable expansion within double quotes (not re-evaluated for command substitution), so no shell injection. The operator/external caller supplying the repo URL is by design. No INJ vulnerability.

---

### Input #37 — Shell `--fork-org`/`--fork-prefix` → clone_repo.sh:20-21
**Disposition: DESIGN-INTENT**

Phase 1 lead C-9: `FORK_TARGET="--org $FORK_ORG"` (clone_repo.sh:40) is expanded unquoted as `$FORK_TARGET` on `gh repo fork` (clone_repo.sh:44), so a `FORK_ORG` starting with `--` injects extra flags (CWE-88 argument injection). However:
- **Gate 2a**: Trust = local (operator supplies `--fork-org`).
- **Gate 3**: The operator running clone_repo.sh already fully controls the `gh repo fork` invocation — they could run `gh repo fork` directly with any flags. Flag injection from the operator's own argument value into a command the operator themselves invoked grants no new capability. Self-injection with no privilege boundary crossed.
- **Gate 0**: Forking to a caller-supplied org is the designed purpose of `--fork-org`.

Recorded as DESIGN-INTENT; the unquoted `$FORK_TARGET` is a hardening smell (pass `--org` and `$FORK_ORG` as separate quoted argv elements) but not an exploitable vulnerability under the local trust model.

---

### Input #38 — Shell `KEY`/`SLUG`/`BASE_BRANCH` → setup_worktree.sh:26-28
**Disposition: SAFE**

- `KEY`: validated by `[[ "$KEY" =~ ^[0-9a-f]{16}$ ]]` (setup_worktree.sh:32-35) — strong type constraint. Flows into `WT_PATH` (quoted throughout). No traversal possible.
- `SLUG`: sanitized via `tr`/`sed` to `[a-z0-9-]` only (setup_worktree.sh:46), with empty-result rejection (:47-50). Flows into `BRANCH` (quoted). No injection possible.
- `BASE_BRANCH`: used in `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` and `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` (setup_worktree.sh:107,109) — all **quoted** (no shell interpretation), argv passed to git directly. Trust = local. Gate 0: worktree setup at a base branch is the designed purpose. No unsanitized INJ sink reached.

---

### Input #40 — Repo tree walked by graph build (`root.rglob`) → config.py:118
**Disposition: NO-MATCH**

`safe_walk_files` (config.py:96-133) walks `root.rglob("*")` over the external-repo file tree. File contents are consumed by:
- graphify AST extraction (build.py:127-160) — parsed by the library, not interpolated into any sink.
- grep fallback `build_fallback_graph` (fallback.py:38-84) — file text matched against **fixed** `CALL_PATTERN_LANG` regex patterns (fallback.py:25-31); results are node metadata (symbol names, line numbers).
- `grep_callers_of` (fallback.py:111-151) — runs grep with `re.escape`'d symbol patterns (fallback.py:119) over the repo; argv list, no shell.

File paths become graph node `file` fields (string data). No INJ-class sink (SQL, command, path traversal, SSRF, XSS, eval) is reached by repo-tree data. The `excluded_dir_parts` guard (config.py:51-53, 129) skips vendored dirs.

---

## Absent-Input Analysis (CVB check)

Checked each input that gates a security-critical block for fail-open behavior when omitted:

- **#29 (PR-body cell)**: The citation check only runs for `yes` cells (`_cell_kind` == "yes", validate-verification.py:257). An absent/empty cell is "unknown" → error appended (:268). Fails closed. No CVB.
- **#32 (result.json)**: run-gates.py loads `--result` in strict mode (`_load_json(..., strict=True)`, run-gates.py:267); a missing/corrupt result raises `GateInputError` and halts (rc=2, :268-271). Fails closed. No CVB.
- **#31 (issue markers)**: `extract_markers` raises `MarkerExtractionError` if any of the three markers is missing (issue_intake.py:68-77). Fails closed. No CVB.

No Conditional Validation Bypass findings in this partition.

---

## Notes

- Phase 1 lead C-3 → **confirmed** (input #29, CWE-22, Low).
- Phase 1 lead C-4 → **refuted** (input #31; `results_dir` is a cache key, not joined to a path; report path derived from URL).
- Phase 1 lead C-8 → **eliminated at Gate 3** (input #32; read-only git diff sink + attacker already controls the allowlist).
- Phase 1 lead C-9 → **DESIGN-INTENT** (input #37; local trust, self-injection, no new capability).
- Phase 1 lead C-10 → out of INJ scope for the refspec/`..` logic (check-scope.py `_looks_like_ref` + worktree-reset.py `_unsafe_worktree_reason`); the git refspec flows (input #38 BASE_BRANCH) are quoted/argv-list with no shell — SAFE.
- Phase 1 lead C-11 → **NO-MATCH** (input #34; CWE-1333 ReDoS not in INJ class group; regex is local-trust, attacker controls text not pattern).
