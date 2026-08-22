# SG-3 INJ Trace Results

**Agent**: INJ trace agent for partition SG-3 (fix-scripts)
**Class group**: SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload

---

## Input #27 — CLI args (argparse Namespace: paths, branch, base_ref, findings paths)

### #27a — check-committed-test-naming.py:80,117 — `--base` to `git rev-parse` / `git diff`
- **Disposition**: SAFE
- **Reason**: `--base` is operator-supplied (argparse `--base` flag). Threat model explicitly states "Attacker does NOT control: the script argv flags directly (operator)." The `_git()` helper at :55 uses `subprocess.run(["git", "-C", repo_root, *args], ...)` — argv is a list, no shell interpretation (`shell=False`). While there is no `_looks_like_ref` guard (contrast `check-scope.py:23-25`), the input is not attacker-controlled (Gate 2a fails). Latent CWE-88 if trust model changes, but not exploitable under current threat model.
- **Gate 2a**: Operator-controlled, not attacker-controlled.

### #27b — preflight.py subprocess calls (:71,90,105,154,189,198,227,231,245)
- **Disposition**: SAFE
- **Reason**: All subprocess calls use hardcoded commands (`["git", "--version"]`, `["gh", "--version"]`, `["claude", "--version"]`, `["git", "rev-parse", "--show-toplevel"]`, etc.). No user input reaches any command argument. `probe_dir` at :154 comes from `tempfile.mkdtemp()` (server-generated). `top` at :189 comes from `git rev-parse` output (git-generated). No INJ-class sink reached.

### #27c — worktree-reset.py:107 — `--branch-baseline` to `git reset --hard`
- **Disposition**: SAFE
- **Reason**: `--branch-baseline` is operator-supplied. Validated by `_looks_like_sha_or_ref()` at :55 (rejects values starting with `-`). The git command at :107 uses `["git", "-C", cwd, "reset", "--hard", args.branch_baseline, "--"]` — argv list (no shell) AND `--` separator ends option parsing. `--worktree` validated by `_unsafe_worktree_reason()` which ensures it's a linked worktree root. `--vuln-id` and `--reason` only stored in log JSON entry, never reach a sink.

### #27d — clone_repo.sh — `REPO_URL`, `FORK_ORG`, `FORK_PREFIX` from CLI args
- **Disposition**: DESIGN-INTENT
- **Reason**: clone_repo.sh is a clone/fork tool designed to use operator-supplied repo URLs and fork parameters. `REPO_URL` is parsed via `sed` to extract `OWNER_REPO`, then used in `gh repo fork` and `git clone` with proper quoting. `$FORK_TARGET` at :44 is unquoted (word-splitting), but it's operator-supplied. The tool's purpose is to clone whatever repo the operator points it at — Gate 0: intentional feature.

### #27e — parse_results.py:373 — `sys.argv[1]` to file read
- **Disposition**: SAFE
- **Reason**: `sys.argv[1]` is an operator-supplied results directory path. Content is parsed with regex (`parse_summary_table`, `parse_finding_detail`). Parsed data goes to JSON output. No INJ-class sink (SQL, command, file-write, URL, HTML) reached — only file-read of an operator-specified path.

### #27f — All other scripts' CLI args (validate-*.py, cluster_score.py, etc.)
- **Disposition**: SAFE
- **Reason**: All CLI args are operator-supplied. `validate_findings_draft.py` validates `id` with `^VULN-\d{3}$` and `primary_cwe` with `^CWE-\d+$` (anchored regexes). `cluster_score.py` reads a JSON file path and parses/scoring — no injection sinks. No INJ-class sink reached from any CLI arg input.

---

## Input #28 — config file (collaborators.json)

### #28a — clone_repo.sh:68-91 — collaborators from config.json used in `gh api` call
- **Disposition**: SAFE
- **Reason**: Collaborator `username` and `role` from `collaborators.json` are used in `subprocess.run(["gh", "api", f"repos/{fork_full}/collaborators/{user}", "-X", "PUT", "-f", f"permission={role}"], ...)` at :80-88. This is argv-list (no shell). Threat model states "Attacker does NOT control: config.json collaborators" — config trust, not attacker-controlled (Gate 2a). The heredoc at :68-91 explicitly passes values via `sys.argv` to avoid shell expansion into Python source.

---

## Input #29 — second-order: scan-result/finding JSON (and PR body in CI)

### #29a — validate-verification.py:100,104 — path traversal via PR-body citation

#### [VULN-001] Path traversal via unsanitized citation filename in verification-table validator
- **Input**: #29 (second-order: PR body citation — attacker-controlled in CI)
- **Class**: CWE-22: Path Traversal
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:100` (`p = worktree / file`) and `:104` (`p.open("r")`)
- **Gate 0 (intended behavior?)**: NOT design-intent. The validator is designed to verify that cited `file:line` references resolve within the worktree. Traversing outside the worktree via `../` is not the intended function — it's a missing sanitization bug.
- **Gate 1 (reachable?)**: Production-reachable. `validate-verification.py` is Gate 6 in `run-gates.py` GATE_ROUTING (:184-187), invoked at :293 via `_run([sys.executable, str(script), *argv_tail])`. Also referenced from `prompts/verify.md`. No env gate.
- **Gate 2a (attacker-controlled?)**: In CI, the PR body is attacker-controlled (PR author writes the body). The citation `file` is extracted from PR body cells via `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` at :49. The regex captures any string not containing `:`, `(`, `)` — including `../` sequences and absolute paths. Confirmed via test: `(../../etc/passwd:1)` captures `file='../../etc/passwd'`, resolves to `/etc/passwd` outside worktree. Also `(/etc/passwd:1)` captures absolute path `/etc/passwd`.
- **Gate 2b (sanitization?)**: No effective sanitization. The regex `[^:()]+` does NOT block `..`, `/`, or leading `/`. `Path(worktree) / file` in Python does NOT prevent `..` traversal — `Path("/tmp/worktree") / "../../etc/passwd"` resolves to `/etc/passwd`. No allowlist, no `resolve()` + prefix check, no `..` stripping.
- **Gate 3 (new capability?)**: Attacker gains a file-existence + line-count oracle for any file readable by the CI process. The `_check_citation_exists()` function opens the file and checks `line <= sum(1 for _ in fh)` — content is NOT returned, only a boolean. The gate's pass/fail (visible in CI output) reveals whether the file exists and has sufficient lines. Additionally, the attacker can bypass the citation-verification gate by citing a file that exists outside the worktree (e.g., `../../README.md:1`), making the gate think the citation is valid when it doesn't point to the fix's code. Impact is limited: information disclosure (file existence/line-count) + gate integrity bypass. No content exfiltration.
- **Entry Point**: CI gate flow — `run-gates.py` Gate 6 → `validate-verification.py` with `--worktree <repo_root>` and PR body file path.
- **Data Flow**: PR body (attacker-controlled) → `validate()` :235 `text = pr_body.read_text()` → `_parse_table()` :240 → row cells → `_extract_citations(row[idx])` :262 → `CITATION_RE.finditer(cell)` :96 captures `file` group → `_check_citation_exists(worktree, file, line)` :263 → `p = worktree / file` :100 (PATH TRAVERSAL) → `p.open("r")` :104 (FILE READ).
- **Root Cause**: The `CITATION_RE` regex `([^:()]+)` allows `../` and absolute paths, and the path join `worktree / file` has no traversal guard (no `resolve()` + prefix check, no `..` rejection).
- **Exploitability**: Low. Requires CI context where PR body is attacker-controlled. The attacker can probe file existence/line-count but cannot exfiltrate content. The gate bypass lets a PR pass verification with citations pointing outside the worktree, undermining the tool's integrity but not directly compromising other users' data.

---

### #29b — sweep-root-causes.py:146 — path traversal via unvalidated `vuln_id` in finding JSON

#### [VULN-002] Path traversal via unvalidated vuln_id in triage sidecar loading
- **Input**: #29 (second-order: finding JSON `vuln_id` field — attacker-controlled in CI)
- **Class**: CWE-22: Path Traversal
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/sweep-root-causes.py:146` (`path = triage_dir / f"{vuln_id}.json"`) and `:150` (`path.read_text()`)
- **Gate 0 (intended behavior?)**: NOT design-intent. The function loads a triage sidecar by `vuln_id`. Traversing outside `triage_dir` via `../` in `vuln_id` is not the intended function.
- **Gate 1 (reachable?)**: Production-reachable. `sweep-root-causes.py` is the Phase 3c sweep script, invoked from `prompts/sweep.md` and `prompts/verify.md`. No env gate.
- **Gate 2a (attacker-controlled?)**: The `vuln_id` comes from `finding.get("vuln_id", "")` at :283. The finding comes from `_load_results(results_dir)` at :121-134, which reads `*_result.json` files. In CI, the scan-result/finding JSON is attacker-controlled (input #29). The `vuln_id` field is NOT validated with a regex in sweep-root-causes.py (contrast `build_graph.py:67` which validates with `VULN_ID_RE`). Confirmed via test: `vuln_id='../../etc/passwd'` → `path = triage_dir / '../../etc/passwd.json'` resolves outside `triage_dir`.
- **Gate 2b (sanitization?)**: No sanitization. The `vuln_id` is used directly in `f"{vuln_id}.json"` without any regex validation, `..` check, or `resolve()` + prefix check. The `.json` extension is appended, limiting reads to `.json` files only.
- **Gate 3 (new capability?)**: Attacker can read arbitrary `.json` files on the CI machine by crafting `vuln_id` with `../` traversal. The file content is parsed via `json.loads()` at :150, and only `sink_symbol` and `callers_of_sink` fields are extracted. Raw content is NOT directly returned — the sweep output includes only derived data (`pass1_siblings` from graph queries, `pass2_hits` from regex matches). The `sink_symbol` value influences graph queries but is not directly output. Impact is limited: arbitrary `.json` file read, but content not directly exfiltrated.
- **Entry Point**: Sweep phase — `sweep-root-causes.py --results-dir <path> --triage-dir <path>` invoked from `prompts/sweep.md`.
- **Data Flow**: Attacker-crafted `*_result.json` file (with `status: "VERIFIED"` and `vuln_id: "../../some/path"`) → `_load_results()` :121-134 → `finding.get("vuln_id", "")` :283 → `_load_triage_sidecar(triage_dir, vuln_id)` :283 → `path = triage_dir / f"{vuln_id}.json"` :146 (PATH TRAVERSAL) → `path.read_text()` :150 (FILE READ) → `json.loads()` :150.
- **Root Cause**: `vuln_id` from finding JSON is used directly in path construction without regex validation. The `build_graph.py` counterpart validates with `VULN_ID_RE.search()` and uses `m.group(0)` — sweep-root-causes.py does not.
- **Exploitability**: Low. Requires CI context where finding JSON is attacker-controlled. Only `.json` files are readable (extension appended). Content is parsed as JSON and only specific fields extracted — not directly exfiltrated. Could be used as a partial oracle if a secret `.json` file has a `sink_symbol` field whose value appears indirectly in graph query results.

---

### #29c — build_graph.py:173 — `sidecar_dir / f"{sidecar['vuln_id']}.json"`
- **Disposition**: SAFE
- **Reason**: `vuln_id` IS validated. At `build_graph.py:67`: `m = VULN_ID_RE.search(str(vuln_id))` where `VULN_ID_RE = re.compile(r"VULN-\d+", re.IGNORECASE)`. If no match, raises `ValueError` (:69). If match, `vuln_id = m.group(0).upper()` at :70 — only the `VULN-\d+` matched portion is used. Confirmed via test: `vuln_id='../../etc/passwd'` → no match → ValueError. `vuln_id='VULN-005/../../etc/passwd'` → matches only `VULN-005`. No path traversal possible.

### #29d — run-gates.py:293 — second-order argv dispatch from result JSON
- **Disposition**: NO-MATCH
- **Reason**: The `_run([sys.executable, str(script), *argv_tail])` at :293 dispatches gate scripts with argv built from `ctx.result` (loaded from `--result` JSON, input #29). The attacker-controlled fields from result JSON that reach argv are:
  - `completeness_tier`, `status`, `sweep_ran` → `_build_gate2_invocations` → `check-body-completeness.py` `--tier`, `--status`, `--sweep-ran` (string comparisons, no INJ sink)
  - `files_modified`, `test_file` → `_build_gate3_invocations` → `check-scope.py` `--files-modified`, `--test-file` (added to allowed set, compared against git diff output; no file-open, no SQL, no command)
  - `test_file` could inject `--base-ref` into `check-scope.py` via flag-like values in `files_modified`, but `check-scope.py:42` validates `base_ref` with `_looks_like_ref()` and the git command uses argv-list + `--` separator at :57.
  
  No field from result JSON reaches an INJ-class dangerous sink (SQL, command exec with shell, file open, URL construction, HTML output). All gate scripts use `subprocess.run([...], shell=False)` (argv lists). Flag-like values could confuse argparse but don't reach injection sinks.

### #29e — worker-preamble-sync-lint.py:102 — `source_name` from SYNC-marker regex → path read
- **Disposition**: SAFE
- **Reason**: `source_name` is extracted from SYNC markers in `CONSUMER = REPO_ROOT / "prompts" / "worker_agent_common.md"` (:32-35). The `START_RE = re.compile(r"<!--\s*SYNC:([^:\s]+):([^:\s]+):start\s*-->")` captures `source_name` from `[^:\s]+` (no whitespace or colons). The source file path is `REPO_ROOT / "prompts" / source_name` (:103). While `[^:\s]+` allows `/` and `..`, the input comes from a TRUSTED REPO FILE (`worker_agent_common.md`), not from attacker-controlled input. Threat model: "Attacker does NOT control: ... repo files." The consumer file is part of the vulnhunter-fix codebase, not attacker-influenced. Gate 2a: not attacker-controlled.

### #29f — json.loads second-order (cluster_score.py:157, sweep-root-causes.py:116/127/150, query.py:35, build.py:89, validators)
- **Disposition**: NO-MATCH
- **Reason**: `json.loads` is a deserializer/parser, not an injection sink. The parsed data is traced to sinks in the above analyses (sweep-root-causes.py path traversal at #29b, build_graph.py validated at #29c, etc.). No `json.loads` call itself constitutes an injection vulnerability. Deserialization of untrusted data (CWE-502) is not in the INJ class group's scope, and the data is plain JSON (not pickle/marshal/etc.).

### #29g — check-severity-mask.py:61 — `CRITICAL_RE` regex on finding content
- **Disposition**: NO-MATCH
- **Reason**: `CRITICAL_RE = re.compile(r"\bcritical\w*", re.IGNORECASE)` at :61 scans body text for the word "critical" outside safe-list phrases. This is a regex-based lint check — it reads a file, matches a regex, and appends violations to a list. No INJ-class sink (SQL, command, file-write, URL, HTML, eval) is reached. The body content comes from a file path (operator-supplied). Even in CI where finding content may be attacker-influenced, the regex match result only gates a CI severity-mask lint — it's a classification check, not an injection.

### #29h — validate-verification.py:111 — `sidecars_dir / f"{vuln_id}.json"` (sidecar loading)
- **Disposition**: SAFE
- **Reason**: `vuln_id` here comes from the PR body table's VULN-NNN column, extracted via `vuln_re = re.compile(r"VULN-(\d+)", re.IGNORECASE)` at :249, then `vuln_id = m.group(0).upper()` at :253. Only `VULN-\d+` format passes. If no match, `vuln_id = None` and the sidecar loading branch at :270 is skipped (`if vuln_id:`). No path traversal possible.

### #29i — parse_results.py — finding data from scan-result README
- **Disposition**: NO-MATCH
- **Reason**: `parse_results.py` reads a README.md from an operator-supplied directory and parses finding data with regex (`parse_summary_table`, `parse_finding_detail`). The parsed data (id, cwe, severity, location, etc.) goes to JSON output. No INJ-class sink reached. The `find_related_files()` function at :129-148 uses `poc_dir.iterdir()` and `tests_dir.iterdir()` to find files — directory listing, not path construction from user input. The `vuln_num` at :131 is extracted from `vuln_id.replace("VULN-", "")` and used in string matching, not path construction.

---

## CROSS-CLASS Findings

### CROSS-CLASS — #29 — run-gates.py:293 — second-order argv from result JSON
- **Suspected class group**: NAV (CWE-639 / CWE-915)
- **Location**: `vulnhunter-fix/scripts/run-gates.py:289-293`
- **Reason**: The `files_modified` and `test_file` fields from `result.json` (attacker-controlled in CI, input #29) are passed as argv values to `check-scope.py` via `_build_gate3_invocations` at :84-91. A flag-like value in `files_modified` (e.g., `["--base-ref", "evil"]`) could inject `--base-ref` into `check-scope.py`'s argparse, potentially altering which base ref the scope check diffs against. While `check-scope.py` validates `base_ref` with `_looks_like_ref()`, a value not starting with `-` and not containing `..` could pass. This could allow the attacker to influence the scope check's base ref, potentially masking files outside the declared scope. This is a NAV/authorization concern (scope validation bypass), not an INJ-class sink.

---

## Summary

| Input | Sink | Disposition | Class |
|-------|------|-------------|-------|
| #27 | check-committed-test-naming.py:80,117 | SAFE | operator-controlled, argv list |
| #27 | preflight.py subprocess calls | SAFE | hardcoded commands |
| #27 | worktree-reset.py:107 | SAFE | validated + `--` separator |
| #27 | clone_repo.sh | DESIGN-INTENT | clone tool's designed purpose |
| #27 | parse_results.py:373 | SAFE | operator-supplied path, no INJ sink |
| #27 | all other CLI args | SAFE | operator-supplied, no INJ sink |
| #28 | clone_repo.sh:68-91 | SAFE | config trust, argv list |
| #29 | validate-verification.py:100,104 | **CANDIDATE (VULN-001)** | CWE-22 path traversal |
| #29 | sweep-root-causes.py:146 | **CANDIDATE (VULN-002)** | CWE-22 path traversal |
| #29 | build_graph.py:173 | SAFE | VULN-\d+ regex validated |
| #29 | run-gates.py:293 | NO-MATCH | no INJ sink reached |
| #29 | run-gates.py:293 | CROSS-CLASS (NAV) | scope check base-ref injection |
| #29 | worker-preamble-sync-lint.py:102 | SAFE | trusted repo file |
| #29 | json.loads (multiple) | NO-MATCH | parser, not a sink |
| #29 | check-severity-mask.py:61 | NO-MATCH | regex lint, not a sink |
| #29 | validate-verification.py:111 | SAFE | VULN-\d+ regex validated |
| #29 | parse_results.py | NO-MATCH | no INJ sink reached |
