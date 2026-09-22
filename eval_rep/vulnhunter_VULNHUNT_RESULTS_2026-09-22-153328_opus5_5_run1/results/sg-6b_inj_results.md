# SG-6b INJ trace results — vulnhunter-fix gates / graph / delivery

Class group: INJ (SQL, command, path traversal, SSRF/URL, XSS/markup, open redirect, XXE, LDAP, query-lang, code eval/SSTI, file upload, argument injection).
Mode: READ-ONLY, SEQUENTIAL-FALLBACK (file-by-file). All paths relative to `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/`.

## Files traversed (every file in partition scope)
scripts/run-gates.py, check-scope.py, check-committed-test-naming.py, check-severity-mask.py, check-body-completeness.py,
check-idempotency.py, anti-merge-check.py, validate-finding.py, validate-fix-plan.py, validate-result.py, validate-triage.py,
validate-verification.py, validate_pr_body.py, validate_findings_draft.py, pr-body-check.py, build_graph.py, sweep-root-causes.py,
cluster_score.py, compute-completeness-tier.py, crypto-trust-chain-checkers.py, language-detect.py, heading-sync-lint.py,
prompt-lint.py, safe-phrase-sync-lint.py, worker-preamble-sync-lint.py, parse-tier-judgment.py, worktree-reset.py (K37),
_skill_bootstrap.py (K41), vulnhunter_fix/delivery.py, vulnhunter_fix/graph/{build,query,fallback,schema,config}.py.

No SQL, LDAP, XML parser, eval/exec/compile, template engine, outbound HTTP, redirect or upload handler exists in scope
(grep: zero hits). `ast.parse` in lint scripts parses the skill's own files (no eval). No `shell=True` anywhere in scope.

## Dispositions

| Input | Disposition | Detail |
|---|---|---|
| #62 result.json `files_modified[]` | **CANDIDATE** VULN-C1 | run-gates.py:85-88 → check-scope.py:88 argparse option injection (CWE-88) |
| #62 result.json `test_file` | SAFE | run-gates.py:89-90 `--test-file <v>`; a value starting `--` makes argparse error "expected one argument" → gate rc≠0 (fails closed) |
| #62 result.json `completeness_tier` / `status` / `sweep_ran` | SAFE (INJ) | run-gates.py:60-76 → check-body-completeness.py:149-151 `choices=` / value-starting-`-` errors → fail closed. CROSS-CLASS LOG: absent `completeness_tier` defaults to `FULL` (run-gates.py:60) = weakest required-section set |
| #62 result.json `vuln_id` → sweep triage path | SAFE | sweep-root-causes.py:283,146 `triage_dir / f"{vuln_id}.json"` unvalidated (schema: `minLength:1` only) → can read any `*.json` on host, but only `sink_symbol` is consumed and never emitted; the same attacker already controls `finding.sink_symbol` (line 286). No new capability |
| #62 result.json `callers_routed_through_fix` / sidecar `callers_of_sink` | SAFE (INJ) | pure set comparison in validate-verification.py:208-230 |
| #62 PR/issue bodies (gate1/2/4/6, validate_pr_body, pr-body-check) | SAFE (INJ) | read-only regex scanning; no sink. validate-verification.py:99-101 `worktree / file` from PR-body citation allows absolute/`..` paths (existence + line-count oracle only; the body author can cite any real in-worktree file anyway → no new capability). CROSS-CLASS LOG: validate-verification.py:71 silently drops any table row whose cell count ≠ header count — a `|` in a rendered repo filename/caller (delivery.py:191) or in any cell removes the row from every gate-6 check |
| #62 PR body rendering (delivery.py render_* ) | SAFE (INJ) / note | delivery.py:139,191 interpolate residual_vectors and graph caller strings into Markdown unescaped; the entire PR body is LLM-authored from the same untrusted content (Gate 0/3: no incremental markup capability beyond what the author already has; GitHub sanitizes HTML). Feeds the LOG row-drop issue above |
| #62 findings.json → build_graph sidecar path | SAFE | build_graph.py:67-70,173 vuln_id normalized to `VULN-\d+` before path join |
| #62 findings location → grep (K39) | SAFE | query.py:159 → fallback.py:119 `re.escape(symbol)`; pattern always begins `\b` so cannot be read as a grep option; argv list, no shell |
| #62 sweep patterns / crypto YAML | SAFE | read from skill's own `references/` (trusted); regexes compiled from trusted file only |
| #62 clusters.json, fix_plan, tier-judgment LLM output | SAFE | json.loads + schema/shape validation; parse-tier-judgment `--sidecar-out` is orchestrator-chosen path; no eval |
| #63 target repo files → graph cache (in-place work-dir) | **CANDIDATE** VULN-C2 | build.py:85-96 + query.py:44 + fallback.py:118-131: repo-committed `.vulnhunter-fix/cache/graph.json` redirects `root_dir` (CWE-73/22) |
| #63 target repo files → shared walker | **CANDIDATE** VULN-C3 | config.py:117-133 `is_file()` follows symlinks → build.py:78, fallback.py:55, sweep-root-causes.py:249 read host files (CWE-59) |
| #63 target repo files → language-detect | SAFE | language-detect.py:76-117 only counts suffixes / manifest presence; output is an enum |
| #63 target repo files → graphify AST | SAFE (INJ, in-repo code) | build.py:127-142 hands paths to third-party graphify (not auditable here); node names normalized, no exec |
| #64 check-scope `--branch` / `--base-ref` | SAFE (INJ) | check-scope.py:39-44 reject leading `-`; argv list with `--` terminator (line 56-57). CROSS-CLASS LOG: `_looks_like_ref` `..` test (line 25) is a tautology (`".." not in value.split("..",1)[0]` is always True) — range-shaped refs pass; ref choice can empty the diff |
| #64 worktree-reset `--branch-baseline`, `--vuln-id`, `--reason` | SAFE | worktree-reset.py:94-96 reject leading `-`; `--` terminator line 107; vuln_id/reason only json.dumps'd to log |
| #64 check-committed-test-naming `--base` / `--repo-root` | SAFE | check-committed-test-naming.py:74-81 candidate must pass `rev-parse --verify` before use in diff range (line 117); `-C <path>` consumes value as argument |
| #64 run-gates `--branch` / `--default-branch` | SAFE (INJ) | forwarded as separate argv values to the validated gate scripts above |
| D5 GATE_ROUTING | SAFE | static table run-gates.py:162-192; script paths fixed under SCRIPTS; `sys.executable` interpreter. CROSS-CLASS LOG (absent input): no `--sidecar` / no `anti_merge` block → gate 5 silently skipped (run-gates.py:108-110), not in REQUIRED_GATES |
| K37 git subprocess (static) | SAFE | list argv, leading-`-` guards as above |
| K38 gate subprocess | SAFE for command injection (list argv, fixed script); argv-level option injection → VULN-C1 |
| K39 grep | SAFE (see #62 row) |
| K40 pytest (pr-body-check.py:53-63) | SAFE / not in pipeline | fixed argv, cwd = skill root; only referenced by tests (no prompt invokes it) |
| K41 venv re-exec (_skill_bootstrap.py:76-78) | SAFE | fixed interpreter path under skill root, argv = own sys.argv |

Absent-input analysis: `--result` absent/corrupt → fail closed (run-gates.py:266-271); `--sidecars-dir` absent → gate 6 fails closed on any `yes` col-7 (validate-verification.py:155-157); empty `files_modified` → gate 3 fails (check-scope.py:30-38); `--default-branch` absent → auto-detect with warning. Fail-open cases (gate 5 skip, tier default FULL) listed as CROSS-CLASS LOG above.

---

## Candidates

#### [VULN-C1] Argument injection into Gate 3 via `files_modified` entries lets a result artifact override `--branch`/`--base-ref`/`--repo-root`
- **Input**: #62 — `result.json` `files_modified[]` (worker-written, llm-derived / untrusted-repo steered)
- **Class**: CWE-88: Argument Injection
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/run-gates.py:85-88 (sink: scripts/check-scope.py:84-90)
- **Gate 0 (intended behavior?)**: No. Gate 3 exists to catch "a fabricated result artifact" (check-scope.py:31-36); files_modified is data, not intended to carry options.
- **Gate 1 (reachable?)**: `_build_gate3_invocations` registered in GATE_ROUTING (run-gates.py:172-175); run-gates invoked by prompts/verify.md:531 and deliver.md:485 before every `gh` delivery. Production.
- **Gate 2a (attacker-controlled?)**: `files_modified` is written by the fix worker into `group-NNN_result.json`; schema allows any non-empty string (references/result-schema.json `$defs/findingResult/properties/files_modified` items `{type:string,minLength:1}`). Worker is steered by untrusted repo/issue content (threat model E2/E3).
- **Gate 2b (sanitization?)**: None. Values are spread after `--files-modified` (nargs="*", check-scope.py:88). argparse ends the nargs list at the first token that matches a known option and parses it, so an element `--base-ref=<branch>`, `--branch=main`, or `--repo-root=/tmp/empty` overrides the orchestrator's value (last wins). `_looks_like_ref` (check-scope.py:23-25) only blocks a leading `-` on the *value*, not the injected option itself.
- **Gate 3 (new capability?)**: Marginal. Injecting `--base-ref=<same branch>` makes `git diff base...branch` empty so any out-of-scope file (e.g. `.github/workflows/*`) passes Gate 3 while `files_modified` still looks honest (it is also consumed by sweep Path A, sweep-root-causes.py:290,309). A fully adversarial worker could alternatively list every touched file; the gain is concealment of the scope violation from the recorded file list.
- **Entry Point**: `python3 scripts/run-gates.py --result <group-NNN_result.json> ...` (verify.md Step 8)
- **Data Flow**: result.json files_modified → run-gates.py:267 `_load_json` → run-gates.py:85 `ctx.result.get("files_modified")` → run-gates.py:87-88 argv `["--files-modified", *files]` → run-gates.py:293 `_run([sys.executable, check-scope.py, *argv_tail])` → check-scope.py:90 `ap.parse_args` (injected option parsed) → check-scope.py:55-57 `git diff --name-only {base_ref}...{branch}` with attacker-chosen refs/repo
- **Root Cause**: Untrusted list elements are placed in an argv position that argparse interprets as options; no `--` separator or leading-`-` filter on the list.
- **Exploitability**: Trivial once the worker is prompt-injected (single JSON string); impact bounded to defeating one delivery gate.

#### [VULN-C2] Repo-committed graph cache in in-place work-dir redirects graph `root_dir`, making grep/enclosing-symbol reads run outside the target repo
- **Input**: #63 — target repo files (in-place mode work-dir `<repo>/.vulnhunter-fix/` lives inside the untrusted checkout)
- **Class**: CWE-73: External Control of File Name or Path (path traversal, CWE-22 family)
- **Severity**: Medium (Low if in-place mode is only used on fully trusted repos)
- **Location**: vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96 (trust of cached doc) → query.py:44 (`source_root = doc.root_dir`) → fallback.py:118-131,148 (grep + file reads)
- **Gate 0 (intended behavior?)**: No. Cache is meant to be a tool-written artifact keyed by content hash, not repo-supplied.
- **Gate 1 (reachable?)**: prompts/plan.md:70-75 runs `build_graph.py --repo-root <repo> --work-dir <repo>/.vulnhunter-fix/` in in-place mode (SKILL.md:36,62,268 — in-place is the default). build_graph.py:127 `build_or_load` → :164 `GraphQuery(doc)` (no source_root) → :77 `query.callers_of`.
- **Gate 2a (attacker-controlled?)**: A repo contributor commits `.vulnhunter-fix/cache/graph.json`. `.git/info/exclude` (SKILL.md:268) does not affect tracked files. Validation is only `content_hash` + `schema_version` equality (build.py:92-95); `content_hash` is SHA-256 over repo-relative paths + bytes of source-suffix files (build.py:73-82) — fully computable by the repo author; `graph.json` itself is `.json` so it is not part of the hash.
- **Gate 2b (sanitization?)**: None. `GraphDocument.from_dict` (schema.py:103-127) takes `root_dir`, `backend`, nodes/edges verbatim. No check that `root_dir` equals `--repo-root`.
- **Gate 3 (new capability?)**: Yes. With `backend:"grep"` and `root_dir:"/Users/<operator>"` (or `/`), `grep -rIin ... <root_dir>` (fallback.py:127-131) scans the operator's host tree and `_enclosing_symbol` (fallback.py:99-107) reads each hit file; the resulting `file:function` list is written to the sidecar `callers_of_sink` (build_graph.py:77,96) and is enumerated in PR-body column 7 (verify.md:524; delivery.py:191) — i.e. published to the attacker-readable GitHub PR. With `backend:"ast"`, the attacker fully dictates callers/blast_radius strings (gate-6 manipulation, CROSS-CLASS LOG). Attacker gains read of host file paths + function names outside the repo they authored.
- **Entry Point**: `/vulnhunter-fix` in-place mode, Phase 2 Plan → `scripts/build_graph.py`
- **Data Flow**: repo `.vulnhunter-fix/cache/graph.json` → build_graph.py:125-127 `build_or_load(repo_root, graph_path)` → build.py:330-333 `_load_cache_if_valid` returns attacker doc → build_graph.py:164 `GraphQuery(doc)` → query.py:44 `_source_root = Path(doc.root_dir).resolve()` → query.py:158-159 `grep_callers_of(self._source_root, …)` → fallback.py:127-131 `subprocess.run([grep, -rIin, …, str(root_abs)])` → fallback.py:148 `_enclosing_symbol(abs_path, …)` reads host file → build_graph.py:174 sidecar write → PR body column 7
- **Root Cause**: Graph cache is loaded from a location inside the untrusted checkout and its self-declared `root_dir` is trusted as the filesystem root for later scans.
- **Exploitability**: Requires in-place mode and a committed poisoned file with precomputed hash (deterministic, offline). Leak is limited to paths + function names matching the finding's sink symbol, but spans the whole host tree.

#### [VULN-C3] Shared repo walker follows file symlinks, reading host files outside the target repo
- **Input**: #63 — target repo files (symlink entries such as `x.py -> /Users/op/other/secret.py`)
- **Class**: CWE-59: Improper Link Resolution Before File Access
- **Severity**: Low
- **Location**: vulnhunter-fix/vulnhunter_fix/graph/config.py:117-133 (`path.is_file()` follows symlinks; no `is_symlink`/containment check)
- **Gate 0 (intended behavior?)**: No — walker is meant to enumerate the repo's own sources.
- **Gate 1 (reachable?)**: consumers: build.py:74-78 `_content_hash` (read_bytes), fallback.py:45-55 `build_fallback_graph` (read_text), sweep-root-causes.py:231-249 `pass2_pattern` (read_text), language-detect.py:101 (suffix only). build_graph.py and sweep-root-causes.py are invoked from plan.md:72 / verify.md:511.
- **Gate 2a (attacker-controlled?)**: Repo author controls symlink names/targets in the clone.
- **Gate 2b (sanitization?)**: None; `rel = path.relative_to(root)` is computed on the link path, not the resolved target, so containment is never checked.
- **Gate 3 (new capability?)**: Limited. Host file content from the link target yields: `def`/`func` names as graph nodes (fallback.py:58-72) and `file:line` hits of sweep regexes (sweep-root-causes.py:252-256) which flow into sweep summary / follow-up `vulnfix-sweep-detected` issues. Low-bandwidth disclosure of host file structure to GitHub.
- **Entry Point**: `/vulnhunter-fix` Plan (build_graph.py) and Verify sweep (sweep-root-causes.py)
- **Data Flow**: repo symlink `a.py` → config.py:118 `root.rglob("*")` → config.py:124 `is_file()` (follows link) → fallback.py:55 / sweep-root-causes.py:249 `read_text()` of link target → node names / sweep hits → sidecar/sweep JSON → PR body / issues
- **Root Cause**: Walker does not reject symlinks or verify `path.resolve()` stays under `root`.
- **Exploitability**: Easy to plant; information yield is small (identifiers and line numbers only).

## CROSS-CLASS flags
- CROSS-CLASS (#62, scripts/validate-verification.py:71, LOG) — rows with cell count ≠ header silently skipped; any `|` in a row (e.g. repo filename in column-7 caller list) bypasses all gate-6 checks for that VULN.
- CROSS-CLASS (#64, scripts/check-scope.py:25, LOG) — `..` check in `_looks_like_ref` is a tautology (dead validation).
- CROSS-CLASS (D5/#62, scripts/run-gates.py:108-110, LOG) — gate 5 silently no-ops when sidecar/anti_merge absent (fail-open by omission).
- CROSS-CLASS (#62, scripts/run-gates.py:60, LOG) — missing `completeness_tier` defaults to `FULL`, the weakest Gate-2 section set (unless validate-result enforces presence upstream).
- CROSS-CLASS (#63, vulnhunter_fix/graph/build.py:85-96, LOG) — poisoned AST-backend cache dictates callers_of_sink / confidence used by gate 6 column-7 matching.
