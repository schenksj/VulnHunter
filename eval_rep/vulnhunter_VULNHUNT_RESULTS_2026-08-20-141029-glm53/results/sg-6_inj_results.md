# SG-6 INJ Trace Results

Partition: SG-6 (fix graph CLI + gate scripts)
Class group: INJ (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
Inputs: #44 (fix-skill CLI args: paths + findings JSON), #49 (GRAPHIFY_PARALLEL env), #50 (CLOUD_LLM_ENV_VARS presence)
Repo root: /Users/schenksj/tmp/x/vulnhunter

Scope negative sweep (cited): no `shell=True`, `eval`, `exec`, XML parsers, SQL, network/URL, or HTML-render sinks anywhere in vulnhunter-fix production source (grep hits only in tests/). The only INJ-relevant sinks in scope are subprocess argv execution (git/grep plumbing) and file open/write.

---

## Input #44 — fix-skill CLI args (paths + findings JSON)

Entry points: build_graph.py, validate_*.py / validate-*.py, sweep-root-causes.py, parse_results.py, run-gates.py, preflight.py (local CLI, invoked by vulnhunter-fix skill LLM phases). Findings JSON is 2nd-order attacker-influenced (derives from LLM output over a scanned repo, inventory row #37).

### Sub-flow dispositions

**#44a — CLI path args (--repo-root, --work-dir, --findings, --out, --result, --triage-dir, --patterns, --branch, --pr-body, --sidecars-dir) → subprocess / file writes**

SAFE (#44) — two independent structural reasons:
1. Command exec: every subprocess call in scope passes an argv **list** with no shell: check-scope.py:55-58, preflight.py:71, 90, 105, 211, 246, 255, 284, 288, 302, check-committed-test-naming.py:55-58, run-gates.py:237-239, fallback.py:127-131. Each element is passed verbatim as a single argument; no metacharacter interpretation is possible (verified by reading every call site; zero `shell=True`/`os.system` in scope). CWE-78 structurally impossible.
2. Gate 0: these scripts are local CLI tools whose entire purpose is to operate on the operator-supplied repo/work-dir/findings paths. Removing the input removes the feature.

File writes at operator-chosen paths: build_graph.py:123-125 (cache dir), 161-174 (sidecar dir + files), sweep-root-causes.py:358 (`--out`). Path components are CLI-chosen (operator/skill workflow), not findings-derived; content is JSON-serialized data. Design intent.

**#44b — findings JSON `id`/`vuln_id` → sidecar filename construction**

SAFE (#44) — `build_graph.py:67-70` extracts via `VULN_ID_RE = re.compile(r"VULN-\d+")`, `.upper()`; filename is `sidecar_dir / f"{vuln_id}.json"` (build_graph.py:173). Digits-only id — no `/`, `..`, or null bytes possible. Same constraint on the read side (`validate-verification.py:111`, `sweep-root-causes.py:146`, both keyed by `VULN-(\d+)` regex). Type/format-constrained.

**#44c — findings JSON `location`/`sink`/`files[0]` → sink_symbol → graph query → grep subprocess**

SAFE (#44) — trace:
- build_graph.py:54-61 (`_sink_symbol_from_finding`) → query.callers_of (query.py:150-170).
- Grep backend: `symbol.split(":", 1)[-1]` → `grep_callers_of` (query.py:159) → **`re.escape(symbol_name)` at fallback.py:119** before embedding into the grep `-E` pattern; subprocess is argv-list, no shell (fallback.py:127-131). re.escape neutralizes all regex metacharacters; `--` pathspec terminator absent but argv list + single `-E <pattern>` element means the pattern cannot become a new grep option (it is the argument of `-E`). Cited defense matches sink context.
- AST backend: `_match_symbol` (query.py:241-268) and `pass1_symbol` (sweep-root-causes.py:180-195) perform dict/set **comparisons only** — no interpolation into any executable/parse context.
- Second-order store check: sidecars written at build_graph.py:174 are read by sweep-root-causes.py:137-153 (`sink_symbol` → the re.escape'd grep path above) and validate-verification.py:110-117 (`callers_of_sink`, `confidence` → set comparisons at validate-verification.py:208-230). All consumers exhausted; all inert.

**#44d — result.json fields (tier, status, files_modified, test_file, sweep_ran) → run-gates gate-script argv**

SAFE (#44) — run-gates.py:60-120 builds argv elements from result.json and executes `[sys.executable, str(script), *argv_tail]` (run-gates.py:293) — argv list, no shell. A value beginning with `-` would be re-parsed by the child's argparse as an option, and every such path fails closed: `--files-modified` empty → exit 1 (check-scope.py:30-38); a leading-`-` branch/base → rejected by `_looks_like_ref`, exit 2 (check-scope.py:39-44); unknown options → argparse usage error (non-zero). No dangerous sink is reachable; worst case is a gate error (fail closed). Values without leading `-` are inert data in sets/lists.

**#44e — PR body verification-table citations → file open (CANDIDATE)** — see VULN-SG6-1 below.

**#44f — parse_results.py (README → findings JSON)**

SAFE (#44) — read-only regex parsing; `vuln_id` is `re.escape`d before regex interpolation (parse_results.py:81, 86); output printed as `json.dumps` to stdout (parse_results.py:374). No INJ sink. (The README content is consumed by the skill LLM — prompt-influence territory, outside all three INJ/NAV/LOG sink groups.)

**#44g — sweep patterns (--patterns file) → re.finditer**

SAFE (#44) — patterns load from the skill's own `references/sweep-patterns.md` (sweep-root-causes.py:73-109), chosen by the workflow, not attacker-controlled; `re.error` caught (sweep-root-causes.py:257). Not attacker input (Gate 2a fails).

### Hardening note (not a candidate — fails Gate 2a)

`_looks_like_ref` at check-scope.py:23-25 contains a dead clause: `".." not in value.split("..", 1)[0]` is always true (the head of a split on the first `..` can never contain `..`). Empirically verified: `_looks_like_ref("main..evil")` → True. Such values reach `git diff --name-only f"{base_ref}...{args.branch}" --` (check-scope.py:56-57) as revision-spec text. Not exploitable as command injection (argv list, `--` pathspec terminator, git range parse errors exit 2 fail closed), and `--branch`/`--base-ref` are operator/skill CLI choices with no findings-JSON derivation (Gate 2a fails). Recorded for hardening: the intended check should be `".." not in value`.

---

## Input #49 — env var `GRAPHIFY_PARALLEL` (build.py:51)

SAFE (#49) — value is read once (build.py:51), `.strip().lower()`-ed, and compared against fixed allowlists ("1"/"true"/"yes" → True, "0"/"false"/"no" → False, else platform default). The **boolean** result is the only thing that propagates: `graphify.extract(code_files, parallel=_graphify_parallel())` (build.py:142). The string value never reaches any sink in any class group. Type-constrained to bool; absent → platform default (no security check skipped).

---

## Input #50 — cloud-LLM env var presence check (preflight.py:340-352; config.py:64-70)

SAFE (#50) — `[name for name in CLOUD_LLM_ENV_VARS if env.get(name)]` tests only **presence**; the var *values* are never read or propagated. Only the hardcoded var NAMES are joined into messages (preflight.py:349, build.py:111) for a log line. No sink. Absent-input direction is correct: absence → isolation check passes (the secure state); presence → fail-closed to grep fallback (build.py:106-113). Not a CVB.

---

## VULN-SG6-1 (candidate)

#### [VULN-SG6-1] Path traversal in verification-table citation check — filesystem existence/line-count oracle outside the worktree
- **Input**: #44 (findings JSON, 2nd-order attacker-influenced via scanned-repo content → skill-authored PR body cells)
- **Class**: CWE-22: Path Traversal ('../' and absolute-path escape)
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/validate-verification.py:99-107 (`_check_citation_exists`), reached from validate-verification.py:262-266
- **Gate 0 (intended behavior?)**: Partially. Verifying that PR-body citations resolve to real files *in the worktree* is the designed purpose; escaping the worktree via `..` or an absolute path is not. No containment guard exists.
- **Gate 1 (reachable?)**: Yes — validate-verification.py is Gate 6 in run-gates.py:184-187 and listed in REQUIRED_GATES (run-gates.py:208-215); runs on every gated delivery.
- **Gate 2a (attacker-controlled?)**: 2nd-order. Findings JSON (attacker-influenced per partition threat model) → skill worker/delivery authors the PR body → `text = pr_body.read_text()` (validate-verification.py:235). LLM-mediated influence, not deterministic control — noted honestly for Phase 2b.
- **Gate 2b (sanitization?)**: None. `CITATION_RE = r"\(([^:()]+):(\d+)\)"` (validate-verification.py:49) is a shape validator — it excludes only `:`, `(`, `)` and permits `/`, `..`, and a leading `/`. `p = worktree / file` (line 100): an absolute `file` **replaces** the worktree entirely (empirically verified: `Path("/tmp/wt") / "/etc/passwd"` → `/etc/passwd`); `../../x` traverses at OS level. No resolve()+relative_to containment check.
- **Gate 3 (new capability?)**: Filesystem existence + minimum-line-count oracle on the operator's machine outside the target worktree (binary-searchable line count via the "does not resolve" gate error at validate-verification.py:265, surfaced to the skill LLM in run-gates stderr). File *content* is never disclosed (only `line <= sum(1 for _ in fh)` is computed, line 105). The scanned-repo author has no other channel to probe the operator's filesystem.
- **Entry Point**: run-gates.py Gate 6 (or direct CLI) — `validate-verification.py <pr_body> --worktree <path>`
- **Data Flow**: scanned repo content → findings JSON (#37/#44) → skill-authored PR body verification-table cell `(file:line)` → validate-verification.py:262 `_extract_citations` (CITATION_RE, line 49) → validate-verification.py:263 `_check_citation_exists(worktree, file, line)` → line 100 `p = worktree / file` (absolute/`..` escape) → line 104 `p.open("r")` — uncontained read outside the worktree.
- **Root Cause**: The citation path extracted from PR-body text is joined onto the worktree root without resolving and checking containment (`p.resolve().relative_to(worktree)`), so `../` sequences and absolute paths read outside the intended tree.
- **Exploitability**: Requires a malicious scanned repo to steer a citation cell to an out-of-worktree path; the skill LLM must emit it. Effect is an existence/line-count oracle only — no content exfiltration, no write. Low.
- **Fix sketch**: In `_check_citation_exists`, resolve and require containment: `p = (worktree / file).resolve(); if not p.is_relative_to(worktree.resolve()): return False`.

---

## CROSS-CLASS findings

- CROSS-CLASS (#44, check-scope.py:71-77, suspected class: LOG) — `git diff --name-only` output over the scanned repo (attacker-chosen file names) is printed to stderr verbatim inside f-string messages; same for gate stderr carried into run-gates.py outcomes JSON (run-gates.py:295) and preflight.py:219 (embedded git stderr). Terminal/log output with repo-derived strings — LOG agent to adjudicate (ANSI/newline injection into operator terminal / LLM-consumed output).
- No NAV-class sinks exist in this partition (no HTTP, no redirect, no authz branching on request data); the request-body and resource-ID gates for NAV do not apply (local CLI; vuln_id is digits-only and gates no authorization boundary).

---

## Absent-input analysis (mandatory)

All security-gating inputs in this partition **fail closed** when absent:
- run-gates `--result` missing/corrupt → GateInputError, exit 2 (run-gates.py:267-271).
- `--sidecar` missing → `{}` by documented design, best-effort input (run-gates.py:277; Gate 5 documented no-op for single-finding PRs, run-gates.py:108-110).
- check-scope `--files-modified` empty → exit 1 (check-scope.py:30-38).
- validate-verification without `--sidecars-dir` → column-7 "yes" cells fail closed (validate-verification.py:155-157, 270-281).
- sweep `--graph` missing/unparseable → exit 3 `sweep_incomplete` (sweep-root-causes.py:361-368).
- build_graph `--findings` absent → no sidecars, exit 0 (build_graph.py:136-137) — not a security gate.
- #49 absent → platform default; #50 absent → isolation check passes (secure direction). Neither skips a security block.
No Conditional Validation Bypass findings.

## Completeness check

| Input | Disposition |
|---|---|
| #44 | SAFE (sub-flows a, b, c, d, f, g) + 1 CANDIDATE (sub-flow e → VULN-SG6-1) + 1 hardening note + 1 CROSS-CLASS (LOG) |
| #49 | SAFE |
| #50 | SAFE |

All inputs resolved; every sub-flow of #44 traced to sink, store-exhausted, or exit.
