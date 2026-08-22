# SG-5 Injection Trace Results

## Partition: vulnhunter-fix scripts
## Agent: INJ (Injection class group)

---

## Input Dispositions

### Input #40 — CLI args `--repo-root`, `--work-dir`, `--findings` (build_graph.py:15)

**DESIGN-INTENT** — These are the tool's designed purpose inputs. A local CLI graph builder
that the operator invokes to analyze a repository.

**Trace summary:**
- `--repo-root` → `Path(args.repo_root).resolve()` (line 117) → `build_or_load(str(repo_root), graph_path)` (line 127) → `iter_source_files(root)` (build.py:74) → `Path.read_bytes()` (build.py:78). The path is used as a directory root for file enumeration. `Path.resolve()` normalizes it; `is_dir()` check at line 119 rejects non-directories. Sinks F8/F10 read source files under the given root — this is the graph builder's intended function.
- `--work-dir` → `Path(args.work_dir).resolve()` (line 118) → cache_dir / sidecar_dir construction (lines 123-125, 161-162). Used purely for output directory creation.
- `--findings` → `Path(args.findings)` (line 139) → `json.loads(findings_path.read_text())` (line 145). Parsed JSON fields flow to `_build_sidecar()` (line 169) → `sidecar_dir / f"{sidecar['vuln_id']}.json"` (line 173). The `vuln_id` extracted from JSON is regex-validated against `VULN-\d+` (line 39, applied at line 67) before use in filename. Even without the regex gate, the operator controls both `--work-dir` and the findings file — writing files under the operator-specified work directory is the tool's purpose.

**No dangerous sink reached**: All file operations go through Python's `Path` API. Subprocess calls in this file are absent — the script only builds JSON sidecars.

---

### Input #41 — CLI args (various scripts via argparse)

**DESIGN-INTENT** — All listed scripts use argparse for CLI argument handling, and all subprocess invocations use list-form argv (never `shell=True`).

**Trace summary (key flows to subprocess sinks):**

1. **run-gates.py → check-scope.py** (S19):
   - `--branch` (run-gates.py:254) → `ctx.branch` (line 278) → `_build_gate3_invocations()` includes `ctx.branch` in argv_tail (line 87) → `_run([sys.executable, str(script), *argv_tail])` (line 293) → check-scope.py receives as `args.branch` → `_looks_like_ref(args.branch)` at line 39 → `subprocess.run([git, "-C", ..., "diff", "--name-only", f"{base_ref}...{args.branch}", "--"], ...)` (line 55-58).
   - List-form argv; `--` terminates git option parsing; branch value embedded in f-string but as single argv element. No shell interpretation.
   - Other gate invocations: result.json fields (`completeness_tier`, `status`, `files_modified` at lines 60-62, 85-87) flow as list-form CLI args to gate scripts. No eval/exec.

2. **run-gates.py → other gates**: script paths come from hardcoded `GATE_ROUTING` dict (lines 162-192). `sys.executable` (line 293) is the bundled venv Python from `_skill_bootstrap.py`. No user-controlled element reaches a command position.

**No dangerous sink reached via injection**: All Python subprocess calls use list-form argv. Shell scripts (`check_repo_access.sh`, `setup_worktree.sh`, `detect_mode.sh`) are called from workflow prompts, not from Python subprocess calls in the assigned file set. Their own internal injection risks are assessed under input #49 and the shell script attack surface section.

---

### Input #47 — Env var `GRAPHIFY_PARALLEL` (build.py:49-56)

**SAFE** — The value is only compared against string literals (`"1"`, `"true"`, `"yes"`, `"0"`, `"false"`, `"no"`) and converted to a boolean. The resulting boolean is passed to `graphify.extract(parallel=...)` (build.py:142). No interpolation into commands, queries, templates, or file paths.

---

### Input #49 — CLI arg `--fork-org` (clone_repo.sh:20)

#### [VULN-007] Shell Argument Injection via Unquoted `$FORK_TARGET` in `gh repo fork`

- **Input**: #49: CLI arg `--fork-org`
- **Class**: CWE-78: OS Command Injection (argument injection variant)
- **Severity**: Medium
- **Location**: vulnhunter-fix/scripts/clone_repo.sh:44
- **Gate 0 (intended behavior?)**: No. The `--fork-org` parameter is designed to specify a GitHub organization name for forking. Allowing additional flags to be injected into the `gh repo fork` command via word-splitting on `$FORK_TARGET` is NOT the tool's intended behavior. The parameter's purpose is to set a single `--org` value — not to provide arbitrary additional arguments.
- **Gate 1 (reachable?)**: Production code. Called from `prompts/implement.md:160` as part of the fork-mode workflow. The script is installed with the vulnhunter-fix skill and is the designated clone/fork mechanism.
- **Gate 2a (attacker-controlled?)**: Yes. `FORK_ORG` comes from `$2` in the `--fork-org` argument parsing loop (line 20). The operator supplies this value directly via CLI. In the workflow context (`prompts/implement.md:160`), the SKILL prompt may derive this from workspace configuration, but the CLI argument is the direct source.
- **Gate 2b (sanitization?)**: None. `FORK_ORG` is assigned verbatim at line 20. It propagates to `FORK_TARGET="--org $FORK_ORG"` at line 40 (string interpolation inside quotes — safe at this point). At line 44, `$FORK_TARGET` is used UNQUOTED in the `gh repo fork` command, triggering shell word-splitting and globbing on the interpolated content. No input validation, quoting, or encoding is applied to `FORK_ORG` at any point.
- **Gate 3 (new capability?)**: Yes. Word-splitting on `$FORK_TARGET` allows injection of additional flags into the `gh repo fork` command. Example: `--fork-org "myorg --clone"` would expand to `--org myorg --clone`, injecting a `--clone` flag that overrides the explicit `--clone=false` at line 44. This causes the fork to be cloned locally when the tool was designed NOT to clone at that step (clone happens separately at line 96 with a controlled `TARGET_DIR`). Similarly, `--fork-org 'myorg","--repo","evil/repo'` could inject `--repo evil/repo` to make `gh` fork a different repository than intended. The attacker (operator or malicious configuration source) gains control over `gh repo fork`'s flag set beyond the designed `--org` parameter.
- **Entry Point**: `clone_repo.sh` shell script, `--fork-org` positional value
- **Data Flow**: CLI arg `$2` (line 20) → `FORK_ORG` variable → `FORK_TARGET="--org $FORK_ORG"` (line 40) → unquoted `$FORK_TARGET` in `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false` (line 44)
- **Root Cause**: The `$FORK_TARGET` variable is expanded without quotes on line 44, causing bash word-splitting on its contents. The variable's purpose is to conditionally include `--org ORG_NAME`, but the unquoted expansion also splits on spaces within `ORG_NAME`, injecting arbitrary additional arguments into the `gh` command.
- **Exploitability**: Practical. An operator providing a crafted `--fork-org` value (or an automated workflow sourcing the org name from untrusted configuration) can inject additional `gh repo fork` flags. Impact is limited to modifying `gh repo fork` behavior — not arbitrary command execution — because the injection only adds arguments within the `gh` command, not new commands.

**Fix direction**: Quote `$FORK_TARGET` → `"$FORK_TARGET"`, or restructure to pass `--org` and `$FORK_ORG` as separate arguments conditionally:
```bash
if [ -n "$FORK_ORG" ]; then
  GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" --org "$FORK_ORG" --clone=false 2>&1
else
  GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" --clone=false 2>&1
fi
```

---

### Input #54 — File: PR body markdown

**NO-MATCH** — The PR body file path flows through `run-gates.py` as `str(ctx.pr_body)` (line 53, 72, 78, 95, 132) passed as `--body` CLI argument to gate scripts. The body content itself is read and parsed by gate validation scripts (check-body-completeness.py, check-severity-mask.py, check-idempotency.py, validate-verification.py) which are NOT in my assigned file scope. Within the files I traced, the body is only referenced by path — never read or processed. The path is passed as a list-form argv element to subprocess calls. No injection sink in my scope reached by body content.

---

### Input #55 — File: result.json

**NO-MATCH** — Parsed as JSON in `run-gates.py:_load_json()` (line 224). Fields (`completeness_tier`, `status`, `sweep_ran`, `files_modified`, `test_file`) flow as CLI argument VALUES to gate scripts via list-form argv (`_build_gate2_invocations` at lines 59-81, `_build_gate3_invocations` at lines 84-91). Gate script paths come from the hardcoded `GATE_ROUTING` dict (lines 162-192), not from result.json. No dynamic dispatch based on result.json content. No eval/exec/template compilation. JSON values used only for CLI flag values and dict lookups.

---

### Input #56 — File: Unified diff

**NO-MATCH** — Consumed by `compute-completeness-tier.py` and `crypto-trust-chain-checkers.py`, which are NOT in my assigned file scope. Within the files I traced, diff text does not reach any sink.

---

### Input #57 — File: sweep-patterns.md (--patterns CLI arg)

**DESIGN-INTENT** — Regex patterns from the file are compiled via `re.compile()` and used in `re.finditer(pat, text)` (sweep-root-causes.py:254). The file path is specified via `--patterns` CLI arg (line 351).

**Trace**: `Path(args.patterns).read_text()` (line 82) → `_load_patterns()` parser (lines 73-109) → patterns stored in dict → used at `for m in re.finditer(pat, text)` (line 254) → `re.error` caught at line 257-258.

**Note on ReDoS**: `re.finditer()` with attacker-crafted patterns could cause catastrophic backtracking, but `re.error` catches only syntax errors, not algorithmic complexity issues. However, the patterns file is a bundled reference file (`references/sweep-patterns.md`), and the operator controls which file to load. For a local CLI tool, this is a supply-chain concern (malicious patterns file) rather than a remote attack vector. The regex scanning of source files IS the tool's designed function.

---

### Input #58 — CLI arg `--branch` (check-scope.py:39)

**DESIGN-INTENT** — The branch name is the tool's core input for scope checking.

**Trace**: `args.branch` (line 39) → `_looks_like_ref(args.branch)` (line 39, validation at lines 23-25) → `f"{base_ref}...{args.branch}"` (line 57) → `subprocess.run([git, "-C", args.repo_root, "diff", "--name-only", f"{base_ref}...{args.branch}", "--"], ...)` (lines 55-58).

**Validation**: `_looks_like_ref` rejects values starting with `-` (flag injection). The `..` check (`".." not in value.split("..", 1)[0]`) is imperfect — `../../evil` passes because `split("..", 1)[0]` is `""` — but git refs do not support path traversal (`../../` is not valid ref syntax), so no actual traversal occurs. Git fails with "unknown revision" for invalid ref names.

The branch is used solely as a git ref argument in a list-form subprocess call with `--` option terminator. This is the tool's designed purpose.

---

### Input #59 — Env: `VULNFIX_SKILL_REEXEC` (_skill_bootstrap.py:52)

**DESIGN-INTENT** — Loop guard controlling the interpreter re-exec mechanism.

**Trace**: `os.environ.get("VULNFIX_SKILL_REEXEC") != "1"` (line 52) → boolean check. When env is not "1" and venv python exists and interpreter mismatch: `os.execv(_VENV_PY, [_VENV_PY, *sys.argv])` (line 57).

- `_VENV_PY` is hardcoded: `os.path.join(_SKILL_ROOT, ".venv", "bin", "python3")` (line 35) — based on the skill installation directory, not user input.
- `sys.argv` is the current script's argument vector; the re-exec preserves the operator's original invocation.
- The env var itself controls whether re-exec should be skipped (loop guard). Setting it to "1" disables re-exec; any other value or absence allows it.

The re-exec mechanism ensures the correct Python version runs — this is the tool's designed purpose.

---

### Input #60 — Env: API key env vars (preflight.py:254-259)

**SAFE** — Only presence/absence is checked. `os.environ.get(name)` (line 287 of `check_backend_isolation()`) tests whether the variable is set. Values are never read, logged, or passed to any sink. The check reports which env var NAMES are set (line 291: `", ".join(leaked)`) but never exposes their values. Fails the preflight check when any cloud LLM key is set — this is a security enforcement, not a vulnerability.

---

## Shell Script Attack Surface — Cross-reference with Assigned Inputs

The partition data notes several shell script issues (SH-1 through SH-4). Only SH-1 maps to an assigned input (#49 `--fork-org`). Assessment of the others for completeness:

- **SH-2** (JSON injection in clone_repo.sh:96-108, check_repo_access.sh:23): `${FORK_FULL}` and `${OWNER_REPO}` interpolated into double-quoted JSON echo strings. JSON-special characters (`"`, `\`) in these values could break out of the JSON string. **Not an INJ-class injection sink** (echo to stdout, not a dangerous sink). Cross-class: information integrity concern (CWE-116 output encoding), but no code execution or data exfiltration.
- **SH-3** (install.sh:65-70): install.sh is NOT in my assigned file scope.
- **SH-4** (setup_worktree.sh:107): `BASE_BRANCH` is positional arg #3. When omitted, auto-detected from git refs (lines 70-84) — not user-controlled. When provided, it flows into `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` inside a quoted string — no word-splitting injection. `BASE_BRANCH` is NOT in my assigned inputs.

---

## Absent-Input Analysis (Conditional Validation Bypass)

Evaluated all assigned inputs for fail-open behavior when absent:

- **#40 `--repo-root`/`--work-dir`/`--findings`**: argparse `required=True` — script exits with error if absent. Fail-closed.
- **#47 `GRAPHIFY_PARALLEL`**: `os.environ.get("GRAPHIFY_PARALLEL", "")` — defaults to empty string → sequential mode on macOS, parallel elsewhere. Not security-critical. No bypass.
- **#49 `--fork-org`**: Optional flag in `while` loop. When absent, `FORK_ORG=""` → `FORK_TARGET=""` → fork targets user's personal account (line 50: `$(gh api user --jq '.login')`). No security check bypassed.
- **#54-57 File inputs**: Loaded by path from CLI args. If path is invalid/missing, `_load_json` returns `{}` (non-strict) or raises `GateInputError` (strict mode, run-gates.py:267). Fail-closed on `--result` (strict), best-effort on `--sidecar`.
- **#58 `--branch`**: argparse `required=True` in check-scope.py — fail-closed.
- **#59 `VULNFIX_SKILL_REEXEC`**: Absence → re-exec proceeds if venv exists and interpreter mismatches. This is the designed behavior (first run triggers re-exec). No security bypass.
- **#60 API key env vars**: Absence → check passes (line 296: "All local checks passed"). Absence is the desired state. No bypass.

**No conditional validation bypass found.**

---

## Summary

| # | Input | Disposition | Detail |
|---|---|---|---|
| 40 | CLI args build_graph.py | DESIGN-INTENT | Local CLI file operations for graph building |
| 41 | CLI args various scripts | DESIGN-INTENT | All subprocess calls use list-form argv |
| 47 | Env GRAPHIFY_PARALLEL | SAFE | Boolean comparison only, no sink reached |
| 49 | CLI --fork-org | **CANDIDATE** VULN-007 | CWE-78: Unquoted $FORK_TARGET → argument injection into `gh repo fork` |
| 54 | File: PR body markdown | NO-MATCH | Body content not processed in assigned file scope |
| 55 | File: result.json | NO-MATCH | JSON values reach list-form argv only |
| 56 | File: unified diff | NO-MATCH | Consumed by scripts outside assigned scope |
| 57 | File: sweep-patterns.md | DESIGN-INTENT | Regex scanning is the tool's designed function |
| 58 | CLI --branch | DESIGN-INTENT | Validated ref used as git arg in list-form subprocess |
| 59 | Env VULNFIX_SKILL_REEXEC | DESIGN-INTENT | Loop guard for interpreter re-exec |
| 60 | Env API keys | SAFE | Only presence checked, values never used |
