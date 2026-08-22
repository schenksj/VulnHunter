# SG-6a — INJ trace results (fix gate dispatch chain)

Partition: `vulnhunter-fix/scripts/` — `run-gates.py` + 7 dispatched gate scripts.
Class group: INJ (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
Mode: read-only static analysis (Grep/Read only; no execution, no dependency install).

## Disposition summary

| # | Disposition | Sink | Class |
|---|---|---|---|
| 65 | **CANDIDATE** | `run-gates.py:88` → `check-scope.py:55-59` | CWE-88 argument injection |
| 65 | SAFE (secondary paths) | gates 2/5/6/7 argv builders | fail-closed, see below |
| 69 | **CANDIDATE** | `validate-verification.py:100-107` | CWE-22 path traversal |
| 72 | SAFE | body regex parsers | no INJ sink; regex → stderr only |
| 73 | SAFE | diff regex parsers | no INJ sink; regex → stdout JSON only |
| 77 | NO-MATCH / DESIGN-INTENT | `_skill_bootstrap.py:52-57` | exec target not attacker-derived |

---

## [VULN-601] Argument injection: LLM-authored `result.json` fields become gate-script argv without `--` separator

- **Input**: #65 — `result["files_modified"]` / `result["test_file"]` read from the worker
  result JSON (LLM-authored, trust **M**, derived from untrusted repo content via AP-A).
- **Class**: CWE-88 (Argument Injection) — leading to Gate 3 (scope) neutralization.
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/run-gates.py:85-91`, consumed at
  `vulnhunter-fix/scripts/check-scope.py:55-59`
- **Gate 0 (intended behavior?)**: NOT design intent. `run-gates.py` is a *security
  gate orchestrator*; the whole point of Gate 3 is to mechanically constrain what the
  model claims. Letting the model's own artifact reconfigure the checker's runtime
  parameters is validation being conditionally skipped, not a feature. Gate 0 does not
  apply (shared file: "a feature that optionally disables validation is a vulnerability
  in the validation").
- **Gate 1 (reachable?)**: Reachable. `run-gates.py` is EP-11, the mandated pre-delivery
  gate runner (`references/remediation-rigor.md:127`: "runs all 7 gates ... before any
  `gh` call"). `_build_gate3_invocations` is registered in `GATE_ROUTING["gate3_scope"]`
  (`run-gates.py:172-176`) and `gate3_scope` is in `REQUIRED_GATES` (`run-gates.py:211`),
  so it runs on every invocation. Production, not dead code.
- **Gate 2a (attacker-controlled?)**: Yes. `--result` points at the worker's
  `result.json`, written by the fixer LLM whose context is the untrusted target
  repository (AP-A). `run-gates.py:267` loads it with `json.loads` only — **no JSON
  Schema validation**. `references/result-schema.json:137-140` does declare
  `files_modified` as `array/string/minLength:1`, but (a) `run-gates.py` never invokes
  `validate-result.py`, and (b) even under that schema `"--repo-root"` is a perfectly
  valid string. Origin trace: untrusted repo content → LLM → `result.json` →
  `ctx.result` (`run-gates.py:277-283`) → `files` (`:85`) → argv (`:88`) →
  `subprocess.run` (`:293`).
- **Gate 2b (sanitization?)**: **None.** `run-gates.py:88` splats the list directly:
  `args = ["--repo-root", str(ctx.repo_root), "--branch", ctx.branch, "--files-modified", *files]`.
  There is no `--` end-of-options separator, no leading-`-` rejection, and no
  path-shape validation. The comment at `run-gates.py:232-235` asserts "Any user input
  is argparse-validated inside the gate scripts" — that is false for this path:
  `check-scope.py:88` declares `--files-modified` as `nargs="*"`, which **terminates on
  the first token beginning with `-`** and hands the remainder back to argparse as
  options. `check-scope.py:23-25 _looks_like_ref` only guards `--branch`/`--base-ref`,
  and is itself broken — `".." not in value.split("..", 1)[0]` is a tautology (the
  prefix before the first `..` can never contain `..`), so the `..` half of that guard
  never fires.
- **Gate 3 (new capability?)**: Attacker gains **control of `check-scope.py`'s runtime
  parameters**, which the scope gate's own inputs do not otherwise grant:
  - `files_modified: ["src/real.py", "--repo-root", "/path/to/other/checkout"]` →
    argparse's last-wins semantics make `args.repo_root` the injected path, so
    `check-scope.py:56-58` executes `git -C <attacker-chosen dir> diff --name-only
    main...<branch>`. Pointed at any repo where that ref pair yields an empty diff,
    `diff_files` is empty (`check-scope.py:64`), `unexpected` is empty (`:69`), and the
    gate **returns 0** — passing while the real delivery branch contains arbitrary
    out-of-scope files. The gate is not merely lenient; it inspects the wrong repository.
  - `--base-ref` can likewise be redirected to a ref of the attacker's choosing
    (the `..` half of `_looks_like_ref` is inert), collapsing the three-dot diff.
  - Directory-existence oracle: the injected `-C` path distinguishes existing git
    repos (rc 0/1) from non-repos (rc 2) in the JSON that `run-gates.py:314` prints.
  This is *not* pre-authorized by the baseline. Per `_common.md`, AP-A's baseline is
  "can publish repository content the operator chooses to scan" — it does not include
  steering the gate runner's subprocess arguments or executing git against a directory
  outside the worktree. The related-but-distinct point that `files_modified` is itself
  the allowlist does not eliminate this: those are two different failure modes with two
  different fixes (schema/content validation vs. argv separation), so per the shared
  file's separate-findings test they are distinct.
- **Entry Point**: EP-11 `python3 scripts/run-gates.py --pr-body ... --result <result.json>
  --branch ... --repo-root ...`, run before every `gh pr create`.
- **Data Flow**:
  1. Untrusted repo content → fixer LLM (AP-A) → writes `result.json`
  2. `run-gates.py:267` `_load_json(Path(args.result), strict=True)` — parse only, no schema
  3. `run-gates.py:277-283` → `GateContext.result`
  4. `run-gates.py:85` `files = ctx.result.get("files_modified") or []`
  5. `run-gates.py:88` `args = [..., "--files-modified", *files]`  ← **no `--` separator**
  6. `run-gates.py:293` `subprocess.run([sys.executable, str(script), *argv_tail])`
  7. `check-scope.py:88` `nargs="*"` stops at the first `-`-prefixed token; remainder
     re-parsed as options (last occurrence of `--repo-root` wins)
  8. `check-scope.py:55-59` `git -C args.repo_root diff --name-only f"{base_ref}...{branch}" --`
- **Root Cause**: Model-authored JSON values are splatted into a child process's argv
  with no `--` end-of-options marker and no leading-`-` / path-shape validation, while
  the receiving parser uses `nargs="*"` (greedy-until-option) semantics.
- **Exploitability**: Practical and single-shot — one crafted array element in
  `result.json`. No shell is involved (`subprocess.run` with a list, no `shell=True`),
  so this is argv smuggling into the gate script's option namespace, not OS command
  injection.
- **Suggested fix**: insert `"--"` before `*files` and reject any element matching
  `^-` or containing `..`; validate `result.json` against `references/result-schema.json`
  at `run-gates.py:267` with a `pattern` tightened to repo-relative paths.

### SAFE — the other argv builders (same input #65)

Traced all six remaining builders; each fails **closed** on injected option-like values,
so no candidate:
- `_build_gate2_invocations` (`run-gates.py:71-76`): `--tier` is `choices=("FULL",
  "MITIGATION","WORKAROUND")` (`check-body-completeness.py:149`) → non-member exits 2;
  `--status` is free-form but an option-like value makes argparse error with "expected
  one argument" → rc 2 → `all_pass` False (`run-gates.py:313`). `--enforce-strings`
  content is hardcoded (`run-gates.py:69`).
- `_build_gate5_invocations` (`:111-119`): sidecar values pass through `str()` into
  `--files-grouped`/`--files-split`, declared `type=int` (`anti-merge-check.py:39-42`);
  any non-integer → rc 2. Negatives explicitly rejected at `anti-merge-check.py:52-60`.
- `_build_gate1/4/6/7`: argv derived only from operator-supplied CLI paths
  (`--pr-body`, `--issue-body`, `--repo-root`, `--sidecars-dir`, `--default-branch`),
  trust AP-C — same privilege as running the binary.

*(Noted for the NAV agent, outside INJ scope: `_build_gate5_invocations` returns `[]`
when the model's sidecar omits `anti_merge` (`run-gates.py:108-110`), and `gate5_anti_merge`
is deliberately excluded from `REQUIRED_GATES` (`run-gates.py:208-215`) — so a
model-authored sidecar can silently switch Gate 5 off. That is a conditional-validation
/ fail-open shape, not an injection.)*
**CROSS-CLASS (input #65, `run-gates.py:108-110` + `:208-215`, suspected class: NAV — conditional validation bypass / fail-open gate.)**

---

## [VULN-602] Path traversal in verification-table citation resolution

- **Input**: #69 — `file` capture group from the citation regex applied to the
  LLM-authored PR body (`validate-verification.py:49`, extracted at `:95-96`).
- **Class**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory).
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:99-107`
  (`_check_citation_exists`), reached from `:262-266`.
- **Gate 0 (intended behavior?)**: NOT design intent. The docstring
  (`validate-verification.py:8`) states the contract explicitly: *"Cited files exist at
  the worktree path"*. Resolving a citation outside the worktree is the function failing
  its own stated purpose, not a feature. Gate 0 does not apply.
- **Gate 1 (reachable?)**: Reachable. Routed as `gate6_verification_table`
  (`run-gates.py:184-187`), listed in `REQUIRED_GATES` (`run-gates.py:214`), argv built
  by `_build_gate6_invocations` (`run-gates.py:132-137`). Also directly runnable via
  `main()` (`validate-verification.py:290-297`). Two production call paths.
- **Gate 2a (attacker-controlled?)**: Yes. `pr_body` is the model-generated PR body
  (trust **M**, derived from the untrusted target repo, AP-A; and per `_common.md` the
  body reaches GitHub where AP-B can influence surrounding content). Trace:
  PR body text → `validate.text` (`:235`) → `_parse_table` rows (`:56-73`) →
  `row[idx]` cell (`:262`) → `_extract_citations` (`:95-96`) → `file`.
- **Gate 2b (sanitization?)**: **None, and the one filter present is scope-mismatched.**
  `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` (`:49`) excludes only `:`, `(`, `)`.
  It permits `/`, `\`, `.`, `..`, and leading `/`. There is no `resolve()`, no
  `os.path.commonpath` containment check, and no `relative_to(worktree)` assertion
  anywhere between `:96` and `:100`. Two concrete bypasses of the "at the worktree"
  contract:
  - **Traversal**: `(../../../../etc/passwd:1)` → `worktree / "../../../../etc/passwd"`
    → `Path.is_file()` follows the `..` components → True.
  - **Absolute-path override**: `(/etc/passwd:1)` → `Path("/wt") / "/etc/passwd"`
    evaluates to `/etc/passwd`, because `pathlib` discards the left operand when the
    right operand is absolute. This needs no `..` at all.
  Per the shared file's sanitizer-sink match check, a format validator (this regex
  validates *shape*, not *containment*) does not clear a path sink → CANDIDATE, not SAFE.
- **Gate 3 (new capability?)**: Two concrete outcomes, neither in the AP-A/AP-B baseline
  of "publish repo content" / "post an issue comment":
  1. **Defeat of the citation-anchoring control (primary).** `:262-266` is the only
     mechanism binding a "yes" verdict cell to real code in the reviewed worktree.
     Any citation to a path guaranteed to exist on the operator's machine —
     `(/etc/hosts:1)`, `(../../../../etc/passwd:1)` — resolves True, so every `yes` cell
     in columns 3-6 passes with a fabricated citation and `validate` returns 0 (`:287`),
     making Gate 6 report pass. A fabricated verification table then ships to GitHub
     under the operator's identity.
  2. **Filesystem existence + line-count oracle outside the worktree.** `:104-105`
     opens the resolved path and counts lines; the pass/fail of a citation with a chosen
     line number binary-searches the line count of any file the operator's user can read
     (e.g. `~/.ssh/known_hosts`, `~/.aws/credentials`). Errors surface on stderr at
     `:283-285` and land in `outcomes[key]["stderr"]`, which `run-gates.py:314` prints
     to stdout.
  No existing path grants either; the gate exists precisely to prevent (1).
- **Entry Point**: EP-11 `run-gates.py` gate 6; also
  `validate-verification.py <pr_body.md> --worktree <path>` standalone.
- **Data Flow**:
  1. Untrusted repo content → fixer LLM (AP-A) → PR body markdown
  2. `validate-verification.py:235` `text = pr_body.read_text(...)`
  3. `:240` `_parse_table(text)` → `rows`
  4. `:256-258` cell classified `yes` → `:262` `_extract_citations(row[idx])`
  5. `:96` `m.group(1)` — regex `[^:()]+` permits `/`, `.`, `..`, leading `/`
  6. `:263` `_check_citation_exists(worktree, file, line)`
  7. `:100` `p = worktree / file`  ← **traversal / absolute-path override**
  8. `:101` `p.is_file()`; `:104-105` `p.open(...)` and line count
- **Root Cause**: An untrusted, regex-extracted path fragment is joined to a base
  directory with `pathlib.Path.__truediv__` and used without normalizing the result or
  asserting containment within `worktree`.
- **Exploitability**: Trivial — a single table cell in the PR body. Read-only (existence
  + line count; contents are not echoed), which is why this is Medium rather than High.
- **Suggested fix**: after `p = worktree / file`, require
  `p.resolve().is_relative_to(worktree.resolve())` and reject `file` if
  `Path(file).is_absolute()` or `".." in Path(file).parts`.

---

## SAFE / NO-MATCH dispositions (with reasons)

### #72 — PR/issue body markdown → regex parsers — **SAFE (no INJ sink)**
Traced all five cited sites. Every one reads the body, applies read-only regexes, and
emits diagnostics to stderr plus an exit code. No capture is interpolated into a path,
argv, SQL/query string, URL, HTML, or eval:
- `check-body-completeness.py:102` — `_fence_ranges`/`_mask_fences`/`_find_section_content`
  (`:42-97`); heading regex is `re.escape`'d (`:88`) so body content cannot alter the
  pattern. Substring membership tests only (`:128-136`).
- `check-severity-mask.py:91` — `scan()`; `CRITICAL_RE` (`:61`) is a fixed pattern,
  matches feed only line-number arithmetic (`:96-101`).
- `check-idempotency.py:26` — `KEY_RE`/`REPORT_ID_RE` (`:20-21`) presence checks only.
- `validate_pr_body.py:107` — `_CLOSE_KEYWORD_RE` (`:44-47`) captures `(\d+)` and
  immediately `int()`s it (`:52`); digits only.
- `pr-body-check.py:103` — `BODY_PASSED_RE`/`BODY_COVERAGE_RE` (`:44-45`) capture
  numerics coerced to `int`/`float` (`:88-89`). (`_run_suite` at `:48-63` builds a
  fully hardcoded argv with `shutil.which("pytest")`; no body data reaches it.)
Regex-complexity note: `check-severity-mask.py:_matches_safe_phrase` (`:64-85`) is
O(matches × len(text)) — a body with a very large number of `critical` occurrences is
quadratic. Not reported: `run-gates.py:231-241` wraps every gate in a 60 s timeout that
returns `rc = -1`, and `run-gates.py:313` treats any non-zero rc as failure, so the
worst case **fails closed** with no security consequence.
Absent-input check: a missing/unreadable body yields rc 2 at
`check-body-completeness.py:104` / `check-idempotency.py:29`, i.e. gate failure — fail-closed.

### #73 — unified diff (stdin or file) → tier/crypto classifiers — **SAFE (no INJ sink)**
- `compute-completeness-tier.py:59,229` — `_read_diff` reads stdin or a path supplied by
  the operator's `--diff` CLI flag (AP-C); the *diff content* never becomes a path.
  Content is consumed only by `_diff_added_lines`/`_diff_removed_lines`/`_files_changed`
  (`:69-96`) and fixed signal regexes (`:98-176`); the result is a JSON dict printed to
  stdout (`:260`). `_files_changed` (`:89-96`) extracts filenames from `+++ b/...` but
  only appends them to a list used for `.endswith()` suffix tests (`:108,111`) — never
  opened, never joined to a base path.
- `crypto-trust-chain-checkers.py:120,353` — same shape. Diff content feeds
  `_token_present` (`:133-155`), which `re.escape`'s the *reference-YAML* term, not the
  diff; diff text is only the search subject. `_weak_key_parameter` (`:180-217`) and the
  transport/rotation checks (`:296-333`) are read-only regexes. YAML paths are module
  constants derived from `__file__` (`:33-35`), not from input. `--emit-sidecar`
  (`:366-367`) is embedded via `json.dumps`, which escapes.
No file write, no subprocess, no path join from diff content anywhere in either script.

### #77 — `VULNFIX_SKILL_REEXEC` → `os.execv` — **NO-MATCH for INJ (exec target not input-derived)**
`_skill_bootstrap.py:49-57`. Evaluated against the recon lead's fail-open question:
- The exec **target** `_VENV_PY` (`:35`) is derived purely from `os.path.abspath(__file__)`
  (`:33-34`) — an installed-tree path, not attacker input. `argv` is passed through
  unchanged (`:57`), so the env var introduces no new argv element.
- Setting `VULNFIX_SKILL_REEXEC=1` externally **suppresses** the re-exec. The consequence
  is that the script runs under the caller's `python3` instead of the bundled 3.11 venv,
  which (per the module docstring, `:8-13`) surfaces as `ModuleNotFoundError` on
  `rpds.rpds` / `jsonschema`. That is a crash, i.e. a non-zero exit → in
  `run-gates.py:313` a failing gate. **Fails closed**, not open.
- Writing the venv path is a filesystem-write capability against the operator's
  `$HOME/.claude/skills` tree, which `_common.md` places outside attacker control
  ("the operator's `$HOME` and installed skill tree").
- Gate 2a would fail regardless: the env var is AP-C (local operator / CI job
  definition), which `_common.md` scopes as "same privilege as running the binary."
Disposition: **NO-MATCH** for the INJ class group; also **DESIGN-INTENT** as a loop guard.

---

## Coverage confirmation

All five assigned inputs (#65, #69, #72, #73, #77) have a recorded disposition.
All 12 in-scope files under `vulnhunter-fix/scripts/` plus the shared node
`_skill_bootstrap.py` were read in full. Two files in the declared scope
(`validate_pr_body.py`, `pr-body-check.py`) are reached only via #72 and are dispositioned
there. No SQL, LDAP, XML/XXE, XSS/HTML-render, open-redirect, SSTI/eval, outbound-HTTP,
or file-upload sink exists anywhere in this partition — the only INJ-relevant sinks are
the `subprocess` argv construction (VULN-601) and the `Path` join (VULN-602).
