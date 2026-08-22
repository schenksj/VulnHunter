# Phase 3d: Sweep Verification Results

## Sweep Summary Table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| CWE-78: Unquoted multi-token shell variable expansion in command argv | `$FORK_TARGET` / `$[A-Z_]+` unquoted in `.sh` | 1 | 0 | 1 (VULN-001 itself) | 0 | 0 |
| CWE-367: `threading.Timer` + `nonlocal` cross-thread write without Lock | `threading.Timer` / `nonlocal` in `.py` | 3 | 0 | 1 (VULN-002 itself) | 2 | 0 |

---

## VULN-001 Sweep: CWE-78 Argument Injection via Unquoted Shell Variables

**Root cause:** Shell variable constructed from multiple tokens (e.g., `FOO="--flag $BAR"`) expanded unquoted in a command invocation, causing word-splitting that injects additional argv elements.

**Source pattern:** Variable assignment concatenating flags: `VAR="--flag $OTHER"`
**Sink pattern:** Unquoted `$VAR` in command argument position (not inside `"..."`)

### Grep results across all `.sh` files

Files scanned: `install.sh`, `uninstall.sh`, `bin/install_codex.sh`, `vulnhunter-fix/scripts/clone_repo.sh`, `vulnhunter-fix/scripts/detect_mode.sh`, `vulnhunter-fix/scripts/check_repo_access.sh`, `vulnhunter-fix/scripts/setup_worktree.sh`

### Per-instance triage

1. **`vulnhunter-fix/scripts/clone_repo.sh:40`** — Source: `FORK_TARGET="--org $FORK_ORG"`
   - Multi-token construction from `--fork-org` CLI argument.
   - **Sink:** Line 44: `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false`
   - `$FORK_TARGET` is unquoted → word-splits into `--org` + `<value>`; if `<value>` contains spaces or shell metacharacters, additional tokens are injected.
   - **Verdict: CONFIRMED — VULN-001 (already reported)**

2. **All other variable expansions** across `install.sh`, `uninstall.sh`, `bin/install_codex.sh`, `detect_mode.sh`, `check_repo_access.sh`, `setup_worktree.sh`:
   - Every `$VAR` expansion is either inside `"..."` (quoted), in a `[ -n "$VAR" ]` test (quoted), in an `echo` argument (no argv injection risk), or in a `case` expression.
   - No other variable is constructed from multiple tokens to be later expanded unquoted.
   - **Verdict: MITIGATED — quoted or benign context**

### Sweep conclusion for VULN-001

Only one instance of the root cause pattern exists in the codebase. No additional CANDIDATE instances found. **Remaining: 0.**

---

## VULN-002 Sweep: CWE-367 Race on Shared Cross-Thread State

**Root cause:** Background thread (`threading.Timer` callback) writes to a `nonlocal` boolean while the main thread reads/writes the same variable without any `threading.Lock` or `threading.Event` synchronization.

**Source pattern:** `threading.Timer(...)` or `threading.Thread(...)` combined with `nonlocal` on a mutable flag.
**Sink pattern:** Same `nonlocal` variable read in main thread after `timer.cancel()`.

### Grep results across all `.py` files

### Per-instance triage

1. **`harness/local_harness/scan.py:227-265`** — Source: `nonlocal timed_out` in `_kill_on_timeout` (line 230), written to `True` in Timer callback (line 231). Main thread reads `timed_out` at line 262 and writes `timed_out = False` at line 263.
   - Timer fires in background thread, sets `timed_out = True`.
   - Main thread reads `timed_out` — ordering race between `timer.cancel()` (line 255) and the Timer callback's write.
   - No `threading.Lock` or `threading.Event` protects the access.
   - **Verdict: CONFIRMED — VULN-002 (already reported)**

2. **`vulnhunter-agent/tests/test_verify_refs.py:131-135`** — Source: `called = False` (line 131), `nonlocal called` in async mock function (lines 134-135).
   - This is an `async` coroutine mock pattern, NOT a threading context.
   - Python async coroutines are cooperatively scheduled on a single thread — no race window.
   - **Verdict: MITIGATED — not a threading context; async cooperative scheduling eliminates the race**

3. **`vulnhunter_VULNHUNT_RESULTS_2026-07-19-MOCK01/poc/poc-VULN-002.py`** — PoC file recreated from the finding, not production code.
   - **Verdict: DEV-ONLY — PoC reproduction, not codebase source**

### No additional `threading.Timer`, `threading.Thread`, or shared-state-without-lock patterns found

- Only one file (`harness/local_harness/scan.py`) imports and uses `threading` in production code.
- No `vulnhunter-agent/agent/*.py` files use threading.
- All module-level `_CONSTANT` variables are immutable (compiled regexes, frozensets, tuples, string constants) — not mutable shared state.

### Sweep conclusion for VULN-002

Only one instance of the root cause pattern exists in production code. No additional CANDIDATE instances found. **Remaining: 0.**

---

## Final Verdict

Both root causes have been fully enumerated. All instances are accounted for — confirmed findings, mitigated patterns, or dev-only artifacts. **No unaccounted (Remaining > 0) instances exist.** The sweep is clean and no additional candidates need to enter the pipeline.
