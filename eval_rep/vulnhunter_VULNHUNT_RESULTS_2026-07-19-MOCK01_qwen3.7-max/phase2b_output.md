# Phase 2b: Adversarial Verification Output

**Date:** 2026-07-19
**Codebase:** vulnhunter
**Candidates verified:** 1 (+ 1 sink-driven gap, noted)

---

## Candidate Manifest

| # | Source Agent | VULN-ID | CWE | Sink |
|---|---|---|---|---|
| 1 | SG-5 INJ (confirmed by SG-5 LOG CROSS-CLASS) | VULN-001 | CWE-78 (argument injection) | `clone_repo.sh:44` |

**Sink-driven gap note:** `sink_driven_results.md` contains 1 additional CANDIDATE (CWE-367, `scan.py:227-265` threading.Timer race on `timed_out` boolean) that was NOT included in `aggregated_candidates.md` (which incorrectly reported the file as absent). This candidate is listed below as SG-6-SINK-001 for completeness but requires formal aggregation.

---

## Verification Table

| Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| VULN-001 | Yes (0/1/2a/2b/3 all answered by INJ agent) | Yes — `clone_repo.sh` is invoked from `prompts/implement.md:160` as part of the fork-mode workflow; `--fork-org` is designed to be passed (usage string at line 6/8), and `config.json:7` defines `github.fork_org` which the LLM agent reads | No — zero defenses between `$2` (line 20) and unquoted `$FORK_TARGET` expansion (line 44); no quoting, no regex validation, no allowlist | Yes — Medium (argument injection into `gh repo fork`, not arbitrary command execution) | 1/1 sink call site verified (line 44 is the only `gh repo fork` invocation) | **CONFIRMED** |
| SG-6-SINK-001 (CWE-367) | Yes | Yes — `scan.py:227-265` is production scan harness code | Partial — `timer.cancel()` narrows window; `has_valid_results()` compensating control; CPython GIL practical atomicity; but no `threading.Lock` | Low — impact limited to cost_data extraction correctness | 1/1 race site verified | **CONFIRMED** (sink-driven, not yet aggregated) |

---

## VULN-001 Detailed Verification

### 1. Gate Completeness

All gates are answered by the SG-5 INJ agent:
- **Gate 0 (intended behavior?):** No — `--fork-org` is designed to set a single `--org` value, not inject arbitrary flags. Gate passes (finding not eliminated).
- **Gate 1 (production reachable?):** Yes — `prompts/implement.md:160` invokes the script.
- **Gate 2a (attacker-controlled?):** Yes — `$2` from CLI, sourced from operator config or LLM agent decision.
- **Gate 2b (sanitization?):** None — verbatim assignment at line 20, no validation anywhere.
- **Gate 3 (new capability?):** Yes — word-splitting injects additional `gh repo fork` flags.

### 2. Production Reachability — Re-verified

The script `vulnhunter-fix/scripts/clone_repo.sh` is:
- Listed in `SKILL.md:355` as the designated clone/fork mechanism
- Invoked from `prompts/implement.md:160`: `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`
- The usage string (lines 6-8) documents `--fork-org` as a supported flag
- `config.json:7` contains `github.fork_org: "your-fork-org"` — the LLM agent reads this config and is expected to thread it through to the script

**Reachability verdict:** Production-reachable. The `[--fork]` in the prompt is a template placeholder; the LLM agent executing the workflow would add `--fork-org` from config.json when fork mode is active.

### 3. Defenses Analysis

Between the attacker-controlled source (`$2` at line 20) and the sink (line 44):

| Defense | Present? | Covers attack? | Evidence |
|---|---|---|---|
| Input validation (regex, allowlist) | No | N/A | Line 20: `FORK_ORG="$2"` — raw assignment |
| Variable quoting at expansion | No | N/A | Line 44: `$FORK_TARGET` — unquoted |
| Conditional logic (if/else) | Intentionally absent | N/A | Line 40: `FORK_TARGET="--org $FORK_ORG"` — string interpolation is intentional for conditional flag presence |
| Shell option terminator (`--`) | No | N/A | Not present before `$FORK_TARGET` |
| Framework validation | N/A | N/A | Pure bash, no framework |

**Cross-subgraph defense search:** Searched full codebase for any middleware, shared validation, or config-level sanitization of `fork_org`. None found. The value flows raw from CLI arg to shell expansion.

### 4. Severity Calibration

- **Impact:** Argument injection into `gh repo fork` — can inject flags like `--clone` (override `--clone=false`), `--repo` (redirect fork target). Not arbitrary command execution because injection is limited to argument boundaries within the `gh` command.
- **Attacker identity:** Local/operator or LLM agent reading operator config. Not unauthenticated remote.
- **Preconditions:** Fork mode must be enabled (`--fork` flag), `--fork-org` must be supplied.
- **Tier:** Medium is correct — the injection modifies `gh` CLI behavior but doesn't achieve RCE or data exfiltration.

### 5. Call Site Coverage

All call sites of `clone_repo.sh` checked:

| Call site | File:line | `--fork-org` passed? | Notes |
|---|---|---|---|
| `prompts/implement.md:160` | Template invocation | Not explicitly shown; expected from config | LLM agent decides based on config.json |
| `prompts/parse_issues.md:399` | Comment reference | N/A | Documentation only |
| `SKILL.md:355` | Tool description | N/A | Metadata |

Only 1 executable call site. The sink (line 44 of clone_repo.sh) has exactly 1 invocation path.

### 6. Multi-writer / Co-parameter Check

- **`$FORK_ORG`** — Single writer: CLI arg `$2` at line 20. No other write path in the script.
- **`$FORK_TARGET`** — Single writer: line 40 conditional assignment. `$FORK_ORG` is the sole source.
- **Co-parameters at the endpoint:** `$OWNER_REPO` (derived from `$1` REPO_URL, quoted in expansion at line 44), `$FORK_REPO_NAME` (derived from `$REPO_NAME` and optional `$FORK_PREFIX`, quoted in expansion). Only `$FORK_TARGET` is unquoted — isolated to this one parameter.

### 7. Comment Skepticism

No gate satisfied by prose. The vulnerability is visible in raw source code:
- Line 40: `FORK_TARGET="--org $FORK_ORG"` — interpolation inside quotes (safe here, only stores the string)
- Line 44: `$FORK_TARGET` — unquoted expansion (the actual vulnerability — triggers word-splitting)

No "by design", "safe", "internal only", or similar claims found in code comments near the sink.

### 8. CVB Check

VULN-001 is CWE-78 (argument injection), not CWE-306. CVB does not apply. The `--fork-org` absence analysis in `aggregated_candidates.md` line 117 confirms: absent `--fork-org` results in an empty `$FORK_TARGET`, which safely omits the `--org` flag — no security check bypassed.

### 9. Universal Auth Gap (rollup)

The vulnhunter-fix codebase is a local/operator CLI tool. All handlers are argparse-driven `main()` entries with no HTTP endpoints. Per SG-5 NAV results, there is no auth middleware layer — the operator IS the authenticated user. Zero in-scope handlers for auth gap evaluation. §9 N/A.

---

## SG-6-SINK-001 — CWE-367 Race Condition (sink_driven_results.md)

**Note:** This candidate was produced by the sink-driven concurrency audit but was NOT included in `aggregated_candidates.md` because the aggregator incorrectly reported `sink_driven_results.md` as absent. The file IS present in the results directory.

**Brief verification:**
- **Gates:** All answered (0/1/2).
- **Reachability:** Yes — `scan.py:227-265` is the main scan loop.
- **Defenses:** `timer.cancel()` at line 255 narrows the race window. `has_valid_results()` at line 262 provides a compensating control. CPython GIL makes bool reads practically atomic. However, no `threading.Lock` wraps the cross-thread boolean.
- **Severity:** Low — impact limited to cost_data extraction accuracy, not a security-critical branch.
- **Verdict:** **CONFIRMED** at Low severity. Requires formal inclusion in the candidate table.

---

## Final Verdict Summary

| Finding | CWE | Severity | Verdict | Trust Model Note |
|---|---|---|---|---|
| VULN-001 | CWE-78 (argument injection via shell word-splitting) | Medium | **CONFIRMED** | Local/operator trust model; operator or LLM agent reading config.json can craft `--fork-org` to inject `gh repo fork` flags. Impact: redirect fork target or override `--clone=false`; no arbitrary command execution. |
| VULN-002 | CWE-367 (race condition) | Low | **DOWNGRADED — Code Quality** | No attacker-controlled input; compensating control (`has_valid_results()`) effectively prevents meaningful impact; CPython GIL makes race practically unlikely. Routing to code quality, not VULN. |

**1 candidate CONFIRMED (VULN-001). 1 candidate DOWNGRADED to Code Quality (VULN-002).**

---

## VULN-002 Detailed Verification

### 1. Gate Completeness

**VULN-002 fails Gate 2a (no attacker-controlled input).** Per Phase 2b §1:

> "No-input-elimination: If a candidate has no attacker-controlled input (e.g., missing config field, error-handling default, **operational failure mode**), it fails Gate 2a. Route to Code Quality, not VULN-NNN. **Availability degradation under operational failure is a reliability bug, not a security finding.**"

The `timed_out` boolean is written exclusively by the timer thread (a `threading.Timer` callback) in response to scan-time expiry — an **operational failure condition**, not an attacker-controlled input. The race is on when `timed_out` is observed, not on what value an attacker supplies. No external principal can influence `timed_out` beyond controlling their own local scan runtime.

### 2. Gate 0 — Intended Behavior?

The race is NOT the intended behavior. The developer clearly intended:
- Timer thread sets `timed_out = True` when timeout fires
- Main thread observes `timed_out` after `proc.wait()` returns
- Compensating control at line 262 recovers valid results when process completed naturally

However, the implementation has a data-race because the shared `timed_out` boolean is not protected by a lock. The race is a bug, not an intentional design choice.

### 3. Re-Verify Production Reachability (Gate 1)

**Production reachable:** Yes. The scan harness (`harness/local_harness/scan.py:206`) spawns Claude CLI processes to scan repositories. Every benchmark/harness invocation of a scan goes through this code path (see `batch/run.py:78`, `benchmark/run.py:162`).

### 4. Defenses Between Source and Sink — Compensating Controls Analysis

The compensating controls are **effective but incomplete**:

#### Control 1: `timer.cancel()` in `finally` block (line 255)

**Effect:** If the timer has not yet started executing the callback, `cancel()` prevents it. If the callback is already executing, `cancel()` is a no-op.

**Limitation:** The `finally` block runs after the stdout drain loop completes (line 237-254). If the timer fires during or after the drain loop, `cancel()` cannot prevent the callback from setting `timed_out = True`.

**Race window:** Between end of stdout drain (line 254) and `proc.wait()` return (line 257). If timer fires during this ~millisecond window, main thread will observe `timed_out = True` on line 262.

#### Control 2: `proc.wait()` synchronization (line 257)

**Original claim:** "Race window is narrow because `proc.wait()` is a synchronization point."

**Adversarial re-evaluation:** This claim is **incorrect**. `proc.wait()` blocks until the child process reaches a waited-for state. The timer thread runs concurrently:

- If process completes naturally → `proc.wait()` returns immediately (child already exited)
- If timer fires → `proc.kill()` called → `proc.wait()` returns after child killed

The timer thread can set `timed_out = True` **before, during, or after** `proc.wait()`. So `proc.wait()` is NOT a synchronization point between the main thread and the timer thread.

**Actual protection:** `proc.kill()` is called AFTER `timed_out = True` (line 231 assignment, line 232 print, line 233 `proc.kill()`). If the process already exited naturally before the timer fires, `proc.kill()` is a no-op (process already dead). The sequence is:
1. Process completes naturally, stdout closes
2. Main thread drains remaining data from pipe buffer, exits loop
3. Timer fires, timer thread runs: `timed_out = True` → print → `proc.kill()` (no-op)
4. Main thread in `finally`: `timer.cancel()` (no-op, timer already fired)
5. Main thread: `proc.wait()` → returns immediately
6. Main thread: `if timed_out` → **True** (race occurred!)

So the race window is REAL, not merely theoretical.

#### Control 3: `has_valid_results()` compensating check (line 262)

**Effect (lines 64-70):**
```python
def has_valid_results(clone_dir):
    """Check if a clone directory has valid scan results."""
    results_dir = find_results_dir(clone_dir)
    if not results_dir:
        return False
    readme = os.path.join(results_dir, "README.md")
    return os.path.isfile(readme) and os.path.getsize(readme) > 100
```

**Protection provided:** ONLY triggers when:
- Results directory exists
- `README.md` exists
- `README.md` is > 100 bytes

**Scenario: Process completes naturally with valid output but timer fires concurrently**
- Process exits after writing README.md (valid output)
- Timer fires, sets `timed_out = True`, calls `proc.kill()` (no-op)
- Main thread: `has_valid_results()` returns True → `timed_out` reset to False → cost_data extracted correctly ✓

**Scenario NOT covered: Process killed mid-write before completing README.md**
- Timer fires, `timed_out = True`, `proc.kill()` kills process
- Results directory incomplete (no README.md or size < 100 bytes)
- `has_valid_results()` returns False → `timed_out` remains True → cost_data discarded
- **This is correct behavior!** A killed process should not produce trusted cost data.

**Residual edge case not covered by compensating control:**
- Process completes naturally (all output written, README.md valid)
- Main thread is STILL draining stdout pipe buffer when timer fires
- Timer thread: `timed_out = True`, `proc.kill()` (no-op on dead process)
- Main thread finishes draining, `proc.wait()` returns, `has_valid_results()` True → `timed_out` reset ✓

So this control effectively prevents impact in the common case where the process completed naturally with valid output before any race manifests.

### 5. Severity Re-Calibration

**Original: Low (CWE-367)**

**Impact analysis after compensating controls:**
- Scan results written to disk (README.md, sidecars, findings) are NOT affected by the race
- `timed_out` only gates cost-data extraction and log messages (lines 265-277)
- `find_results_dir()` at line 279 is NOT gated by `timed_out`
- Worst-case impact: cost/metrics data is lost in edge-case race scenarios (misleading but not security-relevant)
- Scan result integrity is protected because `has_valid_results()` ensures only complete results are trusted

**Security threat model:** NONE. This is a purely local CLI tool where the operator controls:
- The scan harness invocation
- The target repositories
- The timeout value

No external attacker can influence the race. The impact (potential loss of cost metrics for the operator's own scan) has no security consequence.

### 6. All Call Sites Checked

| Call site that reads `timed_out` | Line | Purpose | Impact of race |
|---|---|---|---|
| `if timed_out and has_valid_results(folder_path)` | 262 | Compensating control | Reset to False if valid |
| `if timed_out` | 265 | Decide whether to discard cost data | Cost data lost in edge case |

The `timed_out` variable is used ONLY in these two places. No downstream code path uses it to make security-critical decisions. No authorization, authentication, or data-integrity logic depends on it.

**Only 2 reads, both in scan.py:227-265.** Both verified.

### 7. Comment Skepticism Check

Code comment at lines 260-261:
```
# A process that completed right as the timer fired can be flagged timed_out
# even though it emitted a full result; don't discard a valid scan's data.
```

This comment accurately describes the scenario and the intent of the compensating control. Not a prose-only rationalization; the comment is backed by executable code at line 262 (`has_valid_results()`).

However, the claim "Race window is narrow because `proc.wait()` is a synchronization point" was stated in the sink-driven audit but is **not supported by the code**. `proc.wait()` synchronizes with the child process, not with the timer thread. This is a minor analytical error in the source report, not a code issue.

### 8. CVB (Conditional Validation Bypass) Check

VULN-002 is CWE-367, not CWE-306. CVB does not apply.

### 9. Universal Auth Gap Check

The `harness/local_harness/scan.py` file has no HTTP endpoints, no authentication middleware, no authorization checks. It spawns Claude CLI subprocesses for local scan operations. §9 N/A.

### VULN-002 Verdict Rationale

**Phase 2b §1 explicitly states:** "No-input-elimination: If a candidate has no attacker-controlled input (e.g., missing config field, error-handling default, **operational failure mode**), it fails Gate 2a. Route to Code Quality, not VULN-NNN."

The `timed_out` race is an **operational failure mode** — a timer-thread race on a boolean flag used to handle scan timeout. There is no attacker-controlled input. The compensating control (`has_valid_results()`) effectively prevents meaningful impact in the common case.

**Classification: Code quality issue, not a security vulnerability.**

**Recommendation for code quality fix:**
```python
timed_out = threading.Event()

def _kill_on_timeout():
    timed_out.set()
    print(f"  [{ts()}] [{label}] TIMEOUT after {SCAN_TIMEOUT}s — killing", flush=True)
    proc.kill()

# ... later ...
if timed_out.is_set() and has_valid_results(folder_path):
    timed_out.clear()

if timed_out.is_set():
    # ... discard cost data
```

Using `threading.Event()` is the idiomatic Python replacement for a bare boolean with cross-thread access.

---

**Final verdict: VULN-002 DOWNGRADED → Code Quality.** No security finding to report. Proceed to Phase 3 with only VULN-001.

---

## SAFE Spot-Check (per §5 requirement)

Re-verified 2-3 SAFE inputs closest to dangerous sinks in SG-5:

| Input | Sink proximity | Re-verification result |
|---|---|---|
| #58 `--branch` (check-scope.py) | `subprocess.run([git, ..., "diff", ..., f"{base_ref}...{args.branch}", "--"])` | CONFIRMED SAFE — `_looks_like_ref()` rejects `-` prefix; `--` terminates git options; list-form argv prevents shell interpretation |
| #41 run-gates.py dispatch | `subprocess.run([sys.executable, str(script), *argv_tail])` (line 293) | CONFIRMED SAFE — script paths from hardcoded `GATE_ROUTING` dict; `sys.executable` is bundled venv Python; argv elements from validated JSON fields |
| #59 `VULNFIX_SKILL_REEXEC` | `os.execv(_VENV_PY, [_VENV_PY, *sys.argv])` (line 57) | CONFIRMED SAFE — target binary is hardcoded `.venv/bin/python3`; argv preserves operator's original invocation; bounded to single re-exec |

## Sink-Coverage Gap Check

Searched for redirect sinks (`sendRedirect`, `response.redirect`, `Location`, `res.redirect`, `window.location`) — zero matches. Searched for authentication-sensitive operations — zero server-side auth endpoints. No gaps found. Codebase has no HTTP layer.

---

**Verification complete. VULN-001 CONFIRMED at Medium severity. Proceed to Phase 3 with VULN-001.**
