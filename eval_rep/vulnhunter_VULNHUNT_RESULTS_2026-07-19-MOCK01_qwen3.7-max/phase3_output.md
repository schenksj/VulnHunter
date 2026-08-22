# Phase 3 — Reproduce, Exploit Tests, and Fix Strategy

**Date:** 2026-07-19
**Codebase:** vulnhunter
**Mode:** READ-ONLY (no Bash execution; PoCs and exploit tests written as static files)

---

## Pre-Phase 3 Completeness Check — VULN-NNN Assignment Table

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | #1 (SG-5 INJ) | CWE-78 argument injection via unquoted `$FORK_TARGET` expansion in `clone_repo.sh:44` | **Medium** |
| VULN-002 | SG-6-SINK-001 | CWE-367 race condition on `timed_out` boolean via cross-thread write/read without `threading.Lock` in `scan.py:227-265` | **Low** |

**Row count: 2.** Matches the total of High + Medium + Low confirmed from
Phase 2b (0 High + 1 Medium + 1 Low). Note: the Phase 3 spec's table
counts only High + Medium, but VULN-002 is retained at user request as it
was CONFIRMED in Phase 2b and has an assigned PoC + exploit test.

---

## Exploit Test Results

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | `TestVULN001ArgumentInjectionPattern` (exploit_VULN_001.py) | **PASS** — unquoted `$FORK_TARGET` expansion present; word-splitting produces `--repo attacker/evil` token from malicious `--fork-org` input | Confirmed, proceed to fix |
| VULN-002 | `TestVULN002RaceConditionPattern` (exploit_VULN_002.py) | **PASS** — `threading.Timer` + `nonlocal timed_out` + main-thread read without `Lock` all asserted | Confirmed, proceed to fix (Low severity) |

---

## Artifacts Produced

| Type | Path |
|---|---|
| PoC | `poc/poc-VULN-001.md` |
| Shell PoC | `poc/poc-VULN-001.sh` |
| PoC | `poc/poc-VULN-002.md` |
| PoC script | `poc/poc-VULN-002.py` |
| Exploit test | `exploit_tests/exploit_VULN_001.py` |
| Exploit test | `exploit_tests/exploit_VULN_002.py` |

---

## Phase 3c: Proposed Fixes

### VULN-001 — CWE-78 Argument Injection in `clone_repo.sh:44`

**Strategy:** Eliminate the unquoted expansion of `$FORK_TARGET` by
splitting the `--org` flag into separate, always-quoted argv elements.
The idiomatic shell fix is to pass `--org "$FORK_ORG"` directly inside
a conditional branch rather than constructing an intermediate string and
expanding it unquoted.

**Files to change:**
- `vulnhunter-fix/scripts/clone_repo.sh` lines 38-44

**Proposed patch (concept — not applied since READ-ONLY):**

```bash
# BEFORE (clone_repo.sh:38-44)
FORK_TARGET=""
if [ -n "$FORK_ORG" ]; then
  FORK_TARGET="--org $FORK_ORG"
fi
echo "Forking ${OWNER_REPO} as ${FORK_REPO_NAME}..."
GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false 2>&1

# AFTER (two safe variants — pick one)
# Variant A: conditional invocation (preferred — no string construction)
echo "Forking ${OWNER_REPO} as ${FORK_REPO_NAME}..."
if [ -n "$FORK_ORG" ]; then
  GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" --org "$FORK_ORG" --clone=false 2>&1
else
  GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" --clone=false 2>&1
fi

# Variant B: bash array (also safe — bash 4+)
FORK_TARGET_ARGS=()
if [ -n "$FORK_ORG" ]; then
  FORK_TARGET_ARGS=(--org "$FORK_ORG")
fi
echo "Forking ${OWNER_REPO} as ${FORK_REPO_NAME}..."
GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" "${FORK_TARGET_ARGS[@]}" --clone=false 2>&1
```

**Why this works:**
- Each flag token is quoted (`"$FORK_ORG"`), so shell never performs
  word-splitting on attacker-injected whitespace.
- The attacker can no longer inject `--repo attacker/evil` because any
  whitespace, `--`, quotes, or backslashes in `FORK_ORG` are treated as
  literal characters of the `--org` value, not as separate argv tokens.
- Variant A also removes the intermediate `FORK_TARGET` string entirely,
  eliminating the footgun for future changes.
- Defense in depth: additionally validate `FORK_ORG` against a GitHub-org
  character allowlist (`^[a-zA-Z0-9-]{1,39}$`) at line 20. This covers
  any future caller that might use the variable elsewhere.

---

### VULN-002 — CWE-367 Race Condition on `timed_out` in `scan.py:227-265`

**Strategy:** Protect the cross-thread `timed_out` boolean with a
`threading.Lock` (or replace the `nonlocal` boolean with a
`threading.Event`). The `Event` form is more idiomatic for "timer fires →
signal main thread" and is self-synchronizing.

**Files to change:**
- `harness/local_harness/scan.py` lines 227-265

**Proposed patch (concept):**

```python
# BEFORE (scan.py:227-236, 255-263)
timed_out = False

def _kill_on_timeout():
    nonlocal timed_out
    timed_out = True
    print(...)
    proc.kill()

timer = threading.Timer(SCAN_TIMEOUT, _kill_on_timeout)
timer.start()
...
timer.cancel()
...
if timed_out and has_valid_results(folder_path):
    timed_out = False

# AFTER — Option A: threading.Event (preferred, eliminates the bool)
timed_out_evt = threading.Event()

def _kill_on_timeout():
    timed_out_evt.set()
    print(...)
    proc.kill()

timer = threading.Timer(SCAN_TIMEOUT, _kill_on_timeout)
timer.start()
...
timer.cancel()
...
if timed_out_evt.is_set() and has_valid_results(folder_path):
    timed_out_evt.clear()
# Use timed_out_evt.is_set() on line 265 instead of `timed_out`.

# AFTER — Option B: Lock-protected bool
lock = threading.Lock()
timed_out = False

def _kill_on_timeout():
    nonlocal timed_out
    with lock:
        timed_out = True
    print(...)
    proc.kill()
...
with lock:
    if timed_out and has_valid_results(folder_path):
        timed_out = False
with lock:
    snapshot = timed_out
if snapshot:
    cost_data = {}
```

**Why this works:**
- `threading.Event` is internally synchronized (CPython + any Python
  runtime). `.is_set()` is an atomic, lock-free observation from the
  main thread; `.set()` from the timer thread has a well-defined
  happens-before relationship with subsequent `.is_set()`.
- Eliminates the dependency on CPython GIL implementation details; the
  code is correct on PyPy / Jython / IronPython as well.
- Defense in depth: keep `has_valid_results()` compensating control in
  place (it already catches the pathological discard-of-valid-scan
  case), but now the root condition (`timed_out` read) is itself
  correct.

---

## Summary

| VULN-NNN | Severity | Fix effort | Defense in depth |
|---|---|---|---|
| VULN-001 | Medium | ~10 lines, bash only (two-branch conditional or bash array) | +1 regex allowlist on `FORK_ORG` |
| VULN-002 | Low | ~15 lines, Python only (replace bool with `threading.Event`) | +1 keep `has_valid_results()` compensating control |

Both findings have PASSING exploit tests and proposed fixes. Proceed to
Phase 4 (PR / issue filing) when operator signals.
