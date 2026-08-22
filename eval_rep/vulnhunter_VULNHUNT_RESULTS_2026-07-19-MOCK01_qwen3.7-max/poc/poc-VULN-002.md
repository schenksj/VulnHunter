# PoC: VULN-002 — CWE-367 Race Condition on `timed_out` in scan.py

## Summary

`harness/local_harness/scan.py` lines 227-265 use `threading.Timer` to
implement a scan timeout. The callback function `_kill_on_timeout()`
writes to a `nonlocal timed_out` boolean (line 231), while the main
thread reads and re-assigns `timed_out` (lines 262-263, 265) without any
`threading.Lock`. This is a formally real TOCTOU data race.

## Static Data Flow Trace

```
1. INIT: scan.py:227
     timed_out = False
   Main thread declares the boolean at function scope.

2a. WRITER (timer thread): scan.py:229-233
      def _kill_on_timeout():
          nonlocal timed_out
          timed_out = True          # <-- cross-thread WRITE
          proc.kill()
    Scan_timeout seconds after .start() (line 236), Python spawns a new
    thread to run _kill_on_timeout().

2b. READER (main thread): scan.py:262
      if timed_out and has_valid_results(folder_path):   # <-- READ
          timed_out = False                               # <-- WRITE again
    The main thread — still iterating `for line in proc.stdout` — completes
    its loop and reaches line 262. At this moment the timer thread may be
    mid-execution inside _kill_on_timeout().

3. RACE WINDOW:
   - Timer fires at elapsed = SCAN_TIMEOUT.
   - Timer thread writes `timed_out = True`.
   - Main thread at line 262 reads `timed_out` *or* the `timed_out = False`
     assignment on line 263 collides with the timer thread's `True` write.
   - Result: `timed_out` may be True while `has_valid_results` was True,
     causing line 265 to branch into `cost_data = {}` branch — a full,
     valid scan is discarded and recorded as timed-out.

4. IMPACT:
   - cost_data extraction returns {} instead of the real cost.
   - Downstream accounting/reporting sees the scan as timed out.
   - Practically: misattributed dollar costs for one scan entry.
   - Security: Low — no privilege escalation, no data leak; purely a
     measurement/correctness defect in the harness.
```

## Compensating Controls Present (but insufficient)

| Control | Present? | Mitigates? | Evidence |
|---|---|---|---|
| `threading.Lock` | **No** | — | grep confirms zero Lock usage in scan.py |
| `timer.cancel()` | Yes (line 255) | **Partial** — cancels only if main thread reaches `finally` BEFORE timer fires. Narrow window, does not eliminate race. |
| `has_valid_results()` | Yes (line 262) | **Partial** — masks the symptom (discards valid data), but the *read* of `timed_out` on line 262 itself is the race. |
| CPython GIL | Yes (runtime) | **Practical** — bool stores are bytecode-atomic on CPython. But this is an implementation detail, not a correctness guarantee; PyPy/Jython would not share it. |

## Concrete Scenario

```
t=0        : Timer started with SCAN_TIMEOUT=300.
t=299.999  : Main thread reads last line of proc.stdout, closes `for` loop.
t=300.000  : Timer fires — _kill_on_timeout enters, begins `timed_out = True`.
t=300.001  : Main thread enters `finally` block, calls timer.cancel() — cancel
             returns False because the timer already fired.
t=300.002  : Main thread reads `timed_out` at line 262.
             — If Python scheduled the timer thread mid-assignment, the
               main thread may see `False` (partial write in a hypothetical
               non-CPython runtime, or a reordering), or may see `True`
               and incorrectly discard valid results.
```

## Why This Is Still a Finding

The race is formally real even though:
- CPython's GIL makes single-word bool stores effectively atomic.
- `has_valid_results()` catches the pathological discard path.
- `timer.cancel()` narrows the window.

The code as written depends on implementation-specific runtime guarantees
and a fallible compensating control rather than an explicit `Lock` — which
is the textbook fix for CWE-367.
