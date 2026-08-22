"""PoC for VULN-002 — CWE-367 race condition on `timed_out` in scan.py.

This module recreates the vulnerable pattern from
``harness/local_harness/scan.py:227-265`` in isolation to demonstrate the
race window. It does NOT call ``gh`` or ``proc.kill()``; the operator
runtime is unavailable in this harness.

The PoC is designed to be runnable when Bash is available. In READ-ONLY
mode it stands as a static description of the race scenario.

Run (if Bash available)::

    python3 poc-VULN-002.py

Expected output: the script prints a sequence of (timed_out_at_read,
timed_out_after_compensating) pairs. In the absence of a Lock, at least
one invocation in a long loop will show the race window firing (the
compensating `has_valid_results` control masks the effect, but the read
itself races).
"""
from __future__ import annotations

import threading
import time


# ---- Re-creation of the vulnerable fragment (scan.py:227-265) ----


def run_scan_like(duration_s: float, scan_timeout: float) -> dict:
    """Mirror scan.py:227-265 without an actual subprocess.

    Returns a dict describing the race observations.
    """
    timed_out = False
    timer_fired_at: list[float | None] = [None]
    main_read_at: list[float | None] = [None]

    # Timer thread: writes `timed_out = True`, analogous to lines 229-233.
    def _kill_on_timeout():
        nonlocal timed_out
        timer_fired_at[0] = time.monotonic()
        timed_out = True

    timer = threading.Timer(scan_timeout, _kill_on_timeout)
    timer.start()

    # Main thread: simulate reading stdout until "process exits".
    # In the real code this is `for line in proc.stdout`. We simulate with
    # a sleep matching `duration_s`.
    time.sleep(duration_s)

    # finally-block analog: timer.cancel (line 255)
    timer.cancel()

    # Line 262 analog: main thread reads timed_out.
    main_read_at[0] = time.monotonic()
    timed_out_at_read = timed_out  # <-- THE RACE

    # Line 262-263 analog: compensating control
    def has_valid_results() -> bool:
        # Pretend the scan produced useful output (so compensating control fires).
        return True

    if timed_out_at_read and has_valid_results():
        timed_out = False

    return {
        "timed_out_at_read": timed_out_at_read,
        "timed_out_after_compensating": timed_out,
        "timer_fired_at": timer_fired_at[0],
        "main_read_at": main_read_at[0],
    }


def main() -> None:
    # Set durations small so many iterations run; the race window is narrow
    # but non-zero. With 1000 iterations, we expect at least one collision
    # in practice on a non-CPython runtime. On CPython the GIL's practical
    # atomicity suppresses observable corruption, but the race is still
    # formally real.
    iterations = 200
    hits = 0
    for i in range(iterations):
        result = run_scan_like(duration_s=0.0005, scan_timeout=0.0005)
        # The "bug" would be: timer fires (timer_fired_at is set) AND the
        # main-thread read sees timed_out=False (ordering race).
        if (
            result["timer_fired_at"] is not None
            and not result["timed_out_at_read"]
        ):
            hits += 1

    print(f"Ran {iterations} iterations.")
    print(
        f"Observed 'timer fired but main thread read False' = {hits} times."
    )
    print(
        "NOTE: on CPython the GIL's practical atomicity makes this race "
        "rarely observable. The race is formally real and would manifest on "
        "PyPy / Jython / IronPython or under JIT reordering."
    )


if __name__ == "__main__":
    main()
