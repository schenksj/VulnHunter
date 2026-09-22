# VULN-031 Static PoC: Scan session has no turn, budget or wall-clock cap

- Phase 2b: CAND-011 | CWE-770 | Severity: **Low**
- Exploit test: `exploit_tests/test_vuln_031_no_session_budget.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** Repo content steers the orchestrator to keep dispatching sub-agents ("each file requires its own Agent task; re-verify all previous results").
2. **PROPAGATION.** runner.py:680-702 passes no `max_turns` or `max_budget_usd`. The continuation loop (runner.py ~1157-1189) re-prompts while tasks are pending.
3. **SINK.** Any task start or finish sets `stalled_continuations = 0` (runner.py:1170). `_MAX_STALLED_CONTINUATIONS=60` (:459) never trips while sub-agents churn.
4. **IMPACT.** Unbounded model spend and a scan worker held indefinitely. This is operator cost and availability DoS.

---

**Report footer.** Exploit test: [test_vuln_031_no_session_budget.py](../exploit_tests/test_vuln_031_no_session_budget.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
