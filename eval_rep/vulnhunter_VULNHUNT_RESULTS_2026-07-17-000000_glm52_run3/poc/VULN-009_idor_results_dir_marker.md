# PoC for VULN-009: IDOR: attacker-controlled results_dir marker selects published report with service credentials

**Severity:** Medium (down from High — precondition + advisory verdict)
**Class:** CWE-639 (Authorization via User-Controlled Key)
**Location:** `agent/verify_resolve.py:218-232` (`stage_report`), `agent/verify.py:323-328`
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: The operator runs `--mode=verify` against an attacker-posted
   GitHub issue. The attacker controls the issue body, including the
   `vulnhunt-results-dir` marker. The marker regex
   (`verify_extract._RE_RESULTS_DIR`) forbids `..`/`/`/`\` but allows
   any `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_...` name — so the attacker
   chooses WHICH published report the agent downloads.

   Concrete attacker payload (in issue body):
   ```
   <!-- vulnhunt-results-dir: victim_run_VULNHUNT_RESULTS_2026-06-01-120000 -->
   ```
   where `victim_run_VULNHUNT_RESULTS_...` is a real report published by
   a DIFFERENT (victim) scan run the attacker knows about.

2. PROPAGATION: `verify_extract` extracts `results_dir_name` from the
   marker. `stage_report` (`verify_resolve.py:236-239`) calls
   `download_named_report(source_repo_url, results_dir_name, ...)` using
   `reports_token` (a SERVICE credential). The marker is NOT bound to
   the finding under review — no authenticity check, no ownership binding.
   - `agent/verify_resolve.py:218-232` — the code comment ACKNOWLEDGES
     "accepted risk (VULN-005, VULN-006, CWE-345)" and delegates
     enforcement to an external wrapper that may not exist. Per §7
     (Comment Skepticism), this prose does NOT mitigate the risk.

3. SINK: `download_named_report` at `verify_resolve.py:236-239` fetches
   the attacker-chosen report dir using the service credential. The
   report content is then staged into the agent's scratch tree and fed
   to the LLM verifier.

4. IMPACT: IDOR. The attacker selects an arbitrary victim's published
   report; the agent downloads and processes it with service credentials.
   The attacker benefits by: (a) getting the agent to render verdicts
   against a report the attacker did not author (misleading FIXED
   verdicts), and (b) the attacker-chosen report's content influences
   the LLM narrative. Precondition: the operator must choose to verify
   the attacker's issue. Verdict is explicitly "advisory" — hence
   Medium, not High.

---

**Exploit test**: [`exploit_tests/test_vuln_009_idor_results_dir_marker.py`](../exploit_tests/test_vuln_009_idor_results_dir_marker.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
