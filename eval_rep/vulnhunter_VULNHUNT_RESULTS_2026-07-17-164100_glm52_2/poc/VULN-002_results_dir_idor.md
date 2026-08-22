# [VULN-002] Static PoC: results-dir marker IDOR / report selection without authenticity binding

**Severity**: High
**CWE**: CWE-639 / CWE-345
**Phase 2b ref**: VULN-001 (SG-2 NAV)
**Key locations**: `vulnhunter-agent/agent/verify_resolve.py:249`; `vulnhunter-agent/agent/issues_remote_report.py:245-264`; `vulnhunter-agent/agent/verify_extract.py:142` (vulnfix_key extracted but unused)

## Preconditions
- `--mode=verify` production path (`verify.py:323` is the sole caller of `stage_report`).
- An actor can author/edit the GitHub issue body that verify consumes (the issue markers
  originate from the issue body — `verify_resolve.py:218-232` documents this as accepted
  risk). The code's own docstring explicitly says it relies on a wrapping layer to
  constrain issue authorship; absent that wrapper the verdict is advisory.

## Data Flow Trace

1. ENTRY: Attacker authors an issue body containing a spoofed results-dir marker pointing
   at an unrelated (attacker-published or benign-but-misleading) published report:
   `<!-- vulnhunt-results-dir: anyorg_VULNHUNT_RESULTS_2026-01-01-000000 -->`
   -> `vulnhunter-agent/agent/verify_extract.py:88-95`  `_RE_RESULTS_DIR` regex extracts
      `results_dir` (only format validation; `..`/`/`/`\` blocked → no traversal, but
      NO authenticity binding to the finding under review)
   -> `vulnhunter-agent/agent/verify_extract.py:142`  `vulnfix_key` is ALSO extracted
      (could bind report to finding) but is NEVER consumed in the verify flow
      (grep for `vulnfix` in `verify.py`: zero matches)

2. PROPAGATION: `results_dir_name` flows to `stage_report` without any ownership/auth check:
   -> `vulnhunter-agent/agent/verify.py:323`  `report = stage_report(target_repo_url, records[0].markers.results_dir, ...)`
   -> `vulnhunter-agent/agent/verify_resolve.py:236-249`  `download_named_report(..., results_dir_name, ...)` then
      `target = destination_dir / results_dir_name`; `shutil.copytree(downloaded.path, target)`

3. SINK: The named report is selected from the publish destination by directory name only:
   -> `vulnhunter-agent/agent/issues_remote_report.py:245-248`
      `matches = [p for p in owner_dir.rglob(results_dir_name) if p.is_dir() and p.name == results_dir_name]`
   Service-level `reports_token` only (`issues_remote_report.py:198`); NO user identity
   forwarded. The first match is staged and fed to the LLM judge.

4. IMPACT: An actor who controls the issue markers can point verify at an unrelated
   published report and skew the LLM verdict (CWE-345). Because `vulnfix_key` (which
   could bind the report to the specific finding) is extracted but never consumed, there
   is no binding between the report and the finding under review. The verify verdict
   becomes attacker-controllable: a real vulnerability can be made to appear fixed, or a
   non-issue made to appear confirmed. This is a verdict-skew / integrity attack, not a
   data-exfiltration attack.

---

**Exploit test**: [`../exploit_tests/test_vuln_002_results_dir_idor.py`](../exploit_tests/test_vuln_002_results_dir_idor.py) — PASS (static, not executed; read-only audit)
**Back to**: [`../README.md`](../README.md)
