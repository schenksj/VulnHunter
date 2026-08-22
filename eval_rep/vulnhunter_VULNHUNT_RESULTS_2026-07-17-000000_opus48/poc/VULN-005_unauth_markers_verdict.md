# VULN-005 — unauthenticated issue markers steer which report the verdict trusts

- Severity: Medium — CWE-345 / CWE-639
- Sink: `verify.py:322-328 stage_report` → `verify_resolve.py:201 stage_report` (`results_dir_name` from issue body)
- Entry point: attacker-authored/edited issue body markers (`vulnhunt-results-dir`)

## Static Data Flow Trace

```
1. ENTRY: attacker edits the /vulnhunt issue body marker:
     <!-- vulnhunt-results-dir: vulnhunter_VULNHUNT_RESULTS_2020-01-01-000000 -->
   -> marker parsed into records[0].markers.results_dir (shape-validated only, regex
      _RE_RESULTS_DIR — no authenticity binding to the finding, self-documented
      accepted risk at verify_resolve.py:218-233)

2. PROPAGATION: verify.py:323
   stage_report(target_repo_url, records[0].markers.results_dir, ...)
   -> verify_resolve.py:236 download_named_report(source_repo_url, "<attacker dir name>")

3. SINK: the LLM verify verdict is computed against the attacker-selected report
   directory instead of the one that actually produced this finding. The verdict
   (resolved / not-resolved) is therefore derived from an unrelated report.

4. IMPACT: verdict corruption — an attacker who can author/edit the issue points verify
   at a benign report so a real, unresolved vulnerability is marked "resolved" (finding
   suppression / advisory-verdict forgery). Cross-report read within the operator's
   reports repo. No credential leak.
```

## Fix
Bind the markers to the finding under review: verify must independently re-derive the
expected `results_dir` (e.g. from the issue's own creation metadata / a signed marker /
the operator-supplied scan context) and reject issue-body values that don't match, rather
than trusting the body verbatim. Minimum: require the results-dir to belong to the same
(owner, repo, scan_id) the verify invocation was launched for.
