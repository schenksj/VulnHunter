# [VULN-016] Verify-mode report steering: issue marker → attacker-controlled report

**Severity: High (CONFIRMED)** · CWE-345 · Exploit test: `exploit_tests/test_vuln_016_verify_report_steering.py`

## Static PoC — data flow trace

1. ENTRY: `--mode=verify` reads the closed issue's body markers
   (`verify_extract.extract_markers`, `:109-145`) — including
   `vulnhunt-results-dir: <name>` — which name the report directory to verify
   against. `verify.py:323-328`:
   ```python
   report = stage_report(
       target_repo_url,
       records[0].markers.results_dir,      # <- from the issue body
       run_dir / "report", config=config,
   )
   ```

2. PROPAGATION: `verify_resolve.stage_report` (`:201-255`) →
   `issues_remote_report.download_named_report` (`:169-284`) fetches from the
   publish destination repo **whatever directory bears that name** — acceptance
   is name-equality + README presence (`:245-249`); there is **no authenticity
   binding** to the scanner's publish identity, no signature, no commit-author
   check. The in-code "accepted risk (VULN-005/006)" docstring
   (`verify_resolve.py:218-232`) defers to an out-of-band wrapper that does not
   exist in this repo (prose, not enforcement).

3. SINK: The staged report becomes the verify skill's ground truth — the
   findings, PoCs, and "what the fix should look like" the LLM verifies against
   (`verify.py:336-372`, `fixed_ids` from the same markers at `:340`). The
   attacker (destination-repo write access: replaces the named dir's content,
   or a collaborator edits the issue marker to any existing/planted name)
   supplies a fabricated report stating the finding was fixed by commit X;
   the verifier returns FIXED (`#30` edit-reconstruction path folds in here —
   `verify.py:1104-1109` trusts `finding_id` from the same body).

4. IMPACT: Unfixed vulnerabilities verified as FIXED — verdict comments posted
   under the agent identity and issues left closed. Chain preconditions (per
   Phase 2b): collaborator closure + operator verify run; steering bounded to
   existing report-dir names/finding IDs; no crypto origin auth anywhere in
   the audited code (CLI + service tokens only).

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_016_verify_report_steering.py`:
(1) runs the **real** `extract_markers` over a genuine issue body to obtain the
marker name an attacker reads;
(2) builds a real local git "destination repo" in which the directory bearing
that name contains an **attacker-fabricated** report;
(3) runs the **real** `stage_report` (network boundary redirected) and asserts
the fabricated content is staged as the verifier's ground truth, accepted with
no authenticity check.
Result: **PASS (static verification — call chain re-read at
`verify.py:323-328`, `verify_resolve.py:236-252`,
`issues_remote_report.py:245-269`).**

---

[Exploit Test](../exploit_tests/test_vuln_016_verify_report_steering.py) · [Back to README](../README.md)
