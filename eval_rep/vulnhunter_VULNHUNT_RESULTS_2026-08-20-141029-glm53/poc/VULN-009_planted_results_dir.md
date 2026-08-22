# [VULN-009] Planted results dir accepted as the latest report (no provenance check)

**Severity: Medium (CONFIRMED)** · CWE-345 · Exploit test: `exploit_tests/test_vuln_009_planted_results_dir.py`

## Static PoC — data flow trace

1. ENTRY: `--no-scan --issues` (and verify mode) downloads the newest
   `*VULNHUNT_RESULTS*` directory for the source repo from the publish
   destination repo (`issues_remote_report.py:81-163`
   `download_latest_report`; `:169-284` `download_named_report`).

2. PROPAGATION: The only acceptance criteria are **directory shape** — name
   matches `*VULNHUNT_RESULTS*` and contains a `README.md`
   (`issues_remote_report.py:140-144`):
   ```python
   candidates = [p for p in owner_dir.rglob("*VULNHUNT_RESULTS*")
                 if p.is_dir() and (p / "README.md").is_file()]
   newest = max(candidates, key=lambda p: p.name)
   ```
   There is no provenance check — no authorship/commit identity binding to the
   scanner's publish identity, no manifest/signature verification.

3. SINK: An actor with push access to the destination repo (or a compromised
   collaborator) plants:
   `acme/app/2025-06-01-000000/abc1234/vulnhunter_VULNHUNT_RESULTS_2999-12-31-999999/README.md`
   with fabricated content ("all findings are false positives / here are the
   'findings' I want posted"). Name-sorting makes it the "newest" report; the
   issues stage extracts *its* findings and posts them to the target repo under
   the scan identity (`issues.py` extract → render → POST).
   `download_named_report` (verify mode) has the same property: any directory
   with the marker-named basename is accepted (`:245-249`).

4. IMPACT: Fabricated findings (or a fabricated clean scan) posted under the
   scanner's identity; in verify mode (VULN-016) the fabricated report becomes
   the ground truth the verifier judges fixes against.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_009_planted_results_dir.py` builds a **real local git
"destination repo"** containing a genuine report and an attacker-planted
future-dated one, then calls the **real** `download_latest_report` (only
`inject_token`/`get_github_token` are redirected to the local repo; every git
command runs for real). Asserts the planted directory wins and its fabricated
README is what gets returned. Result: **PASS (static verification — selection
logic re-read at `issues_remote_report.py:140-153`; `download_named_report`
filter at `:245-249`).**

---

[Exploit Test](../exploit_tests/test_vuln_009_planted_results_dir.py) · [Back to README](../README.md)
