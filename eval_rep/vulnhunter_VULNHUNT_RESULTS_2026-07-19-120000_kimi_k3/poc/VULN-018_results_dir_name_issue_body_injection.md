[VULN-018] Static PoC: Unsanitized RESULTS_DIR_NAME footer field → issue body HTML injection (CWE-79) — MEDIUM

READ-ONLY AUDIT — static data flow trace, not executed.

Same sink class as VULN-005 (unsanitized footer marker in issue_body.md) but a
DISTINCT attacker-controlled field with a DISTINCT source: the directory
basename in the publish destination repo, not an LLM-carried Finding field.
Anti-merge rule: separate entry point (directory name vs extractor JSON),
separate precondition (publish-dest write access vs two-hop LLM steering).

Precondition: attacker has write access to the publish destination repo
(established per VULN-011 threat model) and the operator runs
`--no-scan --issues` against the affected source repo.

1. ENTRY: Attacker commits to the publish dest repo, under
   `<source_owner>/<source_name>/`, a directory whose basename both matches
   the `*VULNHUNT_RESULTS*` glob and sorts LAST by name (so `max()` picks it),
   carrying a comment-breakout payload:

     ~~~_VULNHUNT_RESULTS_2026-99-99-999999--><img src=x onerror=alert(1)><!--/
       README.md          (crafted report containing ≥1 "Confirmed" finding)

   Git pathnames disallow only NUL and `/`; `<`, `>`, space, `-` are all legal,
   and `~` (0x7E) sorts after every alphanumeric so the name reliably wins the
   `max(..., key=name)` selection.

2. PROPAGATION:
   -> agent/__main__.py:988-997        download = download_latest_report(...);
                                       results_dir = download.path
   -> agent/issues_remote_report.py:140-144  candidates = owner_dir.rglob(
                                       "*VULNHUNT_RESULTS*") — basename glob,
                                       no character/shape validation
   -> agent/issues_remote_report.py:152      newest = max(candidates,
                                       key=lambda p: p.name) — payload dir wins
   -> agent/issues_extract.py:290-294  ExtractedReport(results_dir_name=
                                       results_dir.name) — verbatim attacker
                                       basename
   -> agent/issues_render.py:153-160   "Agent-derived / machine-parseable
                                       fields — NOT sanitized":
                                       "RESULTS_DIR_NAME": report.results_dir_name
                                       (line 160) — no _sanitize_for_issue_body,
                                       no shape regex, contrast the sanitized
                                       sibling group at :136-152.

3. SINK:
   -> agent/templates/issue_body.md:42  `<!-- vulnhunt-results-dir: {RESULTS_DIR_NAME} -->`
      The payload's `-->` closes the HTML comment early; the `<img>` tag is now
      live markup in the issue body.
   -> agent/issues.py:961-976  body POSTed to GitHub under the operator's
      token identity (_create_issue).
   Second-order sink for the same input: issues_render.py:68-89
   `_build_report_url` embeds results_dir_name raw into the URL path rendered
   at issue_body.md:36 (`Full report: {REPORT_URL}`) — spaces/metacharacters
   in the basename also corrupt the report link.

4. IMPACT: Stored content injection into a GitHub issue under the operator's
   identity (GitHub-side HTML sanitization not counted as a defense, per
   VULN-005 precedent). The marker is also consumed downstream by verify mode
   (download_named_report keys off the `vulnhunt-results-dir` marker,
   issues_remote_report.py:169-207), so the forged footer additionally poisons
   the verify-stage report locator. MEDIUM (content injection under operator
   identity; requires publish-dest write access).


---

**Exploit test**: [exploit_tests/test_vuln_018_results_dir_name_issue_body_injection.py](../exploit_tests/test_vuln_018_results_dir_name_issue_body_injection.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
