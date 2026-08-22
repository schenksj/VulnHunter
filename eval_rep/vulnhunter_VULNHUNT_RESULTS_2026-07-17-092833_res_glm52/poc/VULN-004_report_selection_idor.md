# VULN-004: Attacker-Controlled Report Selection IDOR (Verdict Manipulation)

**Severity:** High
**CWE:** 639 / 345
**Location:** `vulnhunter-agent/agent/verify_resolve.py:236`
(`stage_report`) → `issues_remote_report.py:245-265` (`download_named_report`)

## Static PoC (Data Flow Trace)

Static trace. READ-ONLY mode — exploit test written but NOT executed.

1. ENTRY: The attacker (defined external-issue attacker — anyone with
   issue-posting access to the repo under review) authors a fix-
   verification issue body containing the three machine markers. The
   `vulnhunt-results-dir` marker is attacker-controlled:
   ```
   <!-- vulnfix-key: 0123456789abcdef -->
   <!-- vulnhunt-finding-id: VULN-001 -->
   <!-- vulnhunt-results-dir: acme_VULNHUNT_RESULTS_2026-07-01-000000_PREFIX -->
   ```
   -> `extract_markers` (`verify_extract.py:109`) is the sole origin of
      `results_dir`. The `finding_id` marker is regex-validated to
      `VULN-\d{3}` (`_RE_FINDING_ID`, `verify_extract.py:80-81`) and
      `vulnfix-key` to 16 hex (`_RE_VULNFIX_KEY`, `:77-78`) — both safe.
   -> `_RE_RESULTS_DIR` (`verify_extract.py:88-92`) constrains
      `results_dir` to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+`
      + `..`/`/`/`\` rejection (`:95,136-140`). This BLOCKS path
      traversal (CWE-22) but does NOT bind the marker to the finding
      under review.

2. PROPAGATION: `results_dir_name` flows:
   -> `extract_markers` → `ExtractedMarkers.results_dir`
   -> `verify.py:323`: `stage_report(source_repo_url, markers.results_dir, ...)`
   -> `verify_resolve.py:201` `stage_report(..., results_dir_name, ...)`
   -> `issues_remote_report.py:169` `download_named_report(...,
      results_dir_name=results_dir_name, ...)`

3. SINK (no authenticity binding):
   `issues_remote_report.py:245-249`:
   ```
   matches = [p for p in owner_dir.rglob(results_dir_name)
              if p.is_dir() and p.name == results_dir_name]
   ```
   `rglob` cannot be glob-injected (regex excludes metacharacters), BUT
   any existing `*_VULNHUNT_RESULTS_*` dir under the target repo's
   `owner/name` path can be selected. The attacker names a DIFFERENT
   published scan for the same repo — e.g. an EARLIER scan (before a
   fix), or a differently-scoped scan that omits the finding under review.

4. EXPLOITATION: The verifier consumes the attacker-selected report
   instead of the legitimate one. The LLM verdict drives real state-
   changing actions:
   - `verify_post.py:107-221`, `_REOPEN_VERDICTS` — posts a verdict
     comment and reopens/closes issues.
   - `verify.py:661-727` — audit records.
   By selecting a pre-fix report that lists the finding as FIXED (or
   omits it), the attacker induces a false FIXED verdict → masks an
   unfixed vulnerability and leaves the issue CLOSED. Conversely, a
   stale NOT-FIXED report could force a false reopen.

5. PRECONDITION: An alternate `*_VULNHUNT_RESULTS_*` report must exist
   under the same `owner/name` (plausible — pre-fix scans accumulate).
   The attacker needs only issue-posting access. The `reports_token`
   does NOT leak (goes to the trusted publish repo,
   `issues_remote_report.py:211-213`).

   The `stage_report` docstring (`verify_resolve.py:218-232`)
   explicitly documents this as "accepted risk (VULN-005/VULN-006)" and
   "deliberately NOT enforced in process" — a documented accepted risk
   is a missing authz check, not a feature working as intended.

## §8 Authorization Delegation Rule

Auth baseline = all-NONE (no PoP token, no mTLS) → crypto origin auth =
✗ → severity stays original (High).

## Expected vs Actual

- **Expected (secure):** The `results_dir` marker is bound to the
  finding under review — e.g. verify `vulnfix_key` matches the finding's
  idempotency key before staging, or sign the marker with an operator-
  held HMAC. Only the report published for THIS finding is accepted.
- **Actual (vulnerable):** Any `*_VULNHUNT_RESULTS_*` dir under
  `owner/name` is accepted — attacker substitutes the verifier's input.

---

*VulnHunter audit artifact.* See the [exploit test](../exploit_tests/test_vuln_004_report_selection_idor.py) and the [audit report](../README.md). Static trace — not executed under read-only mode.
