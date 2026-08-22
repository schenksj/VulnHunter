# [VULN-020] `REPORT_PATH` raw concatenation → traversal out of the publish clone

**Severity: Medium (CONFIRMED)** · CWE-22 · Exploit test: `exploit_tests/test_vuln_020_report_path_traversal.py`

## Static PoC — data flow trace

1. ENTRY: The issue body's `Full report:` URL is attacker-influenceable (same
   entry as VULN-019 — labeled-issue author / prompt-injected marker text).
   `parse_issues.md:362-366` splits it:
   ```bash
   PUBLISH_REPO="${REPORT_URL%%/blob/*}"
   NESTED_PATH="${REPORT_URL#*/blob/}"
   NESTED_PATH="${NESTED_PATH#*/}"    # strip the branch segment
   ```

2. PROPAGATION: `parse_issues.md:397` `REPORT_PATH_IN_REPO="${NESTED_PATH%/README.md}"`
   keeps **any** path content including `../` runs; `:412` concatenates raw:
   ```bash
   REPORT_PATH="$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"
   ```
   The only sanity check (`:415`) is `[ -f "$REPORT_PATH/README.md" ]` — an
   existence check on the traversed path, not a containment check.

3. SINK: Payload URL:
   `https://github.com/corp/reports/blob/main/../../../../<attacker-chosen-dir>/README.md`
   → `REPORT_PATH` resolves **outside** `.vulnhunter-fix/publish/repo` to any
   README.md-bearing directory on the operator's disk. Step 5
   (`parse_issues.md:462-478`, `:540-562`) then has the LLM **read that
   README.md as the VulnHunter report** and extract "findings" from it.

4. IMPACT: Arbitrary local-file read into the remediation LLM's context (bounded
   to directories containing a README.md — but any cloned repo, project, or
   attacker-prepared directory qualifies), feeding attacker-chosen content into
   the fix pipeline as trusted report data.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_020_report_path_traversal.py` replays the **exact**
Step 4 path computation (lines replicated verbatim from `parse_issues.md`,
cited in-file) with the payload URL against a temp "project" containing a
README-bearing target **outside** the publish clone. Asserts (a) `REPORT_PATH`
resolves outside `PUBLISH_CLONE`, and (b) the Step 4 sanity check passes — the
flow proceeds to feed the out-of-clone README to the LLM. Result: **PASS
(static verification — concatenation re-read at `parse_issues.md:412`,
existence-only check at `:415`).**

---

[Exploit Test](../exploit_tests/test_vuln_020_report_path_traversal.py) · [Back to README](../README.md)
