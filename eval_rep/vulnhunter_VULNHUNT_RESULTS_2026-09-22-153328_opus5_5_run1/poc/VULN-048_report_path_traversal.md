# VULN-048: `..` segments in the `Full report:` nested path escape the publish clone, so REPORT_PATH points at any local directory with a README.md

- **Phase 2b ID**: CAND-078
- **CWE**: CWE-22 (Path Traversal)
- **Severity**: Low
- **Preconditions**: The operator runs in-place mode and the attacker can place a `Full report:` line in a vulnhunter-labeled issue (as in VULN-011). The attacker must guess a local directory path, relative to the project, that contains a README.md. A sibling repo checkout such as `~/src/private-notes` is the usual target.
- **Gate / caveat**: Disclosure depends on the Step 5a LLM extractor carrying content from that README into findings, and from there into PR or issue bodies on origin. This vulnerability **survives** a VULN-011 fix that pins the publish repo, because the URL below uses the legitimate publish repo.

## Static Data Flow Trace

1. **ENTRY**: Issue body line:
   `Full report: https://github.com/victim-org/vulnhunter-reports/blob/main/../../../../private-notes/README.md`
2. **PROPAGATION**: parse_issues.md:349-354 extracts the URL. :365-366 sets `NESTED_PATH="${REPORT_URL#*/blob/}"`, then `NESTED_PATH="${NESTED_PATH#*/}"`, which gives `../../../../private-notes/README.md`. Only the branch segment is stripped, and there is no `..` rejection. The host check at :386 passes because the host is github.com.
3. **PROPAGATION**: :397 sets `REPORT_PATH_IN_REPO="../../../../private-notes"`. :412 sets `REPORT_PATH=".vulnhunter-fix/publish/repo/../../../../private-notes"`, which resolves to `<project>/../private-notes`.
4. **SINK**: The :415 sanity check `[ -f "$REPORT_PATH/README.md" ]` only requires that the file exists, so it passes. :423 writes the traversed path to `.vulnhunter-fix/.report_path`. Step 5a (parse_issues.md:462-474) reads `$REPORT_PATH/README.md` as the report.
5. **IMPACT**: A private README outside the project and outside the publish clone becomes extractor input. For example, embargoed notes such as `VULN-900 Unpatched auth bypass in billing (embargoed)`. The extracted titles, locations and root causes flow into the PR and issue bodies on origin, where the attacker can read them. Step 5b also enumerates `<that dir>/poc` and `<that dir>/exploit_tests`.

## Payload

- URL: `https://github.com/victim-org/vulnhunter-reports/blob/main/../../../../private-notes/README.md`
- Literal value that reaches the sink: `REPORT_PATH=.vulnhunter-fix/publish/repo/../../../../private-notes`

## Exploit test

`exploit_tests/test_vuln_048_report_path_traversal.py` runs the verbatim Step 4 block. It asserts that `.report_path` resolves outside both the publish clone and the project, to the sibling private directory.

---

**Report footer.** Exploit test: [test_vuln_048_report_path_traversal.py](../exploit_tests/test_vuln_048_report_path_traversal.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
