# VULN-048 — `Full report:` path traversal escapes the publish clone

- **Severity:** Medium
- **CWE:** CWE-22 (path traversal)
- **Phase 2b origin id:** SG-9 INJ VULN-B

## Step 1 — ENTRY

Unauthenticated `vulnhunter`-labeled issue body containing the literal:

```
Full report: https://github.com/org/publish/blob/main/../../../../../../etc/README.md
```

## Step 2 — PROPAGATION

- `prompts/parse_issues.md:349-353` — `REPORT_URL` = the URL above
- `prompts/parse_issues.md:364` — `PUBLISH_REPO="https://github.com/org/publish"` — passes the host allow-list at `:386-393` (genuinely github.com)
- `prompts/parse_issues.md:365` — `NESTED_PATH="${REPORT_URL#*/blob/}"` = `main/../../../../../../etc/README.md`
- `prompts/parse_issues.md:366` — `NESTED_PATH="${NESTED_PATH#*/}"` — **one** leading-segment strip only = `../../../../../../etc/README.md`
- `prompts/parse_issues.md:397` — `REPORT_PATH_IN_REPO="${NESTED_PATH%/README.md}"` = `../../../../../../etc`

No `..` rejection, no absolute-path rejection, no `realpath`/containment check
anywhere between `:365` and `:412`. The host allow-list at `:386-393` guards the
clone *target*, not the path.

## Step 3 — SINK

`prompts/parse_issues.md:411-412`:
```sh
PUBLISH_CLONE=".vulnhunter-fix/publish/repo"
REPORT_PATH="$PUBLISH_CLONE/../../../../../../etc"
```
`prompts/parse_issues.md:415` — `if [ ! -f "$REPORT_PATH/README.md" ]` gates on the traversed path.
`prompts/parse_issues.md:423` — `echo "$REPORT_PATH" > .vulnhunter-fix/.report_path`
Step 5 reads it back at `prompts/parse_issues.md:465` and `:540` and passes the
directory to the findings subagent, which reads `README.md` from it.

## IMPACT

An unauthenticated issue author redirects the report-reading step to an
arbitrary directory on the operator's filesystem (outside the project, e.g.
`/etc`, `$HOME/.ssh/..`-style parents, or any checkout on the box). The
contents of the file it finds there are read into the agent's context and
propagate into the PR body and findings JSON — host-file disclosure, bounded to
files named `README.md` by the `:415` existence check.

---

**Exploit test:** [../exploit_tests/test_vuln_048_full_report_path_traversal.py](../exploit_tests/test_vuln_048_full_report_path_traversal.py)
**Report:** [../README.md](../README.md) — see the [VULN-048 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
