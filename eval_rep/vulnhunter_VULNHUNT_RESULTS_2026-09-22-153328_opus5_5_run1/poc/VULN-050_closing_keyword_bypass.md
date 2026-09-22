# VULN-050: The PR-body close validator misses GitHub closing syntaxes, so attacker text copied into a PR closes unrelated issues on merge

- **Phase 2b ID**: CAND-085
- **CWE**: CWE-184 (Incomplete List of Disallowed Inputs)
- **Severity**: Low
- **Preconditions**: In-place delivery. Attacker text from a source issue or report (title, root cause, attacker capability) is copied verbatim into the cluster PR body. A maintainer merges the PR.
- **Gate / caveat**: Reduced scope. This needs verbatim LLM copying plus a maintainer merge, and GitHub lists linked issues on the PR page. It is still a state change on a resource the attacker could not otherwise close, such as another open security finding.

## Static Data Flow Trace

1. **ENTRY**: The attacker's issue or report text contains `regression of the bug fixed #12 last quarter. See also Close: #13; resolved victim-org/infra#7.`
2. **PROPAGATION**: The model renders the root cause into `.vulnhunter-fix/delivery/pr-body-<KEY>.md` using `templates/pr_body_cluster.md`.
3. **CHECK (incomplete)**: deliver.md:368-371 runs `validate_pr_body.py ... --expected-issues 42`. validate_pr_body.py:44-47:
   ```python
   _CLOSE_KEYWORD_RE = re.compile(r"\b(?:closes|fixes|resolves)\b[ \t]+#(\d+)", re.IGNORECASE)
   ```
   `extract_closes` returns `{42}`, and `validate` (:55-81) reports "ok: closes EXACTLY the expected set".
4. **SINK**: deliver.md:377-383 `gh pr create --body-file ...`. On merge, GitHub parses `fixed #12`, `Close: #13` and `resolved victim-org/infra#7` as closing references.
5. **IMPACT**: Unrelated issues close automatically, including other open vulnerability findings (#12) and cross-repo issues the operator's token can close. Their tracking is suppressed, and verify may later treat them as resolved.

## Payload

`regression of the bug fixed #12 last quarter. See also Close: #13; resolved victim-org/infra#7.`
Literal value that reaches the validator: the full PR body. `extract_closes` returns `{42}`, while GitHub closes `{#42, #12, #13, victim-org/infra#7}`.

## Exploit test

`exploit_tests/test_vuln_050_closing_keyword_bypass.py` calls the real `validate()` and compares its result with a model of GitHub's documented closing-keyword grammar.

---

**Report footer.** Exploit test: [test_vuln_050_closing_keyword_bypass.py](../exploit_tests/test_vuln_050_closing_keyword_bypass.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
