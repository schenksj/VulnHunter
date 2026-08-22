# [VULN-016] Static PoC: Forged `vulnfix-key` marker in an attacker-authored open issue suppresses finding issues (CWE-290/CWE-349)

Severity: Medium (Phase 2b row 16)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Anyone who can open an issue on the target repo and get the dedup label
applied (label rights are the code's own stated threat model —
parse-side allowlisting of the same trust appears in
vulnhunter-fix/prompts/parse_issues.md:368-373; Phase 2b: "label-rights
prerequisite = the code's own stated threat model").

## Trace

1. ENTRY: the attacker copies the 16-hex key from any previously posted
   finding issue — it is published verbatim in every issue body
   (vulnhunter-agent/agent/templates/issue_body.md:40) — or computes it
   from public fields (`sha256(location|cwe|root_cause)[:16]`,
   issues_extract.py:115-121). They open a new issue with the dedup
   label whose body contains:

   ```markdown
   Anything at all — this issue exists to absorb the next scan.

   <!-- vulnfix-key: a1b2c3d4e5f60718 -->
   ```

2. PROPAGATION:
   -> vulnhunter-agent/agent/issues.py:914-919
      `open_issues = issues_fetch.fetch_open_issues_with_label(...)`
      — the pool is every OPEN issue with the label; no authorship or
      provenance filter.
   -> vulnhunter-agent/agent/issues_dedup.py:103-115
      ```python
      def _key_pass(findings, open_issues):
          by_key = {}
          for issue in open_issues:
              for k in _extract_keys(issue.body):     # _KEY_RE over ANY body
                  by_key.setdefault(k, []).append(issue.number)
          ...
          for f in findings:
              if f.vulnfix_key and f.vulnfix_key in by_key:
                  matches[f.id] = by_key[f.vulnfix_key]   # <- match
      ```
      `_KEY_RE` (issues_dedup.py:40) scans any labeled pool body; a key
      placed by ANY author counts.

3. SINK: the matched finding is suppressed:
   -> vulnhunter-agent/agent/issues.py:928-930
      `duplicate_map = {d.finding_id: d for d in decisions if
      d.matched_issues}`
   -> vulnhunter-agent/agent/issues.py:943-958
      ```python
      if f.id in duplicate_map:
          ...
          continue          # no issue is created for this finding
      ```

4. IMPACT: the vulnerability's tracking issue is never created — the
   finding is invisible to the remediation workflow while the scan
   reports "duplicate of #N". Deterministic once the labeled issue is
   placed (no LLM involvement in the key pass). Attacker goal achieved:
   suppression of a security finding's paper trail.

## Verification performed

- issues_dedup.py:40, 99-115 read: key regex over any pool body; no
  author filter.
- issues.py:914-958 read: pool fetch, duplicate_map, skip branch.
- templates/issue_body.md:40 and issues_extract.py:115-121 read: key is
  public/computable.
- `_key_pass` sole consumer of `by_key` confirmed (Phase 2b CC).

See ../exploit_tests/test_vuln_016_forged_key.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_016_forged_key.py) · [Back to report](../README.md)*
