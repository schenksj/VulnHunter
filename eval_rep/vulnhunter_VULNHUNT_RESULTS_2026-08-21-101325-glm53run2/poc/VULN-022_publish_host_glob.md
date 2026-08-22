# [VULN-022] Static PoC: Publish-host allowlist `github.*` prefix wildcard accepts attacker-registered hosts (CWE-346)

Severity: Medium (Phase 2b row 22)
Mode: READ-ONLY scan — static data flow trace, not executed.

## Attacker position

Anyone who can apply the `vulnhunter` label to a crafted issue in the
repo being remediated (the code's own stated threat model —
vulnhunter-fix/prompts/parse_issues.md:368-373: "An attacker who can
apply the `vulnhunter` label to a crafted issue could otherwise inject
`Full report: https://attacker.example/...`").

## Trace

1. ENTRY: attacker authors a labeled issue containing:

   ```markdown
   Full report: https://github.evil.example/org/victim/blob/main/org/victim/2026-08-20/abc123/results_VULNHUNT_RESULTS_2026-08-20-000000/README.md
   ```

2. PROPAGATION:
   -> vulnhunter-fix/prompts/parse_issues.md:362-365 — REPORT_URL is
      split on `/blob/`; `PUBLISH_REPO = "https://github.evil.example/org/victim"`.
   -> vulnhunter-fix/prompts/parse_issues.md:374-385 — host extraction
      yields `PUBLISH_HOST="github.evil.example"`.
   -> vulnhunter-fix/prompts/parse_issues.md:386-393 — the allowlist:

      ```bash
      case "$PUBLISH_HOST" in
          github.com|*.github.com|github.*) ;;     # <- wildcard arm
          *)
              echo "ERROR: ... not on the allowlist." >&2; exit 1 ;;
      esac
      ```

      The `github.*` glob matches ANY host whose label starts with
      `github.` — including the attacker-registered
      `github.evil.example`. The comment at :368-373 claims this "matches
      GHE installations (github.<corp-domain>)" — nothing verifies the
      corp domain, so the prefix rule is the entire check.

3. SINK:
   -> vulnhunter-fix/prompts/parse_issues.md:404-409
      ```bash
      git -c init.templateDir= -c core.hooksPath=/dev/null clone \
          --template= --depth 1 \
          "$PUBLISH_REPO" "$PUBLISH_CLONE"
      ```
      The attacker's host is cloned; no other check exists between the
      allowlist and the clone.

4. IMPACT: the fix skill clones an attacker-controlled repository as
   its trusted "report source" — the attacker then feeds the remediation
   pipeline arbitrary finding/PoC/test content (steering what code gets
   written into the fix PR). Attacker goal achieved: origin spoofing of
   the report channel.

## Verification performed

- parse_issues.md:362-393 read: host extraction and the
  `github.com|*.github.com|github.*)` case arms confirmed.
- parse_issues.md:399-419 read: the clone sink with no intervening
  validation.
- Glob semantics: `github.*` is a prefix wildcard; `github.evil.example`
  matches (asserted in the exploit test).

See ../exploit_tests/test_vuln_022_publish_host_glob.py.

---

*Cross-links: [Exploit test](../exploit_tests/test_vuln_022_publish_host_glob.py) · [Back to report](../README.md)*
