# [VULN-019] `github.*` host glob admits attacker-controlled DNS in the fix flow

**Severity: Medium (CONFIRMED)** · CWE-290 / CWE-918 · Exploit test: `exploit_tests/test_vuln_019_github_glob_attacker_dns.py`

## Static PoC — data flow trace

1. ENTRY: `/vulnhunter-fix` in-place mode parses an attacker-influenceable issue
   body's `Full report:` URL (issue authors with the `vulnhunter` label /
   triage rights — the flow is explicitly designed to consume issue text).
   `parse_issues.md:362-365` splits it into `PUBLISH_REPO` + nested path.

2. PROPAGATION: The host allowlist (`parse_issues.md:386-393`, verbatim from the
   skill that the LLM executes):
   ```bash
   case "$PUBLISH_HOST" in
       github.com|*.github.com|github.*) ;;
       *) echo "ERROR: ... not on the allowlist." >&2; exit 1 ;;
   esac
   ```
   The third alternative `github.*` matches **any DNS label starting with
   `github.`** — e.g. `github.evil-attacker.example` (attacker-registered
   domain). The same glob exists in `scripts/detect_mode.sh:73`.

3. SINK: `parse_issues.md:407-409` clones `$PUBLISH_REPO` — the attacker's
   server — into `.vulnhunter-fix/publish/repo`, and Step 5 (`:462-478`,
   `:540-562`) feeds the attacker's README to the findings-extraction subagent:
   the attacker becomes the report source for the remediation flow (fabricated
   "findings", fake locations, steered fixes).

4. IMPACT: An attacker who can get a labeled issue read (label/triage rights or
   prompt-injected marker text) redirects the entire fix pipeline to trust
   attacker-authored "scan results" — the LLM-mediated remediation then plans
   and delivers changes driven by attacker content.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_019_github_glob_attacker_dns.py` extracts the **actual
case statement from `parse_issues.md`** (so the test can't drift from the
shipped skill) and executes it with `PUBLISH_HOST=github.evil-attacker.example`:
asserts the host is **accepted** (the error branch is not taken), and asserts
`detect_mode.sh` carries the same glob. Result: **PASS (static verification —
glob re-read at `parse_issues.md:386-393`; `detect_mode.sh:73` same pattern).**

---

[Exploit Test](../exploit_tests/test_vuln_019_github_glob_attacker_dns.py) · [Back to README](../README.md)
