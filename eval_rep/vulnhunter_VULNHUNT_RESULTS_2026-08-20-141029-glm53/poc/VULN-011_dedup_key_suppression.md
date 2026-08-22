# [VULN-011] Forged `vulnfix-key` marker silently suppresses finding re-reporting

**Severity: Medium (CONFIRMED)** · CWE-345 / CWE-290 · Exploit test: `exploit_tests/test_vuln_011_dedup_key_suppression.py`

## Static PoC — data flow trace

1. ENTRY: Every finding issue posted by the scanner embeds its dedup key in a
   **world-readable** footer marker (`templates/issue_body.md:40`):
   `<!-- vulnfix-key: {IDEMPOTENCY_KEY} -->` where the key is
   `SHA-256(location|cwe|root_cause)[:16]` (`issues_extract.py:115-121`) over
   fields the issue body itself displays. Any GitHub user who can read the repo's
   issues can copy the 16-hex key.

2. PROPAGATION: On the next scan, `issues.py:920` runs `issues_dedup.dedup`
   against **all open issues carrying the dedup label** — including issues
   authored by arbitrary GitHub users (anyone who can open an issue and gets/
   applies the label, or whose issue text survives label filtering).
   `_KEY_RE` (`issues_dedup.py:40`) validates only the hex shape:
   `<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->`. `_key_pass` (`issues_dedup.py:103-115`)
   builds `by_key` from **every** open issue body and matches findings whose
   `vulnfix_key` appears there — no authorship check, no issue-content
   relationship required.

3. SINK: `issues.py:928-958` — a match produces `duplicate_map` and the posting
   loop `continue`s: the finding is **never posted**; only a log line and a
   run-summary `SkippedIssue` record it. Nothing appears on GitHub.

4. IMPACT: Durable, silent suppression of vulnerability re-reporting: the
   attacker opens (or edits) an issue on the target repo whose body contains the
   stolen marker `<!-- vulnfix-key: <key> -->` — from then on, every future scan
   silently drops that finding while the operator's GitHub view shows nothing.
   Attack cost: read one issue + open one issue.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_011_dedup_key_suppression.py`:
(a) renders a real issue body and re-derives the key from its public text alone
(proving the key is world-readable);
(b) feeds `_key_pass` the real finding plus an **unrelated attacker-authored
issue** carrying the copied marker and asserts the match → skip decision;
(c) asserts the skip is silent on the GitHub side (no artifact is produced for a
skipped finding — `issues.py` records only `summary.skipped`). Result: **PASS
(static verification — `_KEY_RE`/`_key_pass` re-read at `issues_dedup.py:40,
99-115`; skip branch at `issues.py:942-958`).**

---

[Exploit Test](../exploit_tests/test_vuln_011_dedup_key_suppression.py) · [Back to README](../README.md)
