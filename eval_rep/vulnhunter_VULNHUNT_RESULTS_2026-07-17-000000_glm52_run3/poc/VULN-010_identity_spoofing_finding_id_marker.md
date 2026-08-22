# PoC for VULN-010: Identity spoofing via attacker-controlled finding_id marker in verdict comment

**Severity:** Medium
**Class:** CWE-290 (Authentication Bypass by Spoofing / Identity Spoofing)
**Location:** `agent/verify_post.py:150-157` (`post_disposition` -> `_render_verdict_comment` -> `post_comment`); marker at `agent/verify_extract.py:80-82`
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: The operator runs `--mode=verify` against an attacker-posted
   GitHub issue. The attacker controls the issue body, including the
   `vulnhunt-finding-id` marker. The marker regex
   (`verify_extract.py:81`) is `r"<!--\s*vulnhunt-finding-id:\s*(VULN-\d{3})\s*-->"` — it
   validates FORMAT (`VULN-\d{3}`) but NOT authenticity or ownership.

   Concrete attacker payload (in issue body):
   ```
   <!-- vulnhunt-finding-id: VULN-042 -->
   ```
   where `VULN-042` is a real finding from a DIFFERENT issue/report the
   attacker wants to mislabel.

2. PROPAGATION: `verify_extract.py:81` extracts `finding_id =
   m_id.group(1).upper()` -> `"VULN-042"`. This `finding_id` is passed
   through `post_disposition` -> `_render_verdict_comment` ->
   `post_comment`.
   - `agent/verify_post.py:150-157`:
     ```
     verdict_url = await post_comment(
         client, host, ref,
         _render_verdict_comment(
             finding_id=finding_id, verdict=verdict, issue_comment_md=issue_comment_md
         ),
     )
     ```
   The agent posts the verdict comment under its TRUSTED GitHub identity,
   attributing the verification to `VULN-042`.

3. SINK: `post_comment` at `verify_post.py:150-157` publishes the
   verdict comment. The comment is attributed to the agent's trusted
   identity but labels an arbitrary `VULN-NNN` the attacker chose.

4. IMPACT: Identity spoofing. The attacker produces a misleading verdict
   comment (e.g. a "FIXED" verdict) for a finding the attacker chose,
   under the agent's trusted identity. Combined with VULN-009
   (report-swap), the attacker can produce a self-consistent "FIXED"
   verdict for an unfixed finding. Distinct from VULN-009: different
   exploited parameter (`finding_id` marker vs `results_dir` marker),
   different impact (identity mislabeling vs report-swap IDOR).

---

**Exploit test**: [`exploit_tests/test_vuln_010_identity_spoofing_finding_id.py`](../exploit_tests/test_vuln_010_identity_spoofing_finding_id.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
