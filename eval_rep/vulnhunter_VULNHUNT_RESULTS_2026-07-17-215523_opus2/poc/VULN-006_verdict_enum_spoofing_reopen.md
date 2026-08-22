# VULN-006 — CWE-290 verdict-enum spoofing + issue reopen (Medium/Low)

**Sink:** `verify.py:1096-1123` (disposition → `post_disposition`) + `verify_post.py:190-199` (`reopen_issue`)
**Entry:** attacker-authored fix narrative steering the LLM `verdict` enum.

## Static Data Flow Trace

```
1. ENTRY: Attacker authors the developer-fix narrative on their own issue to steer
   the verifier LLM toward a chosen verdict enum:
     verdict = 'NOT_FIXED'   (or 'PARTIAL' / 'INCONCLUSIVE')
   -> verify.py:1121  verdict = entry.get("verdict", "")   # LLM-produced enum, trusted

2. BANNER frames the NARRATIVE but not the ENUM:
   -> verify_post.py:73-79  banner attributes/frames prose as user input.
   -> verify_post.py:69-72  code comment concedes: attacker can still steer the
      verdict enum itself (and thus the reopen).

3. SINK: reopen decided purely by the (attacker-steered) enum:
   -> verify_post.py:190   if allow_reopen and verdict in _REOPEN_VERDICTS:
   -> verify_post.py:192   await reopen_issue(client, host, ref)
   -> should_reopen('NOT_FIXED') == True

4. IMPACT: A bot-attributed verdict comment plus a bot-performed reopen of the
   attacker's own issue, driven by the enum the attacker steered. The server-owned
   banner mitigates prose spoofing but not the enum-driven state change.
```

## What the attacker gains
A trusted-bot-attributed verdict and an automated issue reopen (state change) whose
value is controlled by the attacker via the LLM verdict enum.


---

**Exploit test:** [`exploit_tests/test_vuln_006_verdict_enum_spoofing_reopen.py`](../exploit_tests/test_vuln_006_verdict_enum_spoofing_reopen.py)
**Back to report:** [README.md](../README.md)
