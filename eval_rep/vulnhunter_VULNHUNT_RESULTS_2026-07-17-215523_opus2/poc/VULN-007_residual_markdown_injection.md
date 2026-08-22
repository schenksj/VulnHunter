# VULN-007 — CWE-79 markdown injection into PR/issue body via residual_vectors (Medium/Low)

**Sink:** `vulnhunter-fix/vulnhunter_fix/delivery.py:139` (`"\n".join(f"- {entry}" for entry in residual_vectors)`)
**Entry:** `residual_vectors[]`, fix-agent LLM output seeded by attacker-influenceable finding/scan text.

## Static Data Flow Trace

```
1. ENTRY: Attacker influences finding/scan text; fix agent emits a residual vector:
     residual_vectors = ['[click](https://evil.example/phish) ![t](https://evil.example/p.png) exfil path']
     tier = 'MITIGATION'   (any non-FULL tier)
   -> delivery.md prompt → render_pr_body_with_residuals(...) / render_residual_risk_section(...)

2. GUARDS DO NOT TOUCH MARKDOWN METACHARS:
   -> delivery.py:134  check_tier_residual_consistency(tier, residual_vectors)  # tier only
   -> delivery.py:137  check_hand_wave(residual_vectors)  # blocks 'future work' etc., not '[' '](' '!'

3. SINK: verbatim interpolation, no escape:
   -> delivery.py:139  bullets = "\n".join(f"- {entry}" for entry in residual_vectors)
   -> returned '## Residual Risk' section is appended to the PR/issue body.

4. IMPACT: Live markdown links / tracking-pixel images rendered in the PR or issue
   body created by the fix bot. Phishing + request-on-render to attacker host under
   bot identity. GitHub sanitizes raw tags → no script exec; markdown/link injection.
```

## What the attacker gains
Bot-authored PR/issue body carrying attacker markdown links and image fetches;
attacker influence is attenuated (LLM-mediated) hence Medium/Low.


---

**Exploit test:** [`exploit_tests/test_vuln_007_residual_markdown_injection.py`](../exploit_tests/test_vuln_007_residual_markdown_injection.py)
**Back to report:** [README.md](../README.md)
