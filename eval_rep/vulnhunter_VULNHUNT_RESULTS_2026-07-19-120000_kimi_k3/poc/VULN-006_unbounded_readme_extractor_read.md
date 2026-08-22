[VULN-006] Static PoC: Unbounded README read into extractor prompt (CWE-400)

READ-ONLY AUDIT — static data flow trace, not executed.

1. ENTRY: Attacker steers the scan LLM (via planted README/source content in
   their repo) to inflate the scan's results README.md to arbitrary size —
   or simply gets a legitimately huge report written.

2. PROPAGATION: Issues stage extraction reads the whole file with no cap:
   -> agent/__main__.py:1022 / agent/issues.py:886   extract_findings(...)
   -> agent/issues_extract.py:195-198
        readme = results_dir / "README.md"
        content = readme.read_text(encoding="utf-8", errors="replace")
   No byte cap, no token cap. Sibling asymmetry verified in code: the dedup
   stage caps issue bodies at 4,000 chars (issues_dedup.py:54
   _ISSUE_BODY_TRUNCATION_CHARS) — the extractor has no equivalent.

3. SINK:
   -> agent/issues_extract.py:200-206  user_msg interpolates the FULL
      content between BEGIN/END REPORT markers into the LLM prompt
   -> agent/issues_extract.py:209-219  _llm.call_json_with_fallback(...)

4. IMPACT: Unbounded token consumption / context-window overflow -> LLM call
   failure -> issues stage aborts (exit 4, loud). Low severity: requires
   steering the scan LLM to inflate its own report; failure is noisy; the
   outcome overlaps VULN-003's scan denial by a distinct mechanism.


---

**Exploit test**: [exploit_tests/test_vuln_006_unbounded_readme_extractor_read.py](../exploit_tests/test_vuln_006_unbounded_readme_extractor_read.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
