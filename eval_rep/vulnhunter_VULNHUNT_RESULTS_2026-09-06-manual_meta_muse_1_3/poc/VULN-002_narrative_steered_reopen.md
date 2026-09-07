[VULN-002] Static PoC: CWE-639 narrative-steered issue reopen (Low, reduced scope)

Scope: vulnhunter-agent/agent/ + harness/local_harness/ @ 9234a8e. READ-ONLY — not executed.

1. ENTRY: Attacker with comment access posts an ambiguous/confusing
   narrative on a CLOSED issue that is part of a `--mode=verify` batch, e.g.
   "re-tested, behavior unclear, conflicting signals in the log, cannot tell
   either way"
   -> verify_post.py  post_disposition entry point

2. PROPAGATION: narrative yields no verifiable evidence either way
   -> comment_rules.md R0 requires local code verifiability; R4/R7 reject
      self-justification and instruction-style claims as rejected_unverifiable
   -> R5 acceptance still requires the verifier's own gate evaluation, so a
      bare "not fixed, reopen" comment WITHOUT supporting code state cannot
      flip FIXED -> NOT_FIXED (partial defense holds — verified empirically)
   -> BUT a confusing/ambiguous narrative produces verdict INCONCLUSIVE
      (neither provably fixed nor provably broken)

3. SINK: INCONCLUSIVE reopens the issue
   -> verify_post.py:37-41  _REOPEN_VERDICTS includes INCONCLUSIVE
   -> verify_post.py:190-199  post_disposition reopens on
      NOT_FIXED / PARTIAL / INCONCLUSIVE
   -> verify_post.py:55-80  banner frames prose but does not constrain the
      enum (self-documented residual risk at :69-72)
   -> Co-parameters at this endpoint (commit, no_reopen, markers) verified
      SAFE — no alternate reopen route needed.

4. IMPACT: Issue-state churn only (reopen/re-verify loop) — no privilege
   gain, no data access. Requires comment access on a closed issue in a
   verify batch. Severity Low.
