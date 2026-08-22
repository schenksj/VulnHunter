[VULN-003] Static PoC: Prior-results fail-loud scan denial (CWE-400)

READ-ONLY AUDIT — static data flow trace, not executed.

1. ENTRY: Attacker commits a directory named e.g.
   `docs_VULNHUNT_RESULTS_evil/` at the top level of their repo and gets the
   operator to scan that repo (the normal use case — the tool scans
   attacker-influenceable repos by design).

2. PROPAGATION: Every scan invocation calls the guard before the LLM starts:
   -> agent/runner.py:411-431  _check_no_prior_results(clone_dir)
      priors = [entry.name for entry in clone_dir.iterdir()
                if entry.is_dir() and "_VULNHUNT_RESULTS_" in entry.name]
   Substring match only — no canonical-name regex, no git-tracked check.
   Called from run_vulnhunt on every scan (caller path
   agent/__main__.py:910 run_vulnhunt -> runner).

3. SINK:
   -> agent/runner.py:426-431  raise PriorResultsError(
        "Existing VulnHunter results directory/directories in ...")
   Unconditional — the scan aborts before doing any work, every time,
   until the operator manually removes the directory from the clone.

4. IMPACT: Deterministic, repeatable denial of scan against the attacker's
   own repo (bounded blast radius — only repos carrying the decoy dir; fail
   loud, operator must intervene). Low severity: attacker burns their own
   repo's scannability but can also plant the decoy via PR into a victim
   repo to block its scans.


---

**Exploit test**: [exploit_tests/test_vuln_003_prior_results_fail_loud_dos.py](../exploit_tests/test_vuln_003_prior_results_fail_loud_dos.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
