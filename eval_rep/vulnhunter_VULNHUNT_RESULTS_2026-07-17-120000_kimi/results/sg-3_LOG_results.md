# SG-3 LOG Trace Results

## Input #19 — REPO_LIST.txt `raw_url` (batch repo list lines)
- **CROSS-CLASS (#19, sink harness/local_harness/clone.py:136, suspected class: NAV / SSRF + path traversal)**
- Attacker-controlled repo URL flows into `git clone` via `shallow_clone` (`clone.py:136`) and into `target_dir` path construction (`batch/run.py:54`).
- LOG assessment: no race-condition, cache-isolation, credential-scope, crypto, integer-overflow, prototype-pollution, or resource-exhaustion sinks reached for this input under LOG classification.

## Input #20 — benchmark `source_code_url`
- **CROSS-CLASS (#20, sink harness/local_harness/clone.py:95, suspected class: NAV / SSRF + path traversal)**
- Parsed `repo_url`/`commit_hash` flow into `clone_at_commit` (`benchmark/run.py:124`), reaching `git remote add origin` (`clone.py:69`), `git fetch` (`clone.py:74`), and `git clone` (`clone.py:95`) with attacker-controlled URLs; target directory built from user-controlled repo_name/commit (`clone.py:25`).
- LOG assessment: no race-condition, cache-isolation, credential-scope, crypto, integer-overflow, prototype-pollution, or resource-exhaustion sinks reached for this input under LOG classification.
