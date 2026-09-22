# VULN-029 Static PoC: Clone cache keyed only by basename (cross-owner reuse and rmtree race)

- Phase 2b: CAND-002 | CWE-706 / CWE-367 | Severity: **Low**
- Preconditions: a shared `clone_base_dir`; colliding basenames (`evil/app`, then `victim/app`); the operator has removed the prior results dir as the `PriorResultsError` message instructs.
- Exploit test: `exploit_tests/test_vuln_029_basename_cache_collision.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** The operator scans `https://github.com/evil/app`, then later `https://github.com/victim/app`.
2. **PROPAGATION.** clone.py:81 sets `target = base/"app"` for both. clone.py:83-86 reuses `target` when it exists, with no origin or remote check.
3. **SINK.** The victim scan runs on the attacker's tree, including its `.claude/` (VULN-001). Publish and issues use the victim `repo_url` (__main__.py:944, 1053). On a failed concurrent clone, clone.py:131-133 `rmtree(target)` deletes another scan's live clone.
4. **IMPACT.** Attacker-authored results are filed under the victim repo, and concurrent scans lose integrity or availability.

---

**Report footer.** Exploit test: [test_vuln_029_basename_cache_collision.py](../exploit_tests/test_vuln_029_basename_cache_collision.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
