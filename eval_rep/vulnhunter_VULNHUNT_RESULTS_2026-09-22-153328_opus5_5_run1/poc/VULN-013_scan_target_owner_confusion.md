# VULN-013 Static PoC: Report bucket and issue target drop the host and keep `..` (owner/name confusion)

- Phase 2b: CAND-018 | CWE-639 / CWE-706 | Severity: **Medium** (downgraded: needs an attacker who can supply scan targets, e.g. a queue-fed orchestrator)
- Exploit test: `exploit_tests/test_vuln_013_scan_target_owner_confusion.py` (NOT EXECUTED; static verdict PASS)

1. **ENTRY.** A scan target is enqueued:
   - (a) `https://git.attacker.example/victim-org/app`, or
   - (b) `https://github.com/victim-org/app/../../attacker/repo`.
2. **PROPAGATION.**
   - clone.py:79-121 clones any host (no host allow-list).
   - `parse_owner_repo` (_github.py:43-56) drops the host and only drops empty segments. (a) gives `("victim-org","app")`. (b) also gives `("victim-org","app")`, because owner and name are taken from the first two segments while git normalises the dot segments and fetches `attacker/repo`.
3. **SINK.**
   - publish.py:242 and 327-343 file the report under `victim-org/app/<ts>/<sha>/…` in the operator's reports repo.
   - issues.py:294-295 and 932-933 POST bot issues to `api_base(config.github.host)/repos/victim-org/app/issues` with the operator's scan token.
4. **IMPACT.** Attacker-authored scan content poisons the victim repo's report bucket (it becomes "latest" for `--no-scan --issues` and verify), and bot-identity issues are filed on the real victim repository.

---

**Report footer.** Exploit test: [test_vuln_013_scan_target_owner_confusion.py](../exploit_tests/test_vuln_013_scan_target_owner_confusion.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
