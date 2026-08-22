[VULN-001] Static PoC: Clone-reuse identity confusion (CWE-441/345)

READ-ONLY AUDIT — static data flow trace, not executed.

Attack precondition: operator scans two attacker-influenceable URLs over time
sharing a derived repo name (basename twin), or a URL whose final path segment
is a dot-segment. No re_clone flag on the second scan.

1. ENTRY: Operator runs scan #1 against attacker repo:
     vulnhunter-agent --mode=scan https://github.com/acme/evil.git
   -> agent/__main__.py:902   clone_dir = shallow_clone(repo_url, clone_base,
                                re_clone=args.re_clone, ...)
   -> agent/clone.py:81       target = base / _derive_repo_name(repo_url)
   -> agent/clone.py:44-53    _derive_repo_name: last = path.rstrip("/").split("/")[-1]
                              char class [A-Za-z0-9._-] KEEPS dots; "evil" -> target
                              <base>/evil ; clone created; attacker content present.

2. PROPAGATION: Operator later runs scan #2 against the victim twin URL whose
   derived name collides, e.g. https://github.com/acme/evil (same name after a
   repo rename the attacker timed), or attacker lures a scan of
   https://github.com/acme/.. (last segment ".." -> char class keeps it ->
   target = base/"..").
   -> agent/clone.py:83-86    if target.exists(): if not re_clone:
                              logger.info("Reusing existing clone"); return target
   NO `git remote get-url origin` comparison anywhere in the reuse branch
   (verified: clone.py:83-86 is the whole guard).

3. SINK: The stale (attacker-controlled) clone is scanned as if it were the
   victim repo; results are then published / issues POSTed under the VICTIM
   identity with the operator's token:
   -> agent/publish.py:327-343   rel_path uses source_owner/source_name parsed
                                 from the victim URL, content from stale clone
   -> agent/__main__.py:1052-1053 issues stage POSTs to the victim repo.

4. IMPACT: Attacker's planted content is security-scanned and the results are
   attributed to / published into the victim repository — identity confusion
   (CWE-441 confused deputy) with the operator's token as the deputy. Scan
   findings can also be steered by the planted tree.


---

**Exploit test**: [exploit_tests/test_vuln_001_clone_reuse_identity_confusion.py](../exploit_tests/test_vuln_001_clone_reuse_identity_confusion.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
