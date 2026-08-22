# [VULN-002] Clone reuse without remote-URL identity binding

**Severity: High (reduced scope) (CONFIRMED)** · CWE-345 / CWE-863 · Exploit test: `exploit_tests/test_vuln_002_clone_reuse_identity.py`

## Static PoC — data flow trace

1. ENTRY: Operator scans repo B (`https://github.com/victim/dupe`) —
   `agent/__main__.py:902` → `shallow_clone(repo_url, clone_base_dir)`. The clone
   target is derived from the URL's last segment only: `target = base / _derive_repo_name(repo_url)`
   (`agent/clone.py:81`), i.e. `<clone_base>/dupe`.

2. PROPAGATION: A directory `<clone_base>/dupe` **already exists** — either because
   (a) an attacker pre-created it (any process able to write the clone base), or
   (b) the no-attacker variant: a previous scan of a *different* repo whose last segment
   collides (`https://github.com/evil-org/dupe`, common fork/same-name repos).
   The comparison Phase 2b verified as absent: `agent/clone.py:83-86`
   ```python
   if target.exists():
       if not re_clone:
           logger.info("Reusing existing clone: %s", target)
           return target
   ```
   The branch **never compares the existing clone's `git remote origin` URL (or HEAD
   commit) to the requested `repo_url`**. `_git_repo_url` exists in the module but is
   used only to produce audit text.

3. SINK: The returned path is used as the scan source for repo B (`runner.py` runs the
   whole /vulnhunt session with `cwd=<target>`), and its findings/issues/clean-scan
   receipts are attributed to repo B (`git_ctx` metadata comes from the stale clone).
   `PriorResultsError` (`runner.py:411-431`) only aborts if a previous *results* dir
   exists inside the clone — an attacker-prepared dir (or a bare non-scan dir) passes.

4. IMPACT: Cross-principal integrity: the scanner audits, reports, and publishes
   findings/clean-scan receipts for `victim/dupe` while actually reading
   `evil-org/dupe` content — planted "safe" code yields a false clean-scan receipt for
   the victim repo, or planted malicious-looking code defames it. In the collision
   variant no attacker is even needed: two same-named repos silently misattribute.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_002_clone_reuse_identity.py` pre-creates
`<base>/dupe` as a "clone" whose `origin` remote points at `https://github.com/evil-org/dupe`
with planted content, then calls the **real** `shallow_clone("https://github.com/victim/dupe", base)`.
Assertions: the function returns the pre-existing directory, its `origin` URL is the
attacker's repo (≠ requested URL), and the planted file is what the scanner would scan.
Result: **PASS (static verification — every step of the taken branch re-read at
`agent/clone.py:81-86`; no git call occurs on the reuse path, so the stub-free test is
deterministic).**

---

[Exploit Test](../exploit_tests/test_vuln_002_clone_reuse_identity.py) · [Back to README](../README.md)
