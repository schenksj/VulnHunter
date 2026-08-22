# [VULN-001] Clone-base path traversal → destructive `rmtree` of clone-base parent

**Severity: High (CONFIRMED)** · CWE-22 / CWE-406 · Exploit test: `exploit_tests/test_vuln_001_clone_base_traversal.py`

## Static PoC — data flow trace

1. ENTRY: The operator runs a scan of an attacker-influenced repo URL, e.g.
   `vulnhunter-agent --mode=scan --repo https://attacker.example/a/..`
   → `vulnhunter-agent/agent/__main__.py:902` calls `shallow_clone(repo_url, clone_base_dir, ...)`
   (verify-mode equivalent: `agent/verify_resolve.py:148,188` via `clone_target_repo`/`clone_additional_repo`).
   All three production call sites were verified in Phase 2b (3/3).

2. PROPAGATION: `shallow_clone` derives the on-disk clone directory from the URL:
   → `agent/clone.py:79-81`
   ```python
   base = Path(clone_base_dir).expanduser().resolve()
   base.mkdir(parents=True, exist_ok=True)
   target = base / _derive_repo_name(repo_url)
   ```
   `_derive_repo_name` (`agent/clone.py:44-53`) takes the last path segment and sanitizes it
   with `re.sub(r"[^A-Za-z0-9._-]", "_", last)` — **`.` is in the allowed class**, so the
   traversal tokens `.` and `..` survive verbatim:
   - `https://attacker.example/a/..` → last = `".."` → `target = base / ".."` = **parent of the clone base**
   - `https://attacker.example/a/.` → last = `"."` → `target = base / "."` = **the clone base itself**

3. SINK (destructive): `agent/clone.py:83-88`
   ```python
   if target.exists():
       if not re_clone:
           ... return target                      # scan-scope escape: reused "clone" is the parent dir
       logger.info("Removing existing clone (re-clone requested): %s", target)
       shutil.rmtree(target)                      # deletes clone-base PARENT (and everything beside it)
   ```
   With `--re-clone` (a first-class CLI option) the attacker-chosen URL name directs
   `shutil.rmtree` at the clone base's **parent directory** — e.g. `~/vulnhunter-clones/..` =
   the user's home directory tree — before the subsequent `git clone` fails harmlessly.
   Without `--re-clone`, the same URL makes the "clone" resolve to a pre-existing unrelated
   directory which the scanner then treats as the scanned source (scope escape).

4. IMPACT: Arbitrary destructive deletion of every directory sibling to the clone base
   (operator home dir in the default layout), or scanning/attributing findings to a
   directory outside the intended clone scope. Reachable on **every scan** (`__main__.py:902`)
   with only control of the repo URL string.

## Empirical result (this machine)

`exploit_tests/test_vuln_001_clone_base_traversal.py` runs the **real** `shallow_clone`
(git layer stubbed, filesystem layer real) in a temp tree:
`victim-file.txt` and a sibling `victim-dir/` placed **beside** the clone base are deleted by
the `rmtree` triggered purely by the URL `https://attacker.example/a/..` with `re_clone=True`.
The literal payload reaches the sink as `shutil.rmtree(PosixPath('<tmp>/clones/..'))`.
Result: **PASS — attacker's goal (deletion outside clone base) achieved.**

---

[Exploit Test](../exploit_tests/test_vuln_001_clone_base_traversal.py) · [Back to README](../README.md)
