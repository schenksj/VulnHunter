# VULN-002 — Clone directory keyed on bare repo basename; cross-owner cache collision

- **Severity:** Medium
- **CWE:** CWE-706 (Use of Incorrectly-Resolved Name) / CWE-349
- **Phase 2b origin id:** SG-1 INJ VULN-SG1-INJ-003

## Static Data Flow Trace

**Step 1 — ENTRY.** The attacker gets their own repo scanned first (or simply names a repo the
same as a victim's). Concrete value passed as the operator scan target on run #1:

```
https://github.com/attacker-org/vulnhunter
```

**Step 2.** `agent/__main__.py:902-909` → `shallow_clone(repo_url, config.scan.clone_base_dir, ...)`
with default `clone_base_dir = "./clones"` (`agent/config.py`, `scan.clone_base_dir` default `./clones`).

**Step 3 — `agent/clone.py:44-53`.** `_derive_repo_name` throws away scheme, host and owner:

```python
parsed = urlparse(repo_url)
path = parsed.path or repo_url
last = path.rstrip("/").split("/")[-1]      # "vulnhunter"
```

`_derive_repo_name("https://github.com/attacker-org/vulnhunter")` == `"vulnhunter"` ==
`_derive_repo_name("https://github.com/capitalone/vulnhunter")`.

**Step 4 — `agent/clone.py:81`.** `target = base / _derive_repo_name(repo_url)` → `./clones/vulnhunter`.
Run #1 clones the attacker tree there.

**SINK — `agent/clone.py:83-86`.** Run #2 scans the *victim* URL
`https://github.com/capitalone/vulnhunter`:

```python
if target.exists():
    if not re_clone:                     # re_clone defaults to False (clone.py:61)
        logger.info("Reusing existing clone: %s", target)
        return target                    # clone.py:86 — attacker's tree returned
```

No `git remote get-url origin` check, no HEAD/identity comparison, no ownership record exists
between line 81 and the `return` at line 86. `--re-clone` is a `store_true` opt-in.

## IMPACT
The scanner reads and reports on **attacker-authored source** while every downstream artifact
(results dir name, audit `repo_slug`, posted GitHub issues) attributes it to the victim
repository. The attacker can plant code that yields fabricated findings against the victim, or
plant clean code so a real victim finding is never scanned. Requires a shared scanner host and
attacker-first ordering, hence Medium.

---

**Exploit test:** [../exploit_tests/test_vuln_002_clone_cache_basename_collision.py](../exploit_tests/test_vuln_002_clone_cache_basename_collision.py)
**Report:** [../README.md](../README.md) — see the [VULN-002 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
