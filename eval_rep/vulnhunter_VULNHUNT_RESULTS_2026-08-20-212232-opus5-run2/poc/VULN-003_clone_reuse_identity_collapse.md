# VULN-003 — Reused clone tree flows into audit/attribution without origin verification

- **Severity:** Medium
- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity)
- **Phase 2b origin id:** SG-1 LOG VULN-SG1-LOG-001

## Static Data Flow Trace

Same collision primitive as VULN-002 (`agent/clone.py:44-53` + `clone.py:81-86`); this trace
follows the *identity* consequence rather than the content one.

**Step 1 — ENTRY.** Attacker repo scanned first on a shared host:
`https://github.com/attacker-org/vulnhunter` → clone at `./clones/vulnhunter` with
`.git/config` origin = `https://github.com/attacker-org/vulnhunter`.

**Step 2 — `agent/clone.py:83-86`.** Next run for `https://github.com/capitalone/vulnhunter`
returns that existing tree (`re_clone` False by default).

**Step 3 — `agent/__main__.py:910`.** The returned path becomes `clone_dir` for `run_vulnhunt`.

**Step 4 — `agent/runner.py:570`.** `git_ctx = _git_context(clone_dir)`.

**Step 5 — `agent/runner.py:296-300`.** `_git_repo_url` runs `git remote get-url origin`
*inside the reused tree* — so it faithfully reports the **attacker's** origin.

**SINK — `agent/runner.py:571-580`.** The literal value that lands in the audit stream is:

```
repo_slug = "attacker-org/vulnhunter"
```

from `repo_slug = _repo_slug_from_url(git_ctx["repo_url"], clone_dir.name)` (runner.py:571),
emitted by `_audit.build_scan_started(..., repo_slug=repo_slug, target_sha=git_ctx["head_sha"])`
(runner.py:573-580) — while the operator believes they scanned `capitalone/vulnhunter`.
Nothing between `clone.py:81` and `clone.py:86` compares requested URL to tree origin.

## IMPACT
Permanent, silent mis-attribution in the compliance/audit record: the scan that the operator
requested for repo A is recorded (and its findings/SHA pinned) against repo B. The victim repo
appears "scanned" in the audit stream when it was never fetched. Exploitation needs repeated
`python -m agent --mode=scan` runs sharing one `clone_base_dir`, attacker-first — the fleet
harness (`harness/local_harness/scan.py`) does not use this path — hence Medium.

---

**Exploit test:** [../exploit_tests/test_vuln_003_clone_reuse_identity_collapse.py](../exploit_tests/test_vuln_003_clone_reuse_identity_collapse.py)
**Report:** [../README.md](../README.md) — see the [VULN-003 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
