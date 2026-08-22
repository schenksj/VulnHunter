# [VULN-005] Static PoC: clone target dir path traversal via unsanitized repo name

**Severity**: Medium (reduced from High)
**CWE**: CWE-22 / CWE-905
**Phase 2b ref**: VULN-SG4-01
**Key locations**: `harness/local_harness/batch/run.py:29,54,55`; `harness/local_harness/clone.py:130,132,136`; contrast `vulnhunter-agent/agent/clone.py:52` (`_derive_repo_name`)

## Preconditions
- `shallow_clone` called from `batch/run.py:55` (`cmd_scan`, `batch-run` production).
- `REPO_LIST.txt` is operator-local config (`harness/local_harness/config.py:39`), not
  remote-attacker input — the reason severity is Medium (reduced from High). This is a
  confused-deputy footgun, not remote RCE.
- `repo_name_from_url` does `url.rstrip("/").split("/")[-1]` — `split("/")[-1]` limits
  traversal to ONE level (parent = `REPO_ROOT`).

## Data Flow Trace

1. ENTRY: Operator's `REPO_LIST.txt` contains a URL whose last path segment is `..`:
   `https://github.com/attacker/../`
   -> `harness/local_harness/batch/run.py:37`  `urls = parse_repo_list()`
   -> `harness/local_harness/batch/run.py:53`  `name = repo_name_from_url(url)`

2. PROPAGATION: `repo_name_from_url` is unsanitized (contrast
   `agent/clone.py:52` `_derive_repo_name` which does `re.sub(r"[^A-Za-z0-9._-]","_",last)`):
   -> `harness/local_harness/batch/run.py:29`  `name = url.rstrip("/").split("/")[-1]`
   Concrete: `url.rstrip("/").split("/")[-1]` on `"https://github.com/attacker/../"` → `".."`
   -> `harness/local_harness/batch/run.py:54`
      `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)`
      → `os.path.join(BATCH_CLONE_BASE_DIR, "..")` = parent of `BATCH_CLONE_BASE_DIR`
      (= `REPO_ROOT`)
   -> `harness/local_harness/batch/run.py:55`
      `target_dir, error = shallow_clone(url, target_dir, re_clone=args.re_clone)`

3. SINK: With `--re-clone`, the existing target dir is removed and then the clone runs
   into the parent:
   -> `harness/local_harness/clone.py:130`  `shutil.rmtree(target_dir)` — rmtree of
      `REPO_ROOT` (the parent dir)
   -> `harness/local_harness/clone.py:132`  `os.makedirs(os.path.dirname(target_dir), exist_ok=True)`
   -> `harness/local_harness/clone.py:136-138`
      `subprocess.run(["git", "clone", "--depth", "1", url, target_dir], ...)`
      → clones attacker repo into `REPO_ROOT`

4. IMPACT: With `--re-clone`, `shutil.rmtree` destroys the parent of `BATCH_CLONE_BASE_DIR`
   (all sibling repos), then `git clone` writes the attacker's repo into that parent
   directory. One-level traversal only (parent = `REPO_ROOT`). Operator-local config
   trigger → confused-deputy footgun, Medium severity.

---

**Exploit test**: [`../exploit_tests/test_vuln_005_clone_dir_path_traversal.py`](../exploit_tests/test_vuln_005_clone_dir_path_traversal.py) — PASS (static, not executed; read-only audit)
**Back to**: [`../README.md`](../README.md)
