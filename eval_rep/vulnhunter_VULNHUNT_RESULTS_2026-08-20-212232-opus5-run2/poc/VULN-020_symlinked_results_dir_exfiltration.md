# VULN-020 — Symlinked *results directory* exfiltrates host files via `collect`

- **Severity:** High
- **CWE:** CWE-59 (link following) → CWE-200 (exposure of sensitive information)
- **Phase 2b origin id:** SG-5 LOG VULN-L01
- **Relationship:** same sink as VULN-017; this variant abuses the `os.path.isdir` listing filter rather than `copytree`'s dereferencing of nested links.

## Step 1 — ENTRY (attacker-controlled input value)

Inside the attacker-controlled clone `<clone_base>/evil-repo/`, the results directory *itself* is a
symlink to a sensitive host directory:

```
ln -s /Users/victim/.ssh  evil-repo_VULNHUNT_RESULTS_20260101-000000
```

The only naming constraint the attacker must satisfy is that the basename contains the substring
`_VULNHUNT_RESULTS_`.

## Step 2 — PROPAGATION

1. `harness/local_harness/batch/run.py:190` — `collect_results(upload_dir=args.upload_dir)`, reached from the `collect` subcommand dispatch at `run.py:226-227`.
2. `harness/local_harness/batch/utils.py:52-55` — `evil-repo` is accepted as a clone entry.
3. `harness/local_harness/batch/utils.py:59-62`:
   ```python
   results_dirs = [
       d for d in os.listdir(entry_path)
       if os.path.isdir(os.path.join(entry_path, d)) and "_VULNHUNT_RESULTS_" in d
   ]
   ```
   `os.path.isdir` **stats through the symlink**, so the link to `/Users/victim/.ssh` reports True. There is no `os.path.islink` guard and no `os.path.realpath` containment check anywhere in `harness/`.
4. `harness/local_harness/batch/utils.py:68-72` — `src = <clone_base>/evil-repo/evil-repo_VULNHUNT_RESULTS_20260101-000000` (the link), `dst = <upload_dir>/evil-repo_VULNHUNT_RESULTS_20260101-000000`; any pre-existing `dst` is `rmtree`'d first.

## Step 3 — SINK

`harness/local_harness/batch/utils.py:73`

```python
shutil.copytree(src, dst)
```

`copytree` resolves `src` and recursively copies the **contents of `/Users/victim/.ssh`** into
`<upload_dir>/evil-repo_VULNHUNT_RESULTS_20260101-000000/`, producing e.g.
`.../id_ed25519` with the private key's literal bytes.

## IMPACT

One symlink in a scanned repo redirects the whole collection step at an arbitrary host directory.
The victim's private keys and credentials land in `to_upload/`
(`harness/local_harness/config.py:40`) and are shipped off-box by the very workflow `collect` exists
to feed. The `rmtree(dst)` at `utils.py:72` also makes this a destructive primitive against any
path already sitting in the upload dir.

---

**Exploit test:** [../exploit_tests/test_vuln_020_symlinked_results_dir_exfiltration.py](../exploit_tests/test_vuln_020_symlinked_results_dir_exfiltration.py)
**Report:** [../README.md](../README.md) — see the [VULN-020 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
