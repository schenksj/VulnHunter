# VULN-017 — Symlink-following `copytree` in `collect_results` exfiltrates host files

- **Severity:** High
- **CWE:** CWE-59 (link following) → CWE-200 (exposure of sensitive information)
- **Phase 2b origin id:** SG-5 INJ VULN-SG5-001

## Step 1 — ENTRY (attacker-controlled input value)

The harness clones attacker-supplied repos from `REPO_LIST.txt` and scans them with an agent that
has `Write`/`Bash` (see VULN-018). Anything under the clone dir is attacker-controlled. A hostile
repo (or an injected scan agent) creates, inside the clone at
`<clone_base>/evil-repo/evil-repo_VULNHUNT_RESULTS_20260101-000000/`:

```
ssh_key  ->  /Users/victim/.ssh/id_ed25519      (a symlink)
aws      ->  /Users/victim/.aws                 (a symlink to a directory)
```

Literal filesystem operation: `ln -s /Users/victim/.ssh/id_ed25519 ssh_key`.

## Step 2 — PROPAGATION

1. `harness/local_harness/batch/run.py:188-190` — `cmd_collect(args)` → `collect_results(upload_dir=args.upload_dir)`; dispatched from `run.py:226-227` on the `collect` subcommand (registered at `run.py:209`).
2. `harness/local_harness/batch/utils.py:52-57` — iterates `os.listdir(clone_base)`; `evil-repo` passes (`os.path.isdir`, and the name lacks `_VULNHUNT_RESULTS_`).
3. `harness/local_harness/batch/utils.py:59-62` — the only filter on the results dir is the **substring** test `"_VULNHUNT_RESULTS_" in d` plus `os.path.isdir(...)`, which **follows symlinks**. `evil-repo_VULNHUNT_RESULTS_20260101-000000` matches.
4. `harness/local_harness/batch/utils.py:68-70` — `src = os.path.join(entry_path, rdir)`, `dst = os.path.join(upload_dir, rdir)`.

Grepping all of `harness/` for `realpath`, `islink`, `is_relative_to`, or `symlinks=` returns **zero hits**: no containment or link check exists.

## Step 3 — SINK

`harness/local_harness/batch/utils.py:73`

```python
shutil.copytree(src, dst)
```

`shutil.copytree` defaults to `symlinks=False`, which **dereferences** every symlink and copies the
*target's contents*. The literal bytes of `/Users/victim/.ssh/id_ed25519` are written to
`<upload_dir>/evil-repo_VULNHUNT_RESULTS_20260101-000000/ssh_key`, and `~/.aws` is copied
recursively.

## IMPACT

Arbitrary host files readable by the harness user — SSH private keys, `~/.aws/credentials`,
`~/.config/gh/hosts.yml`, `.env` files — are staged into `to_upload/`
(`harness/local_harness/config.py:40`), a directory whose entire purpose is shipping the contents
off-box. A hostile scan target converts a local read into credential exfiltration.

---

**Exploit test:** [../exploit_tests/test_vuln_017_copytree_symlink_exfiltration.py](../exploit_tests/test_vuln_017_copytree_symlink_exfiltration.py)
**Report:** [../README.md](../README.md) — see the [VULN-017 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
