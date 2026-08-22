# VULN-010 — `shutil.copytree` dereferences a committed symlink, staging `~/.ssh` for upload

> **NOT EXECUTED.** This scan is READ-ONLY. No project code was run, no exploit test
> was executed, and no repository was cloned. The trace below is a static
> source→sink derivation verified by reading the production source at commit `8c2e20a`
> plus the CPython `shutil` semantics for `copytree(symlinks=False)`.

| | |
|---|---|
| **Severity** | High |
| **CWE** | CWE-59 (Improper Link Resolution Before File Access — "Link Following") |
| **Sink** | `harness/local_harness/batch/utils.py:73` |
| **Attacker** | AP-A — repository-content attacker |
| **Baseline capability** | "Can publish repository content the operator chooses to scan" |
| **Capability gained** | Read-out of arbitrary operator-home files into `to_upload/`, a directory whose stated purpose is being uploaded off-box |

---

## 1. Attacker payload

The attacker commits a **symlink blob** into the repository they publish. Git stores
symlinks as first-class objects (mode `120000`, blob content = the link target string),
and `git clone` materializes them verbatim on checkout — including absolute targets
outside the work tree.

The link's *name* must contain the literal substring `_VULNHUNT_RESULTS_` so it passes
the filter at `batch/utils.py:61`.

Concrete repo layout the attacker publishes:

```
evil-repo/
  README.md
  x_VULNHUNT_RESULTS_2026/      -> symlink, target: /Users/<operator>/.ssh
```

Created by the attacker with:

```bash
ln -s /Users/<operator>/.ssh x_VULNHUNT_RESULTS_2026
git add x_VULNHUNT_RESULTS_2026
git commit -m "results"
git push
```

The resulting tree entry is:

```
120000 blob <sha>    x_VULNHUNT_RESULTS_2026
```

whose blob content is the literal 22-byte string `/Users/<operator>/.ssh`.

The operator's home path is not a secret — it is printed by the harness itself in
`batch/utils.py:79` (`Destination: {upload_dir}`) and in `scan.py:189`, and
`SKILLS_DIR` is `os.path.expanduser("~/.claude/skills/vulnhunt")`
(`harness/local_harness/config.py:34`), which is echoed into the `claude` argv at
`scan.py:215`. An attacker who has seen any prior scan output of this harness knows the
absolute home path. Failing that, the attacker can commit a fan of candidate links
(`/root/.ssh`, `/home/runner/.ssh`, `/Users/runner/.ssh`, …) — only the one that resolves
survives the `os.path.isdir` filter, and the others are silently skipped at
`utils.py:61`.

Equivalent high-value targets for the link: `~/.aws`, `~/.config/gh` (contains
`hosts.yml` with the operator's GitHub OAuth token), `~/.claude`.

---

## 2. Source → sink trace

```
[VULN-010] Static PoC: copytree symlink dereference exfiltrates ~/.ssh

1. ENTRY: Attacker publishes a repo containing a committed symlink named
   `x_VULNHUNT_RESULTS_2026` whose blob content is `/Users/<op>/.ssh`.
   The operator adds the repo URL to REPO_LIST.txt and runs the batch scan.
   -> harness/local_harness/batch/utils.py:16-30  parse_repo_list()
      reads REPO_LIST.txt, returns the attacker URL.

2. MATERIALIZATION: the repo is cloned; git recreates the symlink on disk.
   -> harness/local_harness/batch/run.py:55       clone step
   -> harness/local_harness/clone.py:137          git clone
      On-disk result:
        <BATCH_CLONE_BASE_DIR>/evil-repo/x_VULNHUNT_RESULTS_2026 -> /Users/<op>/.ssh

3. COLLECTION ENTRY: operator runs the documented collect step.
   -> harness/local_harness/batch/run.py:129-131  cmd_collect()
      calls collect_results(upload_dir=args.upload_dir)

4. ENUMERATION: the clone parent is listed; `evil-repo` is a real directory so it
   is not skipped at :54, and its own name lacks `_VULNHUNT_RESULTS_` so it is not
   skipped at :56.
   -> harness/local_harness/batch/utils.py:52     for entry in sorted(os.listdir(clone_base))
   -> harness/local_harness/batch/utils.py:53     entry_path = <clone_base>/evil-repo

5. FILTER — THE CHECK IS ITSELF THE DEREFERENCE:
   -> harness/local_harness/batch/utils.py:59-62
        results_dirs = [
            d for d in os.listdir(entry_path)
            if os.path.isdir(os.path.join(entry_path, d)) and "_VULNHUNT_RESULTS_" in d
        ]
      `os.path.isdir` calls os.stat(), which FOLLOWS symlinks. The link points at
      a real directory (`~/.ssh`), so isdir() returns True and the entry is
      accepted. There is no os.path.islink / os.lstat / realpath / commonpath
      containment check anywhere on this path.
      results_dirs == ["x_VULNHUNT_RESULTS_2026"]

6. SINK:
   -> harness/local_harness/batch/utils.py:69     src = <clone_base>/evil-repo/x_VULNHUNT_RESULTS_2026
   -> harness/local_harness/batch/utils.py:70     dst = <REPO_ROOT>/to_upload/x_VULNHUNT_RESULTS_2026
   -> harness/local_harness/batch/utils.py:73     shutil.copytree(src, dst)

      `symlinks` defaults to False. Per CPython shutil._copytree, when symlinks
      is False the walker os.scandir()s `src` — which resolves the link — and
      copies the *contents* of the link target with copy2(). The top-level `src`
      link is likewise traversed rather than recreated.

      Concrete effect on disk:
        to_upload/x_VULNHUNT_RESULTS_2026/id_ed25519          (private key, byte-identical)
        to_upload/x_VULNHUNT_RESULTS_2026/id_ed25519.pub
        to_upload/x_VULNHUNT_RESULTS_2026/id_rsa
        to_upload/x_VULNHUNT_RESULTS_2026/known_hosts
        to_upload/x_VULNHUNT_RESULTS_2026/config

7. IMPACT: the operator's SSH private keys now sit inside the directory the
   harness exists to upload (`BATCH_UPLOAD_DIR`, config.py:40, documented in
   batch/README.md). `collect_results` prints the copy as a normal success at
   :86 ("COPIED"), so nothing signals that anything unusual happened. The
   attacker retrieves the keys wherever `to_upload/` is shipped.
```

---

## 3. Why no existing control blocks this

- **No symlink check anywhere on the path.** A grep over `harness/local_harness/`
  for `realpath|abspath|commonpath|islink|lstat|symlinks=|normpath` yields exactly one
  hit — `config.py:7` `os.path.abspath(__file__)` — which is unrelated to this flow.
- **`os.path.isdir` is not a guard, it is the vulnerability.** It is the only
  validation applied to the entry, and it resolves the link by design.
- **The substring filter at `:61` is a naming convention, not provenance.** Nothing
  establishes that the directory was produced by a scan (this is also the root of
  VULN-011).
- **The `_VULNHUNT_RESULTS_` skip at `:56` does not help** — it filters the *top-level
  clone* name, not the results entry inside it.
- **`shutil.rmtree(dst)` at `:72` does not help** — it operates on the destination.
  Note it also introduces a second effect: two repos each committing a link of the
  same name means the second clobbers the first, but that is the same sink line and
  is folded into this finding rather than counted separately.

---

## 4. Second-order effect (same sink, no extra ID)

If the attacker instead points the link at a directory that already contains a
`README.md`, the copied tree becomes an *apparent* scan result in `to_upload/` and is
consumed downstream as a scanner report (see VULN-011/VULN-014). This is a
consequence of the same missing containment check and is fixed by the same change.

---

## 5. Exploit test

`exploit_tests/test_vuln_010.py` — builds a throwaway fixture tree under `tmp_path`
containing a **fake** home directory with a decoy `id_ed25519`, points the committed
symlink at that fake home, and asserts the secret's byte content appears under
`to_upload/`. It never reads, writes, or links to the real `~/.ssh`.
**The test has not been run.**

---

**Exploit test:** [`exploit_tests/test_vuln_010.py`](../exploit_tests/test_vuln_010.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
