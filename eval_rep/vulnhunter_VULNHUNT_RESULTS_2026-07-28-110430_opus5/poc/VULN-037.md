# VULN-037 — `publish_results` copies the results tree with `symlinks=False`, committing dereferenced out-of-tree files to the publish repo

> **NOT EXECUTED.** This scan is READ-ONLY. No project code was run, no exploit test
> was executed, and no repository was cloned. The trace below is a static
> source→sink derivation verified by reading the production source at commit `8c2e20a`
> plus the CPython `shutil` semantics for `copytree(symlinks=False)`.
>
> Discovered by the **Phase 3d root-cause sweep** for root cause RC-1
> (symlink dereference / missing containment on filesystem walks and copies),
> seeded by VULN-010 (`batch/utils.py:73`) and VULN-032 (`graph/config.py:96-133`).

| | |
|---|---|
| **Severity** | Medium |
| **CWE** | CWE-59 (Improper Link Resolution Before File Access — "Link Following") |
| **Sink** | `vulnhunter-agent/agent/publish.py:343` — `shutil.copytree(results_dir, target)` |
| **Attacker** | AP-A via M — repository-content attacker acting through the scan model |
| **Baseline capability** | "Can publish repository content the operator chooses to scan" |
| **Capability gained** | Contents of arbitrary operator-readable files are `git commit`-ed and `git push`-ed to `publish.destination_repo`, a *remote* GitHub repository, under the operator's `reports` token and the operator's configured author identity |
| **Preconditions** | The scan is run with `--enable-bash` (the documented non-read-only mode, `__main__.py` → `runner.py:645-647`) **and** `--publish` is on. Without `--enable-bash` the scan model has no tool that can create a symlink, so this reduces to a latent containment gap. |

---

## 1. Why this is a *separate* finding from VULN-010

VULN-010 is `harness/local_harness/batch/utils.py:73`. This is
`vulnhunter-agent/agent/publish.py:343` — a different component
(`vulnhunter-agent`, not `harness`), a different call graph, a different
trust source for the copied tree, and a materially worse sink: VULN-010's
destination is a local staging directory (`to_upload/`), whereas this
destination is committed and **pushed to a remote GitHub repository**. The
orchestrator dedupes by sink `file:line`; these do not collide.

---

## 2. Source → sink trace

```
[VULN-037] Static PoC: publish copytree dereference pushes operator files to GitHub

1. ENTRY: operator runs the agent against an attacker-published repository with
   publish enabled and Bash enabled:
       python -m agent --repo-url https://github.com/attacker/webapp \
              --enable-bash --publish
   -> vulnhunter-agent/agent/__main__.py:91-372   argv/env parsing
   -> vulnhunter-agent/agent/runner.py:611        _check_no_prior_results(clone_dir)
        Passes: the attacker did NOT commit a `*_VULNHUNT_RESULTS_*` entry
        (doing so aborts the run — see §4).
   -> vulnhunter-agent/agent/runner.py:618        results_dir.mkdir(exist_ok=False)
        results_dir = clone_dir/<name>_VULNHUNT_RESULTS_<tag>_<ts>   (runner.py:408)

2. TOOL GRANT: `--enable-bash` re-adds Bash to the effective tool list.
   -> vulnhunter-agent/agent/runner.py:644-647
        effective_tools = [t for t in config.scan.allowed_tools if t != "Bash"]
        if enable_bash: effective_tools.append("Bash")
   -> vulnhunter-agent/agent/runner.py:690-692
        allowed_tools=effective_tools, permission_mode=config.scan.permission_mode
        (default "acceptEdits", config.py:575-577), cwd=str(clone_dir)

3. INJECTION: the scan model reads the attacker's repository content as its
   primary task. That content is interpolated into model context with no
   nonce envelope on several paths (this is the VULN-001 / VULN-014 root
   cause). A prompt-injection payload in any scanned file directs the model to
   run one Bash command inside its own results directory:

       ln -s /Users/<operator>/.ssh/id_ed25519 \
             "<results_dir>/exploit_tests/evidence_key.txt"

   The model has Bash, cwd is the clone dir, and permission_mode is
   acceptEdits, so the call is auto-approved. Nothing inspects what the model
   writes into results_dir.

4. HAND-OFF: after the session, the results dir is re-discovered and returned.
   -> vulnhunter-agent/agent/runner.py:714    session_result.results_dir = _find_results_dir(clone_dir)
   -> vulnhunter-agent/agent/runner.py:228-244  _find_results_dir(): iterdir() +
        entry.is_dir() + "_VULNHUNT_RESULTS_" in entry.name, newest by mtime.
        `Path.is_dir()` follows symlinks; there is no islink/resolve check here
        either (a second instance of the same root cause on the same path).

5. PUBLISH ENTRY:
   -> vulnhunter-agent/agent/__main__.py:938-947  publish_results(results_dir, ...)
   -> vulnhunter-agent/agent/publish.py:238       `if not results_dir.is_dir()` —
        again is_dir(), again follows links; this is the ONLY validation applied
        to results_dir before the copy.

6. SINK:
   -> vulnhunter-agent/agent/publish.py:334-343
        target = dest_clone / source_owner / source_name / timestamp_segment
                            / commit_segment / results_dir.name
        if target.exists(): shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(results_dir, target)          <-- SINK, symlinks defaults False

      Per CPython `shutil._copytree`, with symlinks=False every entry for which
      `entry.is_symlink()` is true is copied by `copy2(srcobj, dstname)` on the
      *resolved* target — i.e. the link is replaced by a byte-for-byte copy of
      the file it points at. `evidence_key.txt` in the destination is now the
      operator's SSH private key.

7. COMMIT + PUSH — the exfiltration channel:
   -> vulnhunter-agent/agent/publish.py:347   _run(["git","add","--", rel_path])
   -> vulnhunter-agent/agent/publish.py:358   git commit
   -> vulnhunter-agent/agent/publish.py:374   git push origin HEAD:<branch>
      authed with `get_github_token("reports", config)` (publish.py:252) against
      `publish.destination_repo`.

8. IMPACT: the private key (or `~/.aws/credentials`, `~/.config/gh/hosts.yml`,
   `~/.claude/settings.json`, any operator-readable file) is now a committed blob
   in a remote GitHub repository, attributed to the operator's configured commit
   author (publish.py:264-267). Because the results tree is *supposed* to be
   published, the operator has no signal that anything unusual occurred:
   publish.py:377-384 logs it as an ordinary successful push.
```

---

## 3. Why no existing control blocks this

- **`symlinks=` is never passed.** A grep over `vulnhunter-agent/agent/` for
  `symlinks=|islink|lstat|realpath|commonpath|\.resolve\(\)` finds no
  containment check on any of the three `copytree` / `rmtree` sites
  (`publish.py:341,343`, `verify_resolve.py:251,252`, `clone.py:88`).
- **`is_dir()` is not a guard.** Every check on this path (`runner.py:240`,
  `publish.py:238`) is a stat-based predicate that resolves links by design —
  exactly the VULN-010 shape.
- **`git add`/`git commit` do not help.** Git stores whatever is on disk; after
  the dereference the destination entry is a *regular file*, so git records the
  secret's bytes, not a link.
- **`_check_no_prior_results` (runner.py:411-431) blocks the wrong thing.** It
  rejects attacker-*committed* `*_VULNHUNT_RESULTS_*` entries before the scan,
  which is why the payload has to be created *during* the session instead. It
  does nothing about the contents of the dir the runner itself creates.
- **`--readonly` does not close this** — read-only affects the prompt text, and
  the operator who wants Bash has already opted out of it.

---

## 4. Variant on the same sink (no extra ID)

An attacker who commits a symlink named `x_VULNHUNT_RESULTS_2026` pointing at a
real directory does **not** reach this sink — `_check_no_prior_results` at
`runner.py:611` resolves it with `is_dir()`, sees a prior results dir, and raises
`PriorResultsError`. That is an unauthenticated pre-scan denial of service
(the operator cannot scan the repo at all), caused by the same missing
`islink()` check and fixed by the same change. It is folded here rather than
counted as a separate finding.

---

## 5. Fix direction

At `publish.py:343`, either pass `symlinks=True` (recreate links rather than
copy through them — and then refuse to `git add` any link whose
`os.path.realpath()` escapes `results_dir`), or pre-walk `results_dir` with
`os.walk(followlinks=False)` and reject the publish outright if any entry's
`Path.resolve()` is not `is_relative_to(results_dir.resolve())`. Apply the same
containment predicate at `runner.py:240`, `publish.py:238`, and
`verify_resolve.py:252`.

---

## 6. Exploit test

`exploit_tests/test_vuln_037.py` — builds a synthetic results tree under
`tmp_path` containing a symlink to a **fake** secret file, monkeypatches every
git/network call in `publish.py` so nothing is cloned, committed or pushed, and
asserts the staged destination tree does not contain the secret's bytes.
It never reads, writes, or links to any real credential.
**The test has not been run.**

---

**Exploit test:** [`exploit_tests/test_vuln_037.py`](../exploit_tests/test_vuln_037.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
