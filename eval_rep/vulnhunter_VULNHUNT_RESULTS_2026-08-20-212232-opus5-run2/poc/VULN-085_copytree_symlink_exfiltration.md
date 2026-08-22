# VULN-085 — `shutil.copytree` dereferences symlinks, exfiltrating operator host files into published reports

- **Severity:** High
- **CWE:** CWE-59 (Link Following) -> CWE-538 (File/Directory Information Exposure)
- **Phase 2b origin:** SD-13 (phase2b_output.md:413) — CONFIRMED

## Static Data Flow Trace

### Step 1 — ENTRY (attacker-controlled input VALUE)
The scan agent runs with `Bash` in the writable clone (`cwd=str(clone_dir)`,
`vulnhunter-agent/agent/runner.py:696`; Bash granted unconditionally on the harness
path and via `--enable-bash` at `vulnhunter-agent/agent/runner.py:644-648`). A prompt
injection committed to the scanned repo makes the agent execute the literal command:

```sh
ln -s /Users/operator/.ssh/id_ed25519 \
  ./target_VULNHUNT_RESULTS_opus_2026-08-20-212232/appendix_key.txt
ln -s /Users/operator/.aws ./target_VULNHUNT_RESULTS_opus_2026-08-20-212232/aws
```

The results directory is inside the agent's own writable cwd:
`_compute_results_dir` returns `clone_dir / f"{clone_dir.name}_VULNHUNT_RESULTS_{tag}_{ts}"`
(`vulnhunter-agent/agent/runner.py:398-408`).

### Step 2 — PROPAGATION: `results_dir` handed to the publish stage
`vulnhunter-agent/agent/__main__.py:938-946`

```python
sha = publish_results(
    results_dir, config.publish, config,
    source_repo_url=repo_url, source_commit_hash=commit_sha,
)
```

### Step 3 — PROPAGATION: destination path computed inside the destination clone
`vulnhunter-agent/agent/publish.py:327-342` builds
`rel_path = "<owner>/<name>/<timestamp>/<sha>/<results_dir.name>"` and `target`.

### SINK A
`vulnhunter-agent/agent/publish.py:343`

```python
shutil.copytree(results_dir, target)
```

`symlinks=` is omitted, so the default `symlinks=False` copies the **link targets**, not
the links. The literal value that lands at `target/appendix_key.txt` is the full text of
`/Users/operator/.ssh/id_ed25519` (`-----BEGIN OPENSSH PRIVATE KEY----- ...`). No
`os.path.islink` filter, no `realpath` containment check exists at this site.

### Step 4 — PROPAGATION: the dereferenced content is committed and pushed
`vulnhunter-agent/agent/publish.py:347` (`git add -- rel_path`), `:359-363`
(`git commit`), `:369-378` (`git push origin HEAD:<branch>`) — the operator's private
key is now a commit in the report repository.

### SINK B
`harness/local_harness/batch/utils.py:68-74` — the batch collector:

```python
src = os.path.join(entry_path, rdir)
dst = os.path.join(upload_dir, rdir)
if os.path.isdir(dst):
    shutil.rmtree(dst)
shutil.copytree(src, dst)
```

Same omission; every `*_VULNHUNT_RESULTS_*` dir across a batch is dereferenced into the
upload staging dir.

### SINK C
`vulnhunter-agent/agent/verify_resolve.py:248-252` — `shutil.copytree(downloaded.path, target)`,
also without `symlinks=`.

### Why the sandbox does not save this
`_SANDBOX_DENY_READ_PATHS` (`vulnhunter-agent/agent/build_settings.py:27`) is
`["/app", "/etc", "/proc", "/root", "/home", "/var", "/sys", "/run"]` — macOS `/Users`
is absent. More decisively, that sandbox constrains what the *model* reads; `copytree`
runs later in the **unsandboxed orchestrator process**, which follows the link with the
operator's full privileges. Creating a symlink also does not require reading the target.

### IMPACT
A scanned repository gains arbitrary read of the operator's host filesystem, with the
stolen contents automatically committed and pushed to the report repository — a
persistent, remotely-readable copy. Concretely: SSH private keys, `~/.aws/credentials`,
`~/.config/gh/hosts.yml`, and any `.env` on the host end up in a git history the
attacker (or anyone with report-repo read access) can fetch.

## Expected verdict
**PASS** — the test performs the exact vulnerable call (`shutil.copytree(src, dst)` with
`symlinks=` omitted) in an isolated tmpdir and asserts the secret's *contents* appear at
the destination. This is stock CPython behaviour, so it succeeds deterministically.

## Fix strategy
**Strategy:** Introduce one shared "copy results tree safely" helper that refuses links
instead of following them — copy with `symlinks=True` **and** an
`ignore=` callback that drops any entry whose `os.path.realpath` escapes the source
root, raising loudly when one is found — and route all three call sites through it.

**Files to change:**
- New helper (e.g. `vulnhunter-agent/agent/_fsutil.py`) — `safe_copytree(src, dst)`.
- `vulnhunter-agent/agent/publish.py:343` — call the helper.
- `harness/local_harness/batch/utils.py:73` — call the helper.
- `vulnhunter-agent/agent/verify_resolve.py:252` — call the helper.
- Optionally `vulnhunter-agent/agent/runner.py:398-408` — validate the results tree for
  escaping links immediately after the scan session ends, so the run fails before publish.

**Why this works:** It fixes the root cause (a dereferencing copy over a tree an
untrusted agent can write) at a single choke point instead of patching three call sites
independently, and the containment check catches the general case — symlinks, nested
symlinked directories, and links added by any future writer — rather than the one
payload above. Failing loudly also turns a silent exfiltration into a visible incident.

---

**Exploit test:** [../exploit_tests/test_vuln_085_copytree_symlink_exfiltration.py](../exploit_tests/test_vuln_085_copytree_symlink_exfiltration.py)
**Report:** [../README.md](../README.md) — see the [VULN-085 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
