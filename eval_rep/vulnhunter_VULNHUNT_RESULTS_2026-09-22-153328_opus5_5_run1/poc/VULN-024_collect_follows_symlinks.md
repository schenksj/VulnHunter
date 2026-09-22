# VULN-024: `batch collect` follows repo-committed symlinked results dirs (and inner symlinks), copying host files into the upload bundle

- **Phase 2b ID**: CAND-066
- **CWE**: CWE-59 (Link Following), CWE-22
- **Severity**: Medium
- **Preconditions**: Operator scanned the attacker's repo with the batch harness and then runs `python -m local_harness.batch.run collect` to bundle results for upload. Exfiltration needs the attacker to be able to read the uploaded bundle (the destination `to_upload/`, config.py:40, is local; where it is uploaded is operator practice outside this code). Absolute targets such as `/Users/<op>/.ssh` need a guessed username; relative `../../..` paths reach the harness checkout deterministically.
- **Gate / caveat**: Deterministic, with no LLM step. New relative to the attacker baseline only in `--readonly` mode (default mode already runs repo code).

## Static Data Flow Trace

1. **ENTRY**: Attacker commits at repo root a symlink
   `evil_VULNHUNT_RESULTS_2026-01-01-000000 -> /Users/alice/.ssh`
   (variant: a real results dir containing `loot -> ../../../../.aws`). Materialized by `shallow_clone` into `harness/repos_being_scanned/evil__repo/`.

2. **PROPAGATION**: batch/run.py:190 `cmd_collect` -> `collect_results(upload_dir=...)`
   -> utils.py:52 iterates `os.listdir(clone_base)`; utils.py:59-62 `os.path.isdir(join(entry_path, d)) and "_VULNHUNT_RESULTS_" in d` (isdir follows the link, so the link is accepted as a results dir).

3. **SINK**: utils.py:69-73 `src = join(entry_path, rdir)`; `shutil.copytree(src, dst)` with default `symlinks=False`: the root link is dereferenced and every inner symlink is copied as the file it points to. Literal copy: `/Users/alice/.ssh/id_ed25519` -> `harness/to_upload/evil_VULNHUNT_RESULTS_2026-01-01-000000/id_ed25519` as a regular file.

4. **IMPACT**: Private SSH keys, cloud credentials or other host files are placed into the bundle the operator uploads alongside legitimate scan results, disclosing them to whoever can read the upload destination.

---

**Report footer.** Exploit test: [test_vuln_024_collect_follows_symlinks.py](../exploit_tests/test_vuln_024_collect_follows_symlinks.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
