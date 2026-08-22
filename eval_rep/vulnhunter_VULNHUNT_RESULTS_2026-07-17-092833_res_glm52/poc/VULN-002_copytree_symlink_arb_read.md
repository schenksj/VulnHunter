# VULN-002: Arbitrary Host-File Read via Symlink-Following copytree

**Severity:** High
**CWE:** 59 / 22
**Location:** `harness/local_harness/batch/utils.py:73`

## Static PoC (Data Flow Trace)

Static trace. READ-ONLY mode — exploit test written but NOT executed.

1. ENTRY: Attacker authors an external repo that, when scanned, produces
   a results directory. The attacker plants a symlink inside the
   `*_VULNHUNT_RESULTS_*` directory in the cloned repo tree.
   Concrete planted file:
   ```
   <repo>/acme_VULNHUNT_RESULTS_2026-07-17-092833/leak -> /etc/passwd
   ```
   (or `-> ~/.ssh/id_rsa`).
   -> The clone tree is input #27 (external-repo / attacker-controlled).
   -> `collect_results` (`batch/utils.py:33`) is reached via
      `batch/run.py cmd_collect` (production entry point).

2. SELECTION: `batch/utils.py:52-62`:
   -> `:56`: `if "_VULNHUNT_RESULTS_" in entry: continue` — this SKIPS
      top-level results-named entries in `clone_base` (so a stray
      results dir at the clone-base root isn't itself the src). The
      actual src is a results dir nested INSIDE a cloned repo dir.
   -> `:59-61`: `results_dirs = [d for d in os.listdir(entry_path) if
      os.path.isdir(...) and "_VULNHUNT_RESULTS_" in d]` — selects the
      attacker's results dir. The substring gate only selects *which*
      dir to copy; it does NOT reject symlinks inside it.
   -> `:68-69`: `src = os.path.join(entry_path, rdir)` (attacker-controlled).

3. SINK: `batch/utils.py:73`:
   ```
   shutil.copytree(src, dst)
   ```
   `shutil.copytree` is called with the DEFAULT `symlinks=False`, which
   means **follow symlinks** — the planted symlink `leak -> /etc/passwd`
   is dereferenced and copied as a real, readable file into `dst`.

4. MATERIALIZE: `dst = os.path.join(upload_dir, rdir)` (`:70`) where
   `upload_dir = BATCH_UPLOAD_DIR` (`config.py:40`, the designated
   upload/export directory). `shutil.rmtree(dst)` (`:72`) pre-clears
   dst, then `copytree` materializes `/etc/passwd`'s contents into
   `<BATCH_UPLOAD_DIR>/<rdir>/leak`. The attacker reads it from the
   export/upload destination — a plausible exfiltration path.

5. IMPACT: Arbitrary host-file read. The attacker controls only repo
   contents; with this defect they read arbitrary files (SSH keys,
   secrets, `/etc/passwd`) and have them materialized into the upload
   dir. External-repo attacker; single request (clone+scan+collect);
   no chain.

## Empirically verified behavior (per Phase 2b trace)

A symlink to `/etc/passwd` planted in a `*_VULNHUNT_RESULTS_*` dir was
copied as a real readable file — `copytree` default `symlinks=False`
dereferences it. No defense present.

## Expected vs Actual

- **Expected (secure):** `shutil.copytree(src, dst, symlinks=True)` (copy
  symlinks as-is, do not follow) OR a pre-scan that rejects/strips
  symlinks whose resolved target escapes the clone dir.
- **Actual (vulnerable):** `shutil.copytree(src, dst)` — default follows
  symlinks, materializing arbitrary host files into the upload dir.

## Other copytree sites (not exploitable here)

`vulnhunter-agent/agent/verify_resolve.py:252`:
`shutil.copytree(downloaded.path, target)` copies a downloaded report
from a tempdir sourced from the operator-controlled publish repo — not
attacker-controlled symlink planting. Different trust; not exploitable
via this path.

---

*VulnHunter audit artifact.* See the [exploit test](../exploit_tests/test_vuln_002_copytree_symlink_arb_read.py) and the [audit report](../README.md). Static trace — not executed under read-only mode.
