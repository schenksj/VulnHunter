# VULN-004 — path traversal via URL-derived clone directory name

- Severity: Medium — CWE-22
- Sinks: `batch/run.py:54` (`os.path.join(BATCH_CLONE_BASE_DIR, name)`),
  `clone.py:23 target_dir_name` → `benchmark/run.py:84`, and `shutil.rmtree` in clone.py
- Entry point: attacker repo URL (batch) / benchmark JSON repo segment

## Static Data Flow Trace

```
1. ENTRY: REPO_LIST.txt line = "https://github.com/acme/..%2f..%2f..%2ftmp%2fevil"
   or simply a URL whose last path segment is "../../../../tmp/evil"
   -> batch/run.py:53  name = repo_name_from_url(url)
      clone.py-style: name = url.rstrip("/").split("/")[-1]   (NO "../" strip, NO separator check)
      name = "../../../../tmp/evil"

2. SINK: batch/run.py:54
   target_dir = os.path.join(BATCH_CLONE_BASE_DIR, "../../../../tmp/evil")
   -> resolves OUTSIDE the clone base to /tmp/evil
   -> clone.py:130/57/91  shutil.rmtree(target_dir) on re-clone / wrong-commit
      deletes an attacker-chosen directory outside the intended base.
   -> clone.py:137 git clone ... target_dir writes the clone outside the base.

3. IMPACT: arbitrary-path write (clone) and arbitrary-path delete (rmtree) outside
   the clone base directory on the operator host.
```

## Fix
Derive the dir name from a sanitized token (strip `/`, `\`, `..`; allow `[A-Za-z0-9._-]` only),
then assert `os.path.realpath(target_dir).startswith(os.path.realpath(BASE)+os.sep)` before
any clone/rmtree.
