# VULN-002 — CWE-22 destructive path traversal via repo name (Medium)

**Sink:** `vulnhunter-agent/agent/clone.py:88` (`shutil.rmtree(target)`)
**Entry:** attacker-submitted `repo_url` last path segment.

## Static Data Flow Trace

```
1. ENTRY: Attacker submits a repo URL whose last path segment is '..':
     repo_url = 'https://github.com/victim/..'
   -> clone.py:56  shallow_clone(repo_url, clone_base_dir, re_clone=True, ...)

2. NAME DERIVATION keeps '.' characters:
   -> clone.py:44  _derive_repo_name(repo_url)
   -> clone.py:48  path = urlparse(repo_url).path  = '/victim/..'
   -> clone.py:49  last = path.rstrip("/").split("/")[-1]  = '..'
   -> clone.py:52  re.sub(r"[^A-Za-z0-9._-]", "_", last)  KEEPS '.' → '..'
   -> returns '..'

3. TARGET ESCAPES BASE (no resolve() containment check):
   -> clone.py:81  target = base / '..'    # == base.parent
   -> clone.py:83  target.exists() is True

4. SINK (re_clone=True path):
   -> clone.py:88  shutil.rmtree(target)   # deletes base.parent (clone-base's parent dir)

5. IMPACT: Recursive deletion of the directory ONE LEVEL ABOVE the clone base —
   e.g. the scratch/workspace root containing other clones, reports, and scan
   state. Destructive DoS / data loss. '.' as the segment would target base
   itself. sink-driven §5 "SAFE" is wrong: it assumed '.' was scrubbed.
```

## What the attacker gains
Deletion of arbitrary filesystem content one directory level above the clone base
by choosing the repo name, when the operator runs with `--re-clone`.


---

**Exploit test:** [`exploit_tests/test_vuln_002_destructive_path_traversal.py`](../exploit_tests/test_vuln_002_destructive_path_traversal.py)
**Back to report:** [README.md](../README.md)
