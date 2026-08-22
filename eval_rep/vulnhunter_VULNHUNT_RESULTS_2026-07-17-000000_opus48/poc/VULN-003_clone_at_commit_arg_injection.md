# VULN-003 — git argument injection in benchmark `clone_at_commit`

- Severity: High — CWE-88 / CWE-78
- Sink: `harness/local_harness/clone.py:70, 75, 96, 104`
- Entry point: benchmark ground-truth JSON `source_code` field → `parse_source_url` → `benchmark/run.py:124`

## Static Data Flow Trace

```
1. ENTRY: benchmark JSON "source_code": "https://github.com/-org/repo/tree/<hash>"
   -> clone.py:10 parse_source_url -> repo_url = "https://github.com/-org/repo"? 
      (attacker controls org/repo/commit segments)
   Simplest vector: commit_hash controls a leading-dash operand.
   "source_code": "https://github.com/a/b/tree/--upload-pack=touch /tmp/pwned"
   -> commit_hash = "--upload-pack=touch /tmp/pwned"

2. SINK: clone.py:75
   subprocess.run(["git","fetch","--depth=1","origin", commit_hash], ...)
   NO "--" separator.
   Concrete argv: git fetch --depth=1 origin --upload-pack=touch /tmp/pwned
   git treats --upload-pack=... as an option and runs the command over the transport.

   Fallback path also vulnerable:
   :96  git clone repo_url target_dir            (repo_url leading-dash / ext:: transport)
   :104 git checkout commit_hash                 (leading-dash operand)

3. IMPACT: RCE on operator host from a malicious benchmark dataset entry.
```

## Fix
Validate `commit_hash` matches `^[0-9a-f]{7,40}$`; validate `repo_url` scheme/host;
add `--` before every operand: `git fetch --depth=1 origin -- <hash>` etc.
