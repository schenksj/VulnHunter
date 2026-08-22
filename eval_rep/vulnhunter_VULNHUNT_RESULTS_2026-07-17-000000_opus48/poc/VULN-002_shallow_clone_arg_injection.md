# VULN-002 — git argument/transport injection in batch `shallow_clone`

- Severity: High — CWE-88 / CWE-78
- Sink: `harness/local_harness/clone.py:136-138`
- Entry point: attacker-controlled repo URL in `batch/REPO_LIST.txt` → `batch/run.py:53-55`

## Static Data Flow Trace

```
1. ENTRY: REPO_LIST.txt line = "ext::sh -c touch% /tmp/pwned"
   -> batch/run.py:52  for url in urls
   -> batch/run.py:53  name = repo_name_from_url(url)
   -> batch/run.py:55  shallow_clone(url, target_dir, ...)

2. SINK: clone.py:136-138
   subprocess.run(["git","clone","--depth","1", url, target_dir], ...)
   NO "--" separator, NO scheme allowlist.
   Concrete argv: git clone --depth 1 "ext::sh -c touch% /tmp/pwned" <dir>
   git's ext:: transport executes `sh -c 'touch /tmp/pwned'` on the operator host.

   Alternate (option injection): url = "--upload-pack=touch /tmp/pwned"
   argv: git clone --depth 1 --upload-pack=touch /tmp/pwned <dir>  --> arbitrary command.

3. IMPACT: remote-code-execution on the operator/CI host BEFORE any scan runs.
```

## Fix
Reject non-`https://` schemes and prepend `--` before `url`:
`["git","clone","--depth","1","--", url, target_dir]` plus a scheme/host allowlist.
Disable ext/transport helpers via `GIT_ALLOW_PROTOCOL=https` in the subprocess env.
