# VULN-004 — `_derive_repo_name` permits `..`; owner dropped from the cache key (CWE-706)

> **NOT EXECUTED.** Read-only scan. `exploit_tests/test_vuln_004.py` was written
> but not invoked. Static trace over `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a`.

| | |
|---|---|
| **Severity** | Low |
| **CWE** | CWE-706 (Use of Incorrectly-Resolved Name or Reference) |
| **Sink** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/clone.py:52` (→ `:81`, `:83-85`) |
| **Attacker** | AP-B via trust-M (comment-derived `repo_hint`) |
| **Exploit test** | `exploit_tests/test_vuln_004.py` |

## 1. Attacker payload

Posted as an issue comment, inside the `/vulnhunt-fix-verify` source-request block
that `verify_refs.py` parses:

```
repo_hint: https://github.com/acme/..
```

Second, distinct payload for the owner-collision half:

```
repo_hint: https://github.com/attacker-org/webapp
```
…where the operator's alias table already maps a hint to `https://github.com/acme/webapp`.

## 2. Source → sink trace — half A: `..` escapes the per-hint subdirectory

```
1. ENTRY: attacker posts an issue comment carrying the hint.
   -> vulnhunter-agent/agent/verify_refs.py:182     repo_hint extracted from comment text

2. Host allow-list check passes — github.com IS allow-listed.
   -> vulnhunter-agent/agent/verify.py:1001         url = resolve_repo_hint(hint, aliases, allowed_hosts=allowed_hosts)
   -> vulnhunter-agent/agent/verify_resolve.py:89-99
        if _URL_LIKE_RE.match(cleaned):
            host = _hint_host(cleaned)
            if host is not None and host in allowed: return cleaned
      Host-only. The PATH is never inspected here.

3. The per-hint parent directory IS sanitized — and only the parent.
   -> vulnhunter-agent/agent/verify.py:1015         clone_root = additional_repos_dir / _sanitize_clone_subdir(hint)
   -> vulnhunter-agent/agent/verify.py:1034-1050    _sanitize_clone_subdir strips '.' correctly and its
      own docstring documents this exact bug class ("notably stripping `.`, which
      previously slipped through and allowed `..`"). The guard sits ONE LEVEL UP
      from the defect.

4. PROPAGATION into the clone helper.
   -> vulnhunter-agent/agent/verify.py:1016-1023    clone_additional_repo(url, clone_root, ...)
   -> vulnhunter-agent/agent/verify_resolve.py:148-155  shallow_clone(url, base_dir, ...)

5. SINK: the repo-name charset keeps '.', so '..' survives intact.
   -> vulnhunter-agent/agent/clone.py:48-53
        path = parsed.path or repo_url          # "/acme/.."
        last = path.rstrip("/").split("/")[-1]  # ".."
        if last.endswith(".git"): ...           # not taken
        last = re.sub(r"[^A-Za-z0-9._-]", "_", last)   # '.' IS IN THE ALLOWED SET -> ".."
        return last or "repo"                   # ".."
   -> vulnhunter-agent/agent/clone.py:79-81
        base = Path(clone_base_dir).expanduser().resolve()   # <run>/additional_repos/<sanitized-hint>
        base.mkdir(parents=True, exist_ok=True)
        target = base / ".."                                 # == <run>/additional_repos
   -> vulnhunter-agent/agent/clone.py:83-85
        if target.exists():
            if not re_clone:
                logger.info("Reusing existing clone: %s", target)
                return target        <-- SINK: returns the PARENT directory
      `additional_repos` always exists (verify.py:995 mkdir), so the branch is
      always taken and no git operation ever runs.

6. IMPACT: the returned path becomes a trusted read root for the verifier session.
   -> vulnhunter-agent/agent/verify.py:1021-1023   state.additional_repos.append(local)
   -> vulnhunter-agent/agent/verify_runner.py:148-151  each additional_repos entry granted as a session read root
```

Effect: instead of one attacker-named repo, the verifier's read scope is widened
to the **whole `additional_repos` tree** — every other repo cloned during this run
for every other finding, including any private repo the operator's token could
reach. Contents can then surface in the verdict comment (see VULN-007).

## 3. Source → sink trace — half B: owner dropped from the reuse key

```
1. `_derive_repo_name` keeps only the LAST path segment:
   -> vulnhunter-agent/agent/clone.py:49   last = path.rstrip("/").split("/")[-1]
   So https://github.com/attacker-org/webapp and https://github.com/acme/webapp
   both derive the name "webapp".

2. Reuse is keyed on that name alone, with no record of the URL that produced it:
   -> vulnhunter-agent/agent/clone.py:81   target = base / "webapp"
   -> vulnhunter-agent/agent/clone.py:83-85
        if target.exists() and not re_clone:
            return target                      <-- returns whoever cloned FIRST

3. IMPACT: whichever hint is processed first owns the directory. A later,
   legitimate hint for acme/webapp silently receives the attacker's tree, and
   the verifier reads the attacker's source as if it were the real repo.
```

## 4. Scope note

The `shutil.rmtree(target)` escalation at `clone.py:88` is gated on `re_clone=True`,
reachable only from `__main__.py:902-906` (AP-C, the local operator). It is **not**
part of this finding — only the reuse / scope-widening half stands, which is why
this is Low rather than High.

## 5. Observable effect

- Verifier read scope widened from one repo to the entire `additional_repos` tree.
- Cross-owner name collision: attacker content served under a trusted repo's name.
- Both without any git operation actually executing, so nothing in the clone logs
  indicates a failure.

---

**Exploit test:** [`exploit_tests/test_vuln_004.py`](../exploit_tests/test_vuln_004.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
