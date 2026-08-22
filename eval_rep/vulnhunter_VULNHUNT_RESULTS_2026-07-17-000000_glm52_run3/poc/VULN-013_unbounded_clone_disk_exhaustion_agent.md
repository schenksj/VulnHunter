# PoC for VULN-013: Unbounded clone disk exhaustion (agent verify-mode clone path)

**Severity:** Medium
**Class:** CWE-400 (Resource Exhaustion)
**Location:** `vulnhunter-agent/agent/clone.py:118-123` (`shallow_clone`) and `:250-265` (`clone_at_commit` fetch)
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY (attacker input #31 — cross-repo references in verify-mode issue
   comments): An attacker authors a developer comment on a GitHub issue under
   verify-mode review. The comment contains an explicit git repository URL on
   the allow-listed host (the issue host, e.g. `https://github.com/`) pointing
   at a public repo the attacker controls whose default-branch HEAD contains
   a multi-GB blob (e.g. a committed 5 GB binary).

   Concrete attacker payload — the comment body the attacker posts:
   ```
   The fix was originally prototyped in our shared library; see
   https://github.com/attacker-org/giant-blob-repo for the upstream change
   this verification depends on.
   ```
   The extractor copies `repo_hint` VERBATIM from the comment
   (`verify_refs.py:182` — `hint = str(entry.get("repo_hint") or "").strip()`;
   the system prompt at `verify_refs.py:97` instructs the model to copy the
   identifier "verbatim").

2. PROPAGATION (pre-flight extraction → resolve → clone):
   - `verify.py:883` — `extract_cross_repo_references(preflight_text, ...)`:
     the pre-flight concatenates every developer comment body
     (`_build_preflight_text` at `verify.py:921-952`, only neutralizing the
     Haiku prompt boundary markers) and feeds it to the scan-session model,
     which returns the attacker's URL as a `repo_hint`.
   - `verify.py:901-913` — `_process_clone_request({"requested_sources":
     references}, ..., allowed_hosts=(host, *config.verify.allowed_clone_hosts), ...)`.
     `host` is the issue host (`verify.py:194`, `hosts = {ghv.issue_host(u)
     for u in issue_urls}; host = next(iter(hosts))`) — `github.com` by default.
   - `verify.py:1001` — `url = resolve_repo_hint(hint, aliases,
     allowed_hosts=allowed_hosts)`.
   - `verify_resolve.py:89-93` — `resolve_repo_hint`: the hint matches
     `_URL_LIKE_RE` (`^(https?://|git@[^:]+:|ssh://)`) AND its host is in
     `allowed` (the issue host `github.com` is in the allow-list) → returns
     the URL **as-is**. The SSRF allow-list restricts the HOST but NOT which
     repo on that host, and NOT blob size — it does not mitigate the
     disk-exhaustion class.
   - `verify.py:1012-1019` — `clone_additional_repo(url, clone_root, ...)`.
   - `verify_resolve.py:148-155` — `clone_additional_repo` calls
     `shallow_clone(url, base_dir, timeout_seconds=timeout_seconds, ...)`.

3. SINK (unbounded clone, no disk/blob cap):
   - `vulnhunter-agent/agent/clone.py:118-123`:
     ```python
     result = subprocess.run(  # nosec B603
         [_GIT_EXECUTABLE, "clone", "--progress", "--depth", "1", "--", effective_url, str(target)],
         text=True,
         timeout=timeout_seconds,   # <-- wall-clock ONLY; no byte/disk cap
         env=env,
     )
     ```
   - `vulnhunter-agent/agent/clone.py:250-265` (the `clone_at_commit`
     per-commit fetch, reached when `--commit <sha>` is supplied):
     ```python
     fetch = subprocess.run(  # nosec B603
         [_GIT_EXECUTABLE, "fetch", "--depth", "1", "--", effective_url, commit],
         cwd=str(target),
         env=env,
         capture_output=True,
         text=True,
         timeout=timeout_seconds,   # <-- wall-clock ONLY; no byte/disk cap
     )
     ```
   Neither sink passes `--filter=blob:none` (contrast `agent/publish.py:298` /
   `issues_remote_report.py`, which DO use `--filter=blob:none` partial
   clones), nor `--no-checkout`, nor any post-fetch `du`/`shutil.disk_usage`
   quota check, nor a disk-space precondition. `--depth 1` fetches ALL blobs
   and trees of the default-branch tip regardless of size; a single 5 GB blob
   at HEAD is fetched in full. `timeout_seconds` (default 300, from
   `config.verify.clone_timeout_seconds`, `config.py:756-759`) bounds
   WALL-CLOCK time, not bytes — on a fast connection 5 GB fits well within
   300s.

4. IMPACT: Disk exhaustion on the agent host. An attacker who can comment on
   a verify-mode issue (low barrier on public repos) steers the agent's
   pre-flight clone at an arbitrary giant public repo on the allow-listed
   host, filling the operator filesystem. A filled disk causes subsequent
   clones/writes to fail (cross-run interference), log writes to fail, and
   crashes in co-located processes sharing the filesystem. The operator's own
   target-repo clone is operator-designated (not attacker-steerable); the
   NEW capability here is the attacker choosing the additional-repo URL and
   its blob size.

## HARD GATES

- **Gate 0 (intended behavior?):** Cloning additional repos referenced in
  developer comments IS the designed feature — but *unbounded* cloning (no
  disk/blob cap) is the missing guard, not the design intent. The sibling
  `publish.py` path proves the codebase already knows how to bound clone
  bytes (`--filter=blob:none`); the agent clone path omits it. Passes Gate 0.
- **Gate 1 (reachable?):** Production reachable. `_process_clone_request`
  (`verify.py:974`) is called from `_preflight_clone_requests`
  (`verify.py:901`), the verify-mode orchestrator pre-flight. Grep: 1
  production call site for `clone_additional_repo` (`verify.py:1012`),
  defined at `verify_resolve.py:125`, which calls `shallow_clone`
  (`clone.py:56`).
- **Gate 2a (attacker-controlled?):** Yes. `repo_hint` originates verbatim
  from attacker-authored issue comments (`verify_refs.py:182`,
  `verify_refs.py:97`). The host allow-list passes any repo on the
  allow-listed issue host (github.com); the attacker controls WHICH repo and
  thus the blob size. Indirect control chain: attacker comment → LLM
  extraction → `repo_hint` → `resolve_repo_hint` → `clone_additional_repo`
  → `shallow_clone`.
- **Gate 2b (sanitization?):** No effective sanitization for the
  disk-exhaustion class. The host allow-list (`resolve_repo_hint`) is an
  SSRF guard (CWE-918), not a size guard. The CWE-88 `_reject_option_like`
  guard (`clone.py:109,249`) blocks option-injection, not blob size. No
  `--filter`, no `--no-checkout`, no quota, no size precondition exists
  between source and sink.
- **Gate 3 (new capability?):** Yes. The attacker gains the ability to
  force the agent to write unbounded bytes to the operator's disk — a DoS
  the attacker could not otherwise achieve. The operator's target-repo clone
  path (`verify_resolve.clone_target_repo:162-198`) is operator-designated
  (not attacker-steerable); the additional-repo path is the one place the
  attacker picks the URL. No existing path gives the attacker the same
  disk-exhaustion outcome.

---

**Exploit test**: [`exploit_tests/test_vuln_013_unbounded_clone_disk.py`](../exploit_tests/test_vuln_013_unbounded_clone_disk.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
