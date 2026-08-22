# VULN-006 — Dot-segment bypass of `_path_is_authorized` sends the operator token to an unauthorized repo

- **Severity:** High
- **CWE:** CWE-441 (Confused Deputy) via CWE-22/CWE-23 (dot-segment path traversal)
- **Phase 2b origin id:** SG-1 NAV VULN-SG1-NAV-001

## Static Data Flow Trace

**Step 1 — ENTRY.** Anyone who can comment on an issue in the verified repo posts:

```
Repro needs the shared helper — see https://github.com/authorized-owner/../victim-private/secrets.git
```

Operator precondition is a documented config: `verify.allowed_clone_hosts = ["github.com"]`
plus one `repo_aliases`/`token_path_prefixes` entry yielding the authorized prefix
`authorized-owner` (`agent/config.py:277,283`; prefixes computed by
`authorized_token_path_prefixes`, `agent/verify_resolve.py:103-122`).

**Step 2 — `agent/verify.py:842-913`.** The Haiku pre-flight extracts the URL as a
`repo_hint` (`verify_refs.py:68-70` instructs the model to emit such URLs verbatim) and calls
`_process_clone_request(..., allowed_token_path_prefixes=authorized_token_path_prefixes(...))`
(verify.py:901-913).

**Step 3 — `agent/verify.py:1001`.** `url = resolve_repo_hint(hint, aliases, allowed_hosts=allowed_hosts)`.
`resolve_repo_hint` (`verify_resolve.py:89-99`) allow-lists the **hostname only** —
`_hint_host` returns `"github.com"`, which is allowed → the URL is returned **as-is**, traversal intact.

**Step 4 — `agent/verify.py:1012-1019`** → `clone_additional_repo` (`verify_resolve.py:148-155`)
→ `shallow_clone(url, ..., allowed_token_path_prefixes=("authorized-owner",))` (`agent/clone.py:98-103`)
→ `inject_token(repo_url, github_token, "github.com", allowed_path_prefixes=("authorized-owner",))`.

**Step 5 — `agent/_url.py:116-119`.** The guard runs:

```python
if allowed_path_prefixes is not None and not _path_is_authorized(
    parsed.path, allowed_path_prefixes
):
    return repo_url
```

`_normalize_repo_path` (`_url.py:51-60`) does only `strip("/")` and a trailing `.git` trim — **no
RFC-3986 dot-segment removal**. So `candidate == "authorized-owner/../victim-private/secrets"`
and `_url.py:75` `candidate.startswith("authorized-owner" + "/")` → **True**. Guard passes.

**SINK — `agent/_url.py:123-126`.** The literal URL handed to
`subprocess.run([git, "clone", "--progress", "--depth", "1", "--", effective_url, target])`
(`agent/clone.py:118-119`) is:

```
https://x-access-token:ghp_<OPERATOR_SCAN_TOKEN>@github.com/authorized-owner/../victim-private/secrets.git
```

git/libcurl canonicalize the dot segments away before the request leaves the host, so the
value **authorized** (`authorized-owner/...`) is not the value **requested**
(`victim-private/secrets`).

## IMPACT
An external issue commenter causes the operator's scan token to be presented to a repository
they were never authorized to reach, obtaining a working clone of **any private repo readable
by that token**. The cloned source is then fed into the verify LLM context (`verify.py:1032`)
and summarized back into a comment the attacker can read — i.e. private source-code disclosure
to an unauthenticated-ish attacker.

---

**Exploit test:** [../exploit_tests/test_vuln_006_dot_segment_token_path_bypass.py](../exploit_tests/test_vuln_006_dot_segment_token_path_bypass.py)
**Report:** [../README.md](../README.md) — see the [VULN-006 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
