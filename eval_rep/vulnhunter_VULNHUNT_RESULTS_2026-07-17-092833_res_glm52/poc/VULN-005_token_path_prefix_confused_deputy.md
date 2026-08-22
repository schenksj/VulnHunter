# VULN-005: Over-Broad Token-Path Prefix Confused Deputy

**Severity:** High
**CWE:** 441 / 269
**Location:** `vulnhunter-agent/agent/verify_resolve.py:103-122`
(`authorized_token_path_prefixes`) → `_url.py:80-126` (`inject_token`)

## Static PoC (Data Flow Trace)

Static trace. READ-ONLY mode — exploit test written but NOT executed.

1. ENTRY: Operator configures ≥1 `verify.repo_aliases` entry (otherwise
   the prefix tuple is empty → no token attaches; this is the
   precondition). Example config:
   ```
   verify.repo_aliases:
     shared-libs: https://github.com/acme/shared-libs
   ```
   The attacker (external-issue attacker) authors a verify comment hint
   referencing a DIFFERENT private repo under the SAME owner:
   ```
   hint: acme/any-private-repo
   ```
   -> `verify.py:842-918` `_preflight_clone_requests` calls
      `authorized_token_path_prefixes` (`verify_resolve.py:103`) at
      `verify.py:910` and passes the result into `clone_additional_repo`
      for every resolved comment hint.

2. PROPAGATION (prefix computation — the defect):
   `verify_resolve.py:114-121`:
   ```
   for url in aliases.values():
       path = urlparse(url).path            # "/acme/shared-libs"
       owner = path.strip("/").split("/")[0]  # "acme"  <-- bare OWNER
       prefixes.add(owner)
   ```
   The prefix is the **bare owner segment** (`acme`), NOT the full
   `owner/repo` (`acme/shared-libs`). The attacker targets `acme/any-
   private-repo` — same owner, different (private) repo.

3. SINK (token attachment with the over-broad prefix):
   `_url.py:63-77` `_path_is_authorized`:
   ```
   candidate = _normalize_repo_path(path)   # "acme/any-private-repo"
   for raw in allowed_path_prefixes:
       prefix = _normalize_repo_path(raw)   # "acme"
       if candidate == prefix or candidate.startswith(prefix + "/"):
           return True                       # TRUE — owner-level match
   ```
   `candidate.startswith("acme" + "/")` → `acme/any-private-repo` is
   authorized. `_url.py:116-123` `inject_token` attaches the **scan
   token** (a PAT with broad `repo` scope) as
   `x-access-token:<token>@github.com` to the clone URL.
   The SSRF host allow-list (`resolve_repo_hint`,
   `verify_resolve.py:89-99`) is effective for non-GitHub hosts, but
   the attacker targets `github.com` — always in `allowed_hosts` — so
   the SSRF guard does not help.

4. EXPLOITATION: `clone_additional_repo` (`verify_resolve.py:125-159`)
   → `shallow_clone` (`clone.py:98-103`) clones
   `https://x-access-token:<scan_token>@github.com/acme/any-private-repo`.
   The attacker cannot read this private repo themselves (no token).
   The agent's verify skill reads the private repo's contents; the LLM-
   generated verdict comment (posted back via `post_disposition`,
   `verify_post.py:150-157`) may surface file names, structure, or
   quoted code. The attacker reads the issue → exfiltrates private-repo
   content.

5. IMPACT: The attacker makes the agent attach the scan token to a
   clone of a private repo they cannot read, then surfaces the contents
   via the verdict comment. New capability: the attacker has no other
   path to make the agent read an org-private repo (without the token,
   `shallow_clone` of a private repo fails). Single comment triggers it.

## §8 Authorization Delegation Rule

Auth baseline = all-NONE (no PoP token, no mTLS) → crypto origin auth =
✗ → severity stays original (High).

## Expected vs Actual

- **Expected (secure):** Derive the prefix as the full `owner/repo`
  from each alias: `"/".join(path.strip("/").split("/")[:2])` →
  `acme/shared-libs`. Then `acme/any-private-repo` does NOT match
  (`startswith("acme/shared-libs" + "/")` is False). The token only
  attaches to the exact alias repo.
- **Actual (vulnerable):** Bare-owner prefix `acme` authorizes token
  attachment for every repo under `acme/`, including private ones the
  attacker cannot reach.

---

*VulnHunter audit artifact.* See the [exploit test](../exploit_tests/test_vuln_005_token_path_prefix_confused_deputy.py) and the [audit report](../README.md). Static trace — not executed under read-only mode.
