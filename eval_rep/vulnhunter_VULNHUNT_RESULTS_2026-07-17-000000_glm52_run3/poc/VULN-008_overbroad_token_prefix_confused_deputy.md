# PoC for VULN-008: Over-broad owner-level token path prefix -> confused-deputy private-repo clone

**Severity:** Medium
**Class:** CWE-441 (Confused Deputy)
**Location:** `agent/verify_resolve.py:103-122` (`authorized_token_path_prefixes`), `agent/_url.py:63-77` (`_path_is_authorized`)
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: The operator configures a repo alias whose URL is under an
   owner, e.g. `repo_aliases = {"main": "https://github.com/myorg/public-repo"}`.
   The operator's scan token is scoped to `myorg/*`. The attacker posts
   an issue comment referencing a private repo under the SAME owner:
   `https://github.com/myorg/private-repo` (which the attacker cannot
   access but the operator's token can).

   Concrete attacker payload (in issue comment): a cross-repo reference
   to `https://github.com/myorg/private-repo`.

2. PROPAGATION: `authorized_token_path_prefixes(aliases)` computes the
   token-path allowlist:
   - `agent/verify_resolve.py:113-122`:
     ```
     prefixes = {p.strip() for p in extra if p and p.strip()}
     for url in aliases.values():
         path = urlparse(url).path
         owner = path.strip("/").split("/")[0] if path.strip("/") else ""
         if owner:
             prefixes.add(owner)     # <- adds "myorg" (owner-only, NOT "myorg/public-repo")
     ```
   The function extracts ONLY the OWNER segment. So prefix = `"myorg"`.
   - `config.verify.token_path_prefixes` can ADD prefixes but cannot NARROW the alias-derived owner-level ones.

3. SINK: `inject_token` checks `_path_is_authorized` before attaching the
   operator's token to a clone URL.
   - `agent/_url.py:63-77`:
     ```
     candidate = _normalize_repo_path(path)
     for raw in allowed_path_prefixes:
         prefix = _normalize_repo_path(raw)
         if candidate == prefix or candidate.startswith(prefix + "/"):
             return True
     ```
   For `candidate = "myorg/private-repo"` and `prefix = "myorg"`:
   `"myorg/private-repo".startswith("myorg/")` -> True. The scan token
   is attached to clone `https://github.com/myorg/private-repo`.

4. IMPACT: Confused-deputy private-repo clone. The agent (holding the
   operator's token) clones a private repo the attacker cannot access,
   then summarizes/scans its contents. The LLM verdict narrative
   indirectly discloses private repo content to the attacker who posted
   the comment. The attacker only needs to know the repo name (under the
   token-scoped owner).

---

**Exploit test**: [`exploit_tests/test_vuln_008_overbroad_token_prefix.py`](../exploit_tests/test_vuln_008_overbroad_token_prefix.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
