# VULN-031 — Graph cache excludes itself from its own content hash; poisoned `root_dir` redirects the grep root

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Medium |
| **CWE** | CWE-345 (Insufficient Verification of Data Authenticity) |
| **Sink** | `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96` (`_load_cache_if_valid`) |
| **Attacker** | AP-A — commits the cache file into the repository under remediation |
| **PoC file** | `poc/VULN-031.md` |
| **Test** | `exploit_tests/test_vuln_031.py` |

## The defect — three facts that compose

```python
# build.py:85-96
def _load_cache_if_valid(cache_path: Path, expected_hash: str) -> GraphDocument | None:
    if not cache_path.exists():
        return None
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if data.get("content_hash") != expected_hash:      # <-- :92
        return None
    if data.get("schema_version") != SCHEMA_VERSION:   # <-- :94
        return None
    return GraphDocument.from_dict(data)               # <-- :96  fully trusted
```

**Fact 1 — the cache is inside the hashed tree, but excluded from the hash.**
In in-place mode the work dir is `<repo_root>/.vulnhunter-fix/`
(`SKILL.md:62`, `references/remediation-rigor.md:11`), so the cache lives at
`<repo_root>/.vulnhunter-fix/cache/graph.json`
(`config.py:56-61  cache_dir_for_repo` / `graph_path_for_repo`) — i.e. **under
`root`**. But:
- `.json` is **not** in `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`), so
  `iter_source_files` (`config.py:91-93`) filters it out; and
- `.vulnhunter-fix` is **not** in `_EXCLUDED_DIR_PARTS` (`config.py:51-53`).

`_content_hash` (`build.py:73-82`) iterates exactly `iter_source_files(root)`.
**The cache therefore excludes itself from its own integrity hash** — a committed
`graph.json` can be added, removed, or rewritten without perturbing
`expected_hash` by a single byte.

**Fact 2 — the hash is unkeyed and computed over data the attacker owns.**
```python
h = hashlib.sha256()
for p in sorted(iter_source_files(root)):
    h.update(str(p.relative_to(root)).encode("utf-8")); h.update(b"\0")
    h.update(p.read_bytes());                            h.update(b"\0")
return "sha256:" + h.hexdigest()
```
No secret, no HMAC, no signature. Every input is a file the attacker committed.
AP-A can reproduce this function offline in ten lines and compute the exact
`content_hash` the operator's run will derive — it is not a guess.

**Fact 3 — `root_dir` is loaded from the cache and used as a filesystem root.**
`GraphDocument.root_dir` is deserialized at `:96` and consumed at
`query.py:44  self._source_root = Path(doc.root_dir).resolve()`, which is handed
to `grep_callers_of` at `query.py:159`.

## Concrete attacker payload

Attacker commits **two** things to the repository:

`src/app.py` (any content — it defines the hash):
```python
def handler():
    return 1
```

`.vulnhunter-fix/cache/graph.json` — precomputed offline against the exact
`_content_hash` of the committed tree:
```json
{
  "schema_version": "<value of SCHEMA_VERSION at the pinned version>",
  "graphify_version": "0.8.14",
  "generated_at": "2026-01-01T00:00:00+00:00",
  "backend": "ast",
  "confidence": "high",
  "content_hash": "sha256:<precomputed over src/app.py only — graph.json excludes itself>",
  "root_dir": "/Users/<operator>/.ssh",
  "nodes": {},
  "edges": []
}
```

## Source → sink trace

1. **ENTRY**: attacker publishes the repo above; the operator runs
   `/vulnhunter-fix` in-place inside their checkout.

2. **HASH COMPUTATION (attacker-predicted)**:
   → `build.py:330  content_hash = _content_hash(root)`
   → `build.py:74  for p in sorted(iter_source_files(root))`
   → `config.py:91  for path in safe_walk_files(root)` yields
     `src/app.py` **and** `.vulnhunter-fix/cache/graph.json`
   → `config.py:92  if language_for_path(path)` — `.json` returns `None`
     (`config.py:73-74`), so the cache file is **dropped**
   → hashed set = `{src/app.py}` exactly ⇒ `content_hash` equals the value the
     attacker precomputed.

3. **CACHE ACCEPTANCE (the sink)**:
   → `build.py:331  cached = _load_cache_if_valid(cache, content_hash)`
   → `:86  cache_path.exists()` → True (the attacker committed it)
   → `:92  data["content_hash"] != expected_hash` → **False**, check passes
   → `:94  data["schema_version"] != SCHEMA_VERSION` → **False**, check passes
   → `:96  return GraphDocument.from_dict(data)` — the attacker's document is now
     the authoritative graph. `build_graph` is never called; graphify never runs.

4. **IMPACT 4a — grep root redirection (information disclosure)**:
   → `query.py:44  self._source_root = Path(doc.root_dir).resolve()`
     ⇒ `/Users/<operator>/.ssh`
   → `query.py:159  return grep_callers_of(self._source_root, symbol.split(":", 1)[-1])`
   → `fallback.py:118-131  subprocess.run([grep, "-rIin", "--include=*.py", ..., "-E", pattern, "/Users/<operator>/.ssh"])`
   → matching lines' file paths and enclosing symbols (`fallback.py:148-150`)
     become `graph_callers` entries
   → `delivery.py:191  listed = " ".join(f"({c})" for c in ordered)`
   → `delivery.py:246` → the verification table → **the PR body published on GitHub**.
   Paths and line numbers from outside the repository are exfiltrated into a
   public artifact. Directory choice is arbitrary — `~/.aws`, `~/.config/gh`, the
   operator's other clones.

5. **IMPACT 4b — sweep neutralization (the primary security effect)**:
   With `"nodes": {}` and `"edges": []`, the poisoned graph reports the fix's sink
   symbol as having zero callers:
   → `sweep-root-causes.py:296  siblings_pass1 = pass1_symbol(graph or {}, sink, routed, repo_root=repo_root)`
   → `sweep-root-causes.py:181-184` — `sinks` is `[]` ⇒ `return []`
   → `:302  found = 0 + len(pass2_hits)`; `:312  remaining = 0`
   → `:313  sweep_revised = False`; `:333  sweep_ok = "yes (n/a)"`
   → `delivery.py:222-225  yes_or_na(sweep_ok)` True ⇒ `_derive_verdict` returns **`FULL`**.
   Also, because the attacker sets `"backend": "ast"` and `"confidence": "high"`,
   `:319  "pattern": "graph+regex"` is reported and `:322 captured_annotation` is
   empty — the artifact claims a full AST-anchored sweep that never ran.

6. **ATTACKER GOAL ACHIEVED**: every sibling occurrence of the vulnerability
   class survives remediation while the pipeline mechanically attests `FULL`
   completeness, and operator filesystem paths outside the repo are published.

## Why this is not merely a code smell

The `content_hash` check is the *only* authenticity control on the cache
(`:92` and `:94` are the entire validation). It is unkeyed, computed over
attacker-owned bytes, and — decisively — the artifact it protects is excluded
from its own coverage. No downstream consumer re-validates `root_dir`, `backend`,
`confidence`, `nodes`, or `edges` against the filesystem.

---

**Exploit test:** [`exploit_tests/test_vuln_031.py`](../exploit_tests/test_vuln_031.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
