# VULN-051 Static PoC: A repo-committed graph cache is trusted on an attacker-computable hash

- Phase 2b: CAND-087 | CWE-73 / CWE-349 | Severity: **Low**
- Preconditions: in-place mode (work dir `<repo>/.vulnhunter-fix/`), and the attacker authored the last source-changing commit so the hash matches at run time.
- Exploit test: `exploit_tests/test_vuln_051_committed_graph_cache_trusted.py` (NOT EXECUTED; static verdict PASS, using a canary dir under tmp_path)

1. **ENTRY.** The attacker commits `.vulnhunter-fix/cache/graph.json` with:
   - `content_hash` = `_content_hash(tree)`, which the tree's author can compute; `.json` is not a hashed suffix (config.py:35);
   - `backend: "grep"`, and `root_dir` set to a directory outside the repo.
2. **PROPAGATION.**
   - plan.md:70-75 → build_graph.py:123-127 `build_or_load(repo_root, <repo>/.vulnhunter-fix/cache/graph.json)`.
   - build.py:326-333 → `_load_cache_if_valid` (build.py:85-96) checks only the hash and schema version.
   - `GraphDocument.from_dict` (schema.py:121-126) trusts `root_dir` and `backend`.
3. **SINK.**
   - build_graph.py:164 builds `GraphQuery(doc)` without `source_root`, so query.py:44 uses `Path(doc.root_dir)`.
   - `callers_of` (query.py:158-159) → `grep_callers_of(root_dir)` (fallback.py:120-131) runs `grep -rIin … <outside dir>`.
   - Omitting `backend`/`confidence` defaults them to `ast`/`high`.
4. **IMPACT.** `file:function` names under an attacker-chosen host directory flow into graph_context and PR column 7. A forged high-confidence cache also spoofs the Gate 6 input.

---

**Report footer.** Exploit test: [test_vuln_051_committed_graph_cache_trusted.py](../exploit_tests/test_vuln_051_committed_graph_cache_trusted.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
