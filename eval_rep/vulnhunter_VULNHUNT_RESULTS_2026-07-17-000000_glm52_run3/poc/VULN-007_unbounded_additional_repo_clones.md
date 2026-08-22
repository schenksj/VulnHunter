# PoC for VULN-007: Unbounded additional-repo clones via LLM-extracted cross-repo references

**Severity:** Medium
**Class:** CWE-400 (Resource Exhaustion)
**Location:** `agent/verify.py:974-1033` (`_process_clone_request`), `agent/verify_refs.py:164` (`_coerce_sources`)
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: Attacker posts GitHub issue comments containing N distinct
   cross-repo references (URLs to repos the attacker controls). The
   comments text is fed to `extract_cross_repo_references`.
   - `agent/verify_refs.py:132-139` — `user_msg` interpolates `comments_text` (attacker-controlled) into the extractor LLM prompt.
   Concrete attacker payload: N comments each embedding a distinct
   `https://github.com/attacker-org/repo-K` URL.

2. PROPAGATION: The extractor LLM returns `requested_sources` with N
   entries. `_coerce_sources` (`agent/verify_refs.py:164-193`) iterates
   the list and appends EVERY valid entry with NO count cap:
   - `:178-193` — `for entry in raw: ... out.append({...})`. No `MAX_*` guard, no `len(out) <= N` check.
   The result is returned to `_process_clone_request`.
   - `agent/verify.py:996-1032` — `sources = payload.get("requested_sources", [])` then `for entry in sources:` calls `clone_additional_repo` for each. No cap on `len(sources)`.
   - `resolve_repo_hint` SSRF host allowlist passes for `github.com` (allowed host). Attacker can create N repos.

3. SINK: `clone_additional_repo` (`agent/verify.py:1012-1018`) is called
   once per extracted hint. Per-clone `timeout_seconds=300` bounds TIME
   not DISK; the LLM output token limit implicitly bounds N to ~40-80
   entries — insufficient to prevent resource exhaustion. Each clone
   writes to `additional_repos_dir` with no aggregate disk quota.

4. IMPACT: Disk/time exhaustion via N additional clones. N~40-80 repos
   each shipping multi-GB HEAD blobs fill the operator disk; 300s
   per-clone x N serially stalls the verify run for hours. The attacker
   controls both the count (how many URLs they embed) and the per-repo
   size (blob content), bounded only by the extractor LLM's output token
   limit.

---

**Exploit test**: [`exploit_tests/test_vuln_007_unbounded_additional_clones.py`](../exploit_tests/test_vuln_007_unbounded_additional_clones.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
