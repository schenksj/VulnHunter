# VULN-078 — `graph.json` cache accepted on an unkeyed, attacker-computable content hash

- **Severity:** Medium (downgraded from High — confined to in-place `--work-dir` mode)
- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-353
- **Phase 2b origin:** SG-12 LOG VULN-L04 (phase2b_output.md:394)

## Static Data Flow Trace

### Step 1 — ENTRY (attacker-controlled input VALUE)
The attacker authors the target repository and, per `build_graph.py:110-112`
and `prompts/plan.md:70`, in-place mode uses `--work-dir <repo>/.vulnhunter-fix/`
— **inside the tree they control**. They commit:

`<repo>/.vulnhunter-fix/cache/graph.json`
```json
{
  "schema_version": "<value of build.SCHEMA_VERSION>",
  "content_hash": "sha256:<precomputed offline>",
  "backend": "graphify",
  "confidence": "high",
  "nodes": [{"id": "src/util.py:parse", "kind": "function", "name": "parse",
             "file": "src/util.py", "line": 12, "qualified_name": "src/util.py:parse"}],
  "edges": []
}
```
`edges: []` (or a set of plausible decoy callers) is the payload: it dictates
what `callers_of_sink` will report.

### Step 2 — PROPAGATION: the hash is offline-computable by the repo author
`vulnhunter-fix/vulnhunter_fix/graph/build.py:73-82`
```python
    h = hashlib.sha256()
    for p in sorted(iter_source_files(root)):
        h.update(str(p.relative_to(root)).encode("utf-8")); h.update(b"\0")
        h.update(p.read_bytes()); h.update(b"\0")
    return "sha256:" + h.hexdigest()
```
Unkeyed SHA-256 over the repo's own source files — every input is authored by
the attacker, so the digest is deterministic and reproducible offline.
Critically, `.json` is **absent** from `SUPPORTED_LANGUAGE_SUFFIXES`
(`vulnhunter-fix/vulnhunter_fix/graph/config.py:35-45`), so the planted
`graph.json` does not perturb the hash it must match — no fixed point to solve.

### Step 3 — PROPAGATION: cache path built directly from `--work-dir`
`vulnhunter-fix/scripts/build_graph.py:123-125`
```python
    cache_dir = work_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    graph_path = cache_dir / "graph.json"
```
(Note: `config.py:56-61 cache_dir_for_repo` has no production caller — the
"path is not attacker-writable" argument reasons from the wrong function.)

### Step 4 — SINK: cache accepted on two field comparisons
`vulnhunter-fix/vulnhunter_fix/graph/build.py:85-95`
```python
def _load_cache_if_valid(cache_path: Path, expected_hash: str) -> GraphDocument | None:
    if not cache_path.exists():
        return None
    ...
    if data.get("content_hash") != expected_hash:
        return None
    if data.get("schema_version") != SCHEMA_VERSION:
        return None
    return GraphDocument.from_dict(data)
```
The literal that reaches the sink is the attacker's `"sha256:<precomputed>"`,
which equals `expected_hash`. There is no MAC, no signature, no file-ownership
or provenance check. `build_or_load` (`build.py:330-331`) returns the planted
document and never rebuilds.

### Step 5 — What the forged graph steers
`vulnhunter-fix/scripts/build_graph.py:78` `callers_of_sink` is populated from
this document and consumed by `validate-verification.py:159` and `:205-232`.
With no/decoy edges, the caller-coverage gate is satisfied vacuously or
against fabricated call sites.

### Step 6 — Partial downstream defense
`vulnhunter-fix/scripts/validate-verification.py:173-179` rejects a `yes`
coverage claim when the sidecar lists *no* callers unless the cell is annotated
`(no callers)`. That blunts the bare `edges: []` variant only — a graph planted
with plausible decoy callers that the fix does route through passes cleanly.

## IMPACT
A hostile repository suppresses or forges the call-site coverage evidence used
to sign off fixes to its own code: `callers_of_sink` is under attacker control,
so the verification table can be made to claim complete coverage for sinks with
uncovered callers. No code execution, credential access, or host read follows —
the attacker degrades assurance over code they already own — and the exposure
is confined to in-place `--work-dir` mode (fork mode's `.work/<repo>/` is
outside the clone).

## Fix strategy

**Strategy.** Stop trusting a cache that lives inside the scanned tree: bind the
cache to a location the attacker cannot write, and authenticate its contents with a
run-local key rather than an unkeyed digest over attacker-authored files.

**Files to change.**
- `vulnhunter-fix/scripts/build_graph.py:123-125` — refuse a `--work-dir` that
  resolves inside `--repo-root`: `if work_dir.is_relative_to(repo_root): error` and
  redirect the cache to a per-run temp/state directory outside the checkout.
  Update `build_graph.py:110-112` and `prompts/plan.md:70` to stop documenting
  `<repo>/.vulnhunter-fix/` as the in-place cache location.
- `vulnhunter-fix/vulnhunter_fix/graph/build.py:63-83` (`_content_hash`) — switch to
  `hmac.new(run_key, ..., hashlib.sha256)` where `run_key` is generated per process
  (`os.urandom(32)`) or read from an operator-controlled secret, so the digest is not
  computable from repo contents alone.
- `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-95` (`_load_cache_if_valid`) —
  compare with `hmac.compare_digest`, and reject any cache file whose owner is not
  the current user (`cache_path.stat().st_uid != os.getuid()`).

**Why this works.** Two independent preconditions make the forgery work: the cache
path is attacker-writable, and the acceptance token is attacker-computable. Removing
either would suffice; removing both means the planted `graph.json` can be neither
placed where it is read nor made to match — so the caller-coverage evidence the
verification gate depends on can no longer be steered by the code under review.

---

**Exploit test:** [../exploit_tests/test_vuln_078_graph_cache_attacker_computable_hash.py](../exploit_tests/test_vuln_078_graph_cache_attacker_computable_hash.py)
**Report:** [../README.md](../README.md) — see the [VULN-078 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
