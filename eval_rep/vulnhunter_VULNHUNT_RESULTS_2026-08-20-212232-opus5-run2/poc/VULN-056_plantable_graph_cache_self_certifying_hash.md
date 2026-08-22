# VULN-056 — Repo-plantable graph cache: `content_hash` is self-certifying, and the sweep loader validates nothing

- **Severity:** Medium
- **CWE:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-494 (Download of Code Without Integrity Check)
- **Phase 2b origin:** SG-10 LOG VULN-L01 (phase2b_output.md:344)

## Step 1 — ENTRY (attacker-controlled input, literal value)

The scanned repository ships `.vulnhunter-fix/cache/graph.json` with a fabricated
call graph plus a hash the attacker computed themselves:

```json
{
  "schema_version": "1",
  "backend": "ast",
  "confidence": "high",
  "content_hash": "sha256:<value of build._content_hash(attacker_repo)>",
  "root_dir": "/Users/victim/work/target",
  "generated_at": "2026-01-01T00:00:00+00:00",
  "graphify_version": "0.8.51",
  "nodes": {"n1": {"kind": "function", "name": "render", "file": "src/app.py",
                   "line": 10, "qualified_name": "src/app.py:render",
                   "language": "python"}},
  "edges": []
}
```

The forged claim is `"backend": "ast"`, `"confidence": "high"`, and an `edges`
list that omits every real caller of the sink.

## Step 2 — PROPAGATION (build path): the hash certifies nothing

`vulnhunter_fix/graph/build.py:326-339` `build_or_load` (sole production caller
`scripts/build_graph.py:127`) computes `_content_hash(root)`
(`build.py:63-82`) — a SHA-256 over **the attacker's own source bytes**, which the
attacker can compute offline and embed. `_load_cache_if_valid`
(`build.py:85-96`) then checks exactly two things:

```python
if data.get("content_hash") != expected_hash:   # build.py:92
    return None
if data.get("schema_version") != SCHEMA_VERSION: # build.py:94
    return None
```

That is a *drift* check, not an *authenticity* check: there is no MAC, no
signature, no provenance record, and no marker distinguishing "written by this
tool" from "committed by the repo author". `.vulnhunter-fix` is not in
`_EXCLUDED_DIR_PARTS` (`vulnhunter_fix/graph/config.py:51-53`) and `.json` is not
in `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`), so the planted file is
neither excluded nor hashed — it certifies itself without perturbing its own key.
`GraphDocument.from_dict` (`vulnhunter_fix/graph/schema.py:120-129`) copies
`backend`, `confidence`, `nodes`, `edges`, `root_dir` verbatim.

## Step 3 — PROPAGATION (sweep path): no hash forgery even needed

`scripts/sweep-root-causes.py:264` `graph = _load_graph(Path(args.graph))`, and
`_load_graph` (`:112-118`) is:

```python
if not path.is_file():
    return None
try:
    return json.loads(path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError):
    return None
```

Zero validation — not even the `content_hash` comparison. Both of the two graph
loaders in the codebase are therefore exploitable.

## Step 4 — SINK: forged graph facts drive the assessment

- `scripts/build_graph.py:89-90` `confidence = "high" if doc_backend == "ast" else "low"`
  and `graph_backend = doc_backend` → sidecar `"confidence": "high"`
  (`:93-100`), written at `:172-174`.
- `scripts/sweep-root-causes.py:296` `pass1_symbol(graph or {}, sink, routed, ...)`
  walks `graph["edges"]` (`:181-195`); an empty/omitting edge list yields `[]`,
  so `found` (`:301`) drops and `sweep_ok` (`:333` → `:198-206`) reports
  `"yes (n/a)"`.

## IMPACT

A repository under test controls the remediation tool's own belief about its
call graph on the operator's host: it can assert `confidence: high` /
`backend: ast` provenance it never earned, and it can hide every caller of a
vulnerable sink so sibling defects are never surfaced. There is no code
execution and no credential theft — the loss is the integrity of the tool's
assessment and of the PR body/verification table that a human reviewer then
trusts.

---

**Exploit test:** [../exploit_tests/test_vuln_056_plantable_graph_cache_self_certifying_hash.py](../exploit_tests/test_vuln_056_plantable_graph_cache_self_certifying_hash.py)
**Report:** [../README.md](../README.md) — see the [VULN-056 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
