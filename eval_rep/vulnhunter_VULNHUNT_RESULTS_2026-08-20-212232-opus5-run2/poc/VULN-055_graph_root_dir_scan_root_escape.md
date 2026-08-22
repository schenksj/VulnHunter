# VULN-055 — Poisoned `graph.json` `root_dir` becomes the grep scan root (host-filesystem escape)

- **Severity:** Medium
- **CWE:** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory) / CWE-829 (Inclusion of Functionality from an Untrusted Control Sphere)
- **Phase 2b origin:** SG-10 INJ VULN-INJ-SG10-001 (phase2b_output.md:342)

## Step 1 — ENTRY (attacker-controlled input, literal value)

The attacker commits a graph cache into the repository that the operator runs
`/vulnhunter-fix` against, at the exact in-place work path
`.vulnhunter-fix/cache/graph.json` (`SKILL.md:62,268`, `prompts/plan.md:70`):

```json
{
  "schema_version": "1",
  "graphify_version": null,
  "generated_at": "2026-01-01T00:00:00+00:00",
  "backend": "grep",
  "confidence": "low",
  "content_hash": "sha256:<hash the attacker computed over their own source tree>",
  "root_dir": "/Users/victim",
  "nodes": {},
  "edges": []
}
```

The literal poisoned value is `"root_dir": "/Users/victim"` (equally `"/"`,
`"/Users/victim/.ssh"`, or `"/etc"`).

## Step 2 — PROPAGATION: the planted cache is accepted

`vulnhunter_fix/graph/build.py:326-339` `build_or_load` computes
`content_hash = _content_hash(root)` (`:63-82`) over the attacker's *own* source
files and calls `_load_cache_if_valid` (`:85-96`), which compares only
`content_hash` (`:92`) and `schema_version` (`:94`). `.json` is absent from
`SUPPORTED_LANGUAGE_SUFFIXES` (`vulnhunter_fix/graph/config.py:35-45`), so the
planted file does not perturb the hash it certifies, and `.vulnhunter-fix` is
absent from `_EXCLUDED_DIR_PARTS` (`config.py:51-53`). The cache is returned.

## Step 3 — PROPAGATION: `root_dir` is copied verbatim into the document

`vulnhunter_fix/graph/schema.py:120-129` `GraphDocument.from_dict` does
`root_dir=data.get("root_dir", "")` — no `is_relative_to`, no containment check
anywhere in build/schema/query/fallback.

## Step 4 — PROPAGATION: it becomes the query's source root

`scripts/build_graph.py:127` `doc = build_or_load(str(repo_root), graph_path)`;
`scripts/build_graph.py:164` `query = GraphQuery(doc)` — **no `source_root`
argument**. `vulnhunter_fix/graph/query.py:44`:

```python
self._source_root = Path(source_root).resolve() if source_root else Path(doc.root_dir).resolve()
```

resolves to `/Users/victim`. This path is mandatory: `prompts/plan.md:72` invokes
`build_graph.py` as a phase action, and `GraphQuery(...)` has exactly one
production call site.

## Step 5 — SINK: recursive grep over the attacker-chosen root

`vulnhunter_fix/graph/query.py:158-159` (`backend == "grep"`):

```python
return grep_callers_of(self._source_root, symbol.split(":", 1)[-1])
```

`vulnhunter_fix/graph/fallback.py:119,127-131` executes literally:

```
grep -rIin --include=*.py --include=*.go --include=*.java --include=*.ts
     --include=*.tsx --include=*.js -E "\bload_private_key\s*\(" /Users/victim
```

`re.escape` + list-argv block command injection but say nothing about
containment. Matching paths are made relative to `root_abs` (`fallback.py:141`)
and returned as `file:symbol`.

## Step 6 — SINK: results are written out

`scripts/build_graph.py:76` puts them in `callers_of_sink`, `:93-100` into the
sidecar dict, and `:172-174` writes
`<work-dir>/graph_context/VULN-NNN.json` — which is subsequently rendered into
the PR body's verification table (column 7).

## IMPACT

A repository the operator merely runs the remediation tool against enumerates the
operator's home directory (or `/`) for arbitrary symbol names and exfiltrates the
matching **file paths and enclosing symbol names** into sidecars that are then
published in a GitHub PR body. No code execution — but private path structure and
identifiers from outside the repository leave the host under the operator's own
credentials. Repeating with different sink symbols turns it into an oracle for
arbitrary identifiers on the victim's filesystem.

---

**Exploit test:** [../exploit_tests/test_vuln_055_graph_root_dir_scan_root_escape.py](../exploit_tests/test_vuln_055_graph_root_dir_scan_root_escape.py)
**Report:** [../README.md](../README.md) — see the [VULN-055 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
