# VULN-077 — Source walker follows file symlinks out of the repository root

- **Severity:** Medium
- **CWE:** CWE-59 (Improper Link Resolution Before File Access) / CWE-22
- **Phase 2b origin:** SG-12 INJ VULN-SG12-002 (phase2b_output.md:391)

## Static Data Flow Trace

### Step 1 — ENTRY (attacker-controlled input VALUE)
The attacker authors the target repository (the scanner's whole threat model
is scanning untrusted code). They commit a symlink — git stores symlinks
natively as mode `120000` — whose *name* carries a supported suffix and whose
*target* is outside the clone:

```
$ git ls-files -s
120000 <blob> 0    leak.py
$ readlink leak.py
/Users/victim/private-src/billing/secrets_loader.py
```
or, for the denial-of-service variant, `readlink block.py` → `/dev/zero`.

### Step 2 — PROPAGATION: walk entered from the CLI
`vulnhunter-fix/scripts/build_graph.py:127`
```python
    doc = build_or_load(str(repo_root), graph_path)
```

### Step 3 — PROPAGATION: content hash walks every source file
`vulnhunter-fix/vulnhunter_fix/graph/build.py:326-330` (`build_or_load`) calls
`_content_hash(root)`, which at `build.py:74` does
```python
    for p in sorted(iter_source_files(root)):
```
and at `build.py:78` `h.update(p.read_bytes())` — reading through the link.

### Step 4 — PROPAGATION: suffix filter constrains the LINK NAME only
`vulnhunter-fix/vulnhunter_fix/graph/config.py:92-93`
```python
        if language_for_path(path):
            yield path
```
`language_for_path` (`config.py:73-74`) is `SUPPORTED_LANGUAGE_SUFFIXES.get(Path(path).suffix.lower())`
— it inspects the *string* `leak.py`, never the resolved target. Sanitizer/sink
mismatch: the filter guards the name, the sink reads the destination.

### Step 5 — SINK: no containment check exists
`vulnhunter-fix/vulnhunter_fix/graph/config.py:118-133`
```python
        candidates = root.rglob("*")
    ...
    for path in candidates:
        try:
            if not path.is_file():        # :124 — is_file() FOLLOWS the link → True
                continue
        except OSError:
            continue
        try:
            if excluded and any(part in excluded for part in path.parts):   # :129 — parts of the LINK
                continue
        except OSError:
            continue
        yield path                        # :133
```
There is no `path.is_symlink()`, no `path.resolve()`, and no
`path.resolve().is_relative_to(root)` anywhere in `config.py`, `build.py`, or
`fallback.py`. The value that reaches the read sink is the resolved path
`/Users/victim/private-src/billing/secrets_loader.py`.

### Step 6 — All four call sites share the defect
- `vulnhunter-fix/vulnhunter_fix/graph/build.py:74` — `_content_hash`, reads bytes
- `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:45` — reads text (`:55`) and
  emits every `word(` declaration match as a `Node.name` into `graph.json`
- `vulnhunter-fix/scripts/sweep-root-causes.py:231` — suffix set is *widened*
  here (includes `.json` / `.yaml` / `.tf`), so config and IaC files are in scope
- `vulnhunter-fix/scripts/language-detect.py:101`

None adds a containment check.

## IMPACT
A hostile repository reads files outside its own clone — an explicit
containment break. Content disclosure is partial in the graph path (only lines
matching the declaration regex become `Node.name`), but a symlinked private
source tree leaks its full symbol inventory into `graph.json`, the widened
`sweep-root-causes.py` walker pulls in `.tf`/`.yaml`/`.json` outside the repo,
and a link to `/dev/zero` or a FIFO hangs `read_bytes()` indefinitely,
wedging the scan.

## Fix strategy

**Strategy.** Add a containment check in the single shared walker: skip any entry
that is a symlink or whose resolved path falls outside the resolved root, so every
consumer inherits the guarantee.

**Files to change.**
- `vulnhunter-fix/vulnhunter_fix/graph/config.py:96-133` (`safe_walk_files`) —
  resolve the root once (`root_abs = root.resolve(strict=False)`), and inside the
  loop, before `yield path` at `:133`, add a guarded block:
  reject `path.is_symlink()`, then reject
  `not path.resolve(strict=False).is_relative_to(root_abs)`, wrapping both in the
  existing `except OSError: continue` style so an unresolvable entry is skipped
  rather than aborting the walk.
- `vulnhunter-fix/vulnhunter_fix/graph/config.py:124` — use
  `path.is_file()` only after the symlink test, so `is_file()` never follows a link.
- Optionally expose `follow_symlinks: bool = False` for a caller that genuinely
  needs the old behaviour; default must be `False`.

**Why this works.** All four consumers — `build.py:74`, `fallback.py:45`,
`scripts/sweep-root-causes.py:231`, `scripts/language-detect.py:101` — reach the
filesystem exclusively through `safe_walk_files`, and `iter_source_files` is a thin
suffix filter over it. Fixing the one function that actually decides which paths
exist closes the escape for the widened-suffix sweep walker and the `/dev/zero` hang
at the same time, and no future caller can reintroduce it.

---

**Exploit test:** [../exploit_tests/test_vuln_077_symlink_escape_source_walker.py](../exploit_tests/test_vuln_077_symlink_escape_source_walker.py)
**Report:** [../README.md](../README.md) — see the [VULN-077 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
