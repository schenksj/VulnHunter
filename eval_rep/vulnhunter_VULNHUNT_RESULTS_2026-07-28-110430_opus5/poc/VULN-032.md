# VULN-032 — `safe_walk_files` has no symlink check and no containment check despite its name

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Medium |
| **CWE** | CWE-59 (Improper Link Resolution Before File Access) |
| **Sink** | `vulnhunter-fix/vulnhunter_fix/graph/config.py:96-133` (`safe_walk_files`) |
| **Attacker** | AP-A — git materializes committed symlink blobs with arbitrary absolute targets |
| **PoC file** | `poc/VULN-032.md` |
| **Test** | `exploit_tests/test_vuln_032.py` |

## The defect

```python
# config.py:96-133
def safe_walk_files(root: Path, *, excluded_dir_parts=None) -> Iterator[Path]:
    """Yield every readable file under ``root``, permission-guarded.
    ...
    Guards every ``stat()`` / ``.parts`` access individually so
    sandbox / permission-denied entries ... skip cleanly ...
    """
    excluded = frozenset(excluded_dir_parts) if excluded_dir_parts is not None else _EXCLUDED_DIR_PARTS
    try:
        candidates = root.rglob("*")
    except OSError as exc:
        log.warning("safe_walk_files: rglob failed on %s: %s", root, exc)
        return
    for path in candidates:
        try:
            if not path.is_file():        # <-- :124  FOLLOWS symlinks
                continue
        except OSError:
            continue
        try:
            if excluded and any(part in excluded for part in path.parts):   # <-- :129
                continue
        except OSError:
            continue
        yield path                        # <-- :133
```

The word "safe" in the name denotes **permission-error tolerance only** — the
docstring is explicit about this. What is absent:

- **No `path.is_symlink()` check.** `Path.is_file()` at `:124` calls `stat()`,
  which *dereferences* the link. For a symlink pointing at a regular file
  anywhere on the filesystem, `is_file()` returns `True` and the link is yielded.
  The check is itself the dereference.
- **No `resolve()` + `is_relative_to(root)` containment check.** Nothing anywhere
  in the function compares the *resolved* target against `root`.
- The `:129` exclusion operates on `path.parts` — the **lexical, unresolved**
  path. A symlink named `src/vendor_notes.py` has parts `("src","vendor_notes.py")`;
  `vendor` never appears, so the exclusion is inert against a symlinked target
  that lives in an excluded-looking directory.

Callers then **read the yielded paths' contents**:

- `build.py:78  h.update(p.read_bytes())` (via `iter_source_files`, `config.py:91-93`)
- `fallback.py:55  text = path.read_text(encoding="utf-8", errors="replace")`
- `sweep-root-causes.py:231` (`safe_walk_files` called directly) → the Pass-2
  regex scan reads and reports matching file/line pairs
- `language-detect.py:101` (`safe_walk_files` called directly)

## Concrete attacker payload

Attacker commits a symlink blob into the repository:

```bash
# what the attacker commits (mode 120000 blob, target string stored verbatim):
ln -s /Users/<operator>/.ssh/id_rsa       src/keys_util.py
ln -s /Users/<operator>/.aws/credentials  src/aws_config.py
ln -s /etc/passwd                         src/accounts.py
```

`git clone` / `git checkout` materializes these as real symlinks with those exact
absolute targets. The `.py` suffix is what gets them past `language_for_path`
(`config.py:73-74`) into the *source* walker; `safe_walk_files` itself has no
suffix filter at all, so `sweep-root-causes.py:231` and `language-detect.py:101`
ingest **any** name.

## Source → sink trace

1. **ENTRY**: attacker publishes the repo containing `src/keys_util.py -> /Users/<op>/.ssh/id_rsa`.
   Operator runs `/vulnhunter-fix` against it.

2. **WALK (the sink)**:
   → `config.py:118  candidates = root.rglob("*")` — yields the symlink entry
     `<root>/src/keys_util.py`
   → `config.py:124  if not path.is_file(): continue` — `stat()` follows the
     link to `/Users/<op>/.ssh/id_rsa`, which **is** a regular file ⇒ `is_file()`
     is `True` ⇒ **not** skipped. No `is_symlink()` guard exists.
   → `config.py:129  any(part in excluded for part in path.parts)` — parts are
     `(..., "src", "keys_util.py")`; none is in
     `{".git", ".venv", "node_modules", "__pycache__", "build", "dist", "vendor", "target"}`
     ⇒ **not** skipped.
   → `config.py:133  yield path` — the path escapes containment.

3. **PROPAGATION A — content read into the graph**:
   → `config.py:91-93  iter_source_files` — `language_for_path("src/keys_util.py")`
     is `"python"` ⇒ yielded
   → `fallback.py:45  for path in iter_source_files(root)`
   → `fallback.py:55  text = path.read_text(...)` — **the private key file is read**
   → `fallback.py:58-72` — every line matching
     `CALL_PATTERN_LANG["python"]` becomes a `Node` whose `name` is captured
     text from outside the repo, `file="src/keys_util.py"`, with the line number
   → nodes are serialized to `graph.json` (`build.py:101  cache_path.write_text(json.dumps(doc.to_dict(), ...))`).

4. **PROPAGATION B — content read and reported by the sweep**:
   → `sweep-root-causes.py:231  for path in safe_walk_files(repo_root, excluded_dir_parts=sweep_excluded_dirs)`
     — called directly, **no suffix filter**, so `src/aws_config.py` and any other
     symlink name qualifies
   → the Pass-2 regex scan reads the file and appends `(rel, line_no, pat)`
     (`sweep-root-causes.py:255-256`)
   → `:324  "pass2_hits": [f"{f}:{ln}" for f, ln, _ in pass2_hits]` lands in the
     sweep summary JSON, which feeds the `## Sweep Summary` section of the
     **published PR body**.

5. **PROPAGATION C — content read into the content hash**:
   → `build.py:78  h.update(p.read_bytes())` — the private key's bytes are mixed
     into the cache key. Combined with VULN-031 (the hash is unkeyed and
     recomputable), this is a byte-level oracle: an attacker who can observe the
     published `content_hash` and vary the rest of the tree can confirm guesses
     about the linked file's contents.

6. **IMPACT**: files entirely outside the repository — `~/.ssh/id_rsa`,
   `~/.aws/credentials`, `~/.config/gh/hosts.yml`, `/etc/passwd` — are read by the
   tool, and derived content (line numbers, matched-line-derived symbol names,
   file/line hit lists) is written into `graph.json` and into the PR body that
   `/vulnhunter-fix` publishes to GitHub. A file outside the intended directory
   is actually read: the attacker's goal is achieved.

## Note on the symlinked-directory variant

Committing a *directory* symlink (`src/x -> /Users/<op>/`) is the higher-yield
variant, but `pathlib.Path.rglob` recursion behavior across symlinked directories
differs by Python version, so this PoC rests entirely on the **file** symlink
case, which is version-independent: `Path.is_file()` dereferences in every
supported Python. The fix must close both.

## Why this is not merely a code smell

There is no symlink or containment control anywhere in the call chain — not in
`safe_walk_files`, not in `iter_source_files`, not at any of the four call sites
that read the yielded paths. The one function whose name promises safety is the
place a reviewer would look for such a check and not find it.

---

**Exploit test:** [`exploit_tests/test_vuln_032.py`](../exploit_tests/test_vuln_032.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
