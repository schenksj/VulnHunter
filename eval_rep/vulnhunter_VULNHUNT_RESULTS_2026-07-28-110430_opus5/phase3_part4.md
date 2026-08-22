# Phase 3 — Batch 4 (VULN-028 … VULN-036)

Target: `/Users/schenksj/tmp/x/vulnhunter` (branch `main`, commit `8c2e20a`)
Scope: the 9 findings assigned to this agent. Other batches are handled concurrently.

> **READ-ONLY SCAN.** No dependencies were installed, no project code was
> executed, and **none of the exploit tests in `exploit_tests/` were run**.
> Every PoC is a static trace against source read at `8c2e20a`, plus the
> concrete payload that would trigger it. Every test file carries a header
> comment saying it has not been run. **No edits were applied to the target
> codebase** — the fix strategies below are descriptions only.

---

## 1. Assignment table

| VULN-NNN | Severity | CWE | Sink (file:line) | PoC file | Test file |
|---|---|---|---|---|---|
| VULN-028 | Medium | CWE-295 | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:319` | `poc/VULN-028.md` | `exploit_tests/test_vuln_028.py` |
| VULN-029 | Medium | CWE-93 | `vulnhunter-fix/vulnhunter_fix/delivery.py:246` | `poc/VULN-029.md` | `exploit_tests/test_vuln_029.py` |
| VULN-030 | Low | CWE-863 | `vulnhunter-fix/vulnhunter_fix/delivery.py:185` | `poc/VULN-030.md` | `exploit_tests/test_vuln_030.py` |
| VULN-031 | Medium | CWE-345 | `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96` | `poc/VULN-031.md` | `exploit_tests/test_vuln_031.py` |
| VULN-032 | Medium | CWE-59 | `vulnhunter-fix/vulnhunter_fix/graph/config.py:96-133` | `poc/VULN-032.md` | `exploit_tests/test_vuln_032.py` |
| VULN-033 | Low | CWE-22 | `vulnhunter-fix/scripts/sweep-root-causes.py:137` (join at `:146`) | `poc/VULN-033.md` | `exploit_tests/test_vuln_033.py` |
| VULN-034 | Low | CWE-306 | `vulnhunter-fix/scripts/sweep-root-causes.py:341` | `poc/VULN-034.md` | `exploit_tests/test_vuln_034.py` |
| VULN-035 | Low | CWE-306 | `vulnhunter-fix/scripts/sweep-root-causes.py:278` | `poc/VULN-035.md` | `exploit_tests/test_vuln_035.py` |
| VULN-036 | Low | CWE-1023 | `vulnhunter-fix/scripts/parse_results.py:42` | `poc/VULN-036.md` | `exploit_tests/test_vuln_036.py` |

Row count: **9** — matches the assigned batch exactly.

Shared helper: `exploit_tests/_vh_import.py` (locates the repo, puts
`vulnhunter-fix/` on `sys.path`, and loads the hyphenated `scripts/*.py`
modules that are not importable by name). Set `VULNHUNTER_REPO_ROOT` to run the
tests from outside the original checkout.

### Expected test outcomes (NOT observed — read-only scan)

Each test is written to **FAIL against `8c2e20a`** (that failure is the proof of
exploitation) and to **PASS once the corresponding fix lands**. Each file also
carries one or more `control` tests that must pass **both** before and after, to
catch an over-broad fix.

| Finding | Test | Expected against current code | Expected after fix |
|---|---|---|---|
| VULN-028 | `test_vuln_028.py` | FAIL ×4 (Go CamelCase, spaced `verify = False`, unverified ctx, 1536-bit RSA) | PASS |
| VULN-029 | `test_vuln_029.py` | FAIL ×4 (pipe in filename, newline row split, pipe in `vuln_id`, VULN-025 pairing) | PASS |
| VULN-030 | `test_vuln_030.py` | FAIL ×3 | PASS |
| VULN-031 | `test_vuln_031.py` | FAIL ×4 (self-exclusion, forged cache accepted, `root_dir` redirect, dotdir walked) | PASS |
| VULN-032 | `test_vuln_032.py` | FAIL ×4 (walker escape, contents read, hash oracle, suffix-less link) | PASS |
| VULN-033 | `test_vuln_033.py` | FAIL ×4 (traversal, absolute override, schema gap, sink hijack) | PASS |
| VULN-034 | `test_vuln_034.py` | FAIL ×4 | PASS |
| VULN-035 | `test_vuln_035.py` | FAIL ×4 | PASS |
| VULN-036 | `test_vuln_036.py` | FAIL ×4 (collision pair, minimal collision, both producers, injectivity) | PASS |

---

## 2. Cross-cutting observations

Three themes run through this batch. Fixing them at the theme level is cheaper
and more durable than nine point fixes.

**T1 — Structural strings built by `f"{a}|{b}"` / `" | ".join(...)` with no
escaping.** VULN-029 (Markdown table rows) and VULN-036 (idempotency key) are
the same bug in two formats. `references/idempotency-key-rule.md:25` names
**three** producers of the key format; `delivery.py` is one of them. A single
shared encoding helper covers both.

**T2 — Attestations decoupled from the checks they attest to.** VULN-030,
VULN-034 and VULN-035 all emit a green field (`yes`, `sweep_incomplete: false`,
`pattern: "graph+regex"`) computed from something *other* than whether the check
succeeded. Each is a fail-open on a degraded path. The class fix is to make every
attestation a function of the check's own outcome and to represent "could not
check" as a first-class third state, distinct from "checked, found nothing".

**T3 — Filesystem trust boundary is not enforced anywhere in the graph layer.**
VULN-031 (a repo-committed cache accepted as authentic), VULN-032 (no symlink /
containment check), and VULN-033 (unvalidated path join) all let attacker-chosen
bytes or paths cross into a trusted read root. There is one obvious place for a
shared containment primitive and it does not exist.

---

## 3. Per-finding fix strategies

> Descriptive only. **No edits were applied.**

### VULN-028 — `crypto-trust-chain-checkers.py:319`

**Strategy**: Replace the hand-written literal deny/approve lists with a
normalization step plus case-insensitive, whitespace-tolerant patterns, and
invert the default so an *unrecognized* transport construct is never treated as
approved.

**Files to change**
- `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:305-333` — the
  `TRANSPORT_APPROVED` / `TRANSPORT_DENIED` lists and `check_transport_encrypted`
- `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:198` — `_weak_key_parameter`'s literal size alternation
- `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:266-283` — `check_key_source_approved` (missing `_strip_line_comment`)

**Fix**
1. Compile every pattern in both lists with `re.IGNORECASE` — do it once, at
   module scope, by compiling the lists rather than passing the flag at each
   `re.search`, so no future entry can forget it.
2. Normalize whitespace around `=` and `:` in the added-lines text before
   matching (or write the patterns with `\s*` around every operator), so
   `verify = False` and `verify=False` are one case.
3. Extend the deny-list to the spellings a real reviewer looks for:
   `InsecureSkipVerify`, `ssl\._create_unverified_context`, `ssl\.CERT_NONE`,
   `check_hostname\s*=\s*False`, `rejectUnauthorized\s*:\s*false`,
   `curl.*-k\b` / `--insecure`, `verify\s*=\s*None`.
4. **Remove `tls\.Config\{` from the approve-list.** It matches the *container*
   of the insecure setting and can never be evidence of security on its own.
   The approve-list should require a positive assertion (`MinVersion:`,
   `RootCAs:`, `verify=True`, `SSLContext(`), not the mere presence of a TLS
   struct literal.
5. Replace `_weak_key_parameter`'s literal alternation with `\b(\d{3,5})\b`
   near an RSA context and a numeric `< rsa_min` comparison, so *any* weak size
   trips, not the seven that were enumerated.
6. Call `_strip_line_comment` in `check_key_source_approved` exactly as
   `check_algorithm_approved` does at `:224`.

**Why this works**: it removes the two properties the exploit depends on —
case/whitespace sensitivity and an approve-list entry that matches insecure code
— and replaces enumerated-value checks with range checks, so the vulnerability
class (deny-list evasion by spelling) is closed rather than the specific
payload. Item 4 is the load-bearing one: without it, adding `InsecureSkipVerify`
to the deny list still leaves `tls.Config{}` returning a positive attestation
for any TLS construct the deny-list does not yet know about.

**Defense in depth**: make `check_transport_encrypted` return a tri-state
(`approved` / `denied` / `indeterminate`) and have `compute-completeness-tier.py`
treat `indeterminate` as *not* satisfying the trust chain. Today the boolean
collapses "verified secure" and "no opinion" into the same `False`/`True` axis.

---

### VULN-029 — `delivery.py:246`

**Strategy**: Introduce one cell-encoding function and route every interpolated
value through it, so the pipe table can no longer be restructured from data.
Then add a post-render structural self-check.

**Files to change**
- `vulnhunter-fix/vulnhunter_fix/delivery.py:246` — the `" | ".join(...)`
- `vulnhunter-fix/vulnhunter_fix/delivery.py:191, 197` — `_column7_cell`'s `f"({c})"` interpolation
- `vulnhunter-fix/vulnhunter_fix/delivery.py:249-275` — `render_verification_table` (header/sep rows too)

**Fix**
1. Add `_md_cell(value) -> str` that: coerces to `str`; strips or replaces
   `\r` and `\n` with a single space; escapes `|` as `\|`; and truncates to a
   bounded length with an explicit ellipsis marker.
2. Apply it to **all eight** interpolated values at `:246` — index, `vuln_id`,
   the six data cells and the verdict — not just the ones that look
   attacker-controlled today.
3. Apply it inside `_column7_cell` when building `f"({c})"`, so caller
   identifiers are neutralized at the point they enter the cell.
4. After joining, assert the rendered row splits into exactly
   `len(VERIFICATION_TABLE_HEADERS)` cells; raise rather than emit a malformed
   row. A producer that cannot render a valid row must fail loudly, not ship a
   row the gate will silently drop.

**Why this works**: it re-establishes the invariant the format requires — data
never contains the delimiter — at the single point where data becomes format.
Escaping at `:246` and inside `_column7_cell` covers every current and future
caller of the row renderer, so a new field added to the table cannot reintroduce
the bug. Item 4 converts a silent structural failure into an immediate one.

**Pairing with VULN-025 (separate agent, `validate-verification.py:71-72`)**:
these must both be fixed. The consumer fix (append an error instead of silently
`continue`-ing on a cell-count mismatch) is the one that matters if a table ever
arrives from a producer other than `delivery.py` — a hand-authored PR body, an
older tool version, or a third-party fork. Fixing only the producer leaves the
gate blind to every other source; fixing only the consumer leaves
`delivery.py` emitting rows that break every other Markdown consumer. Neither
fix subsumes the other.

---

### VULN-030 — `delivery.py:185`

**Strategy**: Decouple the correctness test from the confidence label. Confidence
must select *matching strictness*, never *whether the check runs*.

**Files to change**
- `vulnhunter-fix/vulnhunter_fix/delivery.py:185` — the `and sidecar_confidence == "high"` conjunct

**Fix**
1. Evaluate the superset test unconditionally:
   ```
   if not routed.issuperset(set(graph)):
       return "no"                       # annotated "(grep_fallback)" when confidence == "low"
   ```
2. Express the intended REQ-GRA-020 relaxation where it actually belongs — in
   *how callers are compared*, not in whether they are compared. Under
   `confidence == "low"`, normalize both sides before the comparison
   (case-insensitive symbol match, per `fallback.py:113-116`, which already
   documents case-insensitive fallback semantics) and then run the same
   superset test.
3. Keep the `(grep_fallback)` annotation on **both** the `yes` and the `no`
   result, so the reader can always tell which matching mode produced the cell.

**Why this works**: after the change there is no input under which the coverage
check is skipped, so an attacker who forces the grep fallback (which AP-A can do
from repo content alone) gains nothing. It eliminates the class — "a
quality/confidence label gating a security check" — rather than the instance;
the same anti-pattern should be grepped for wherever `sidecar_confidence` is
read.

---

### VULN-031 — `graph/build.py:85-96`

**Strategy**: Stop treating the cache as data that can vouch for itself. Move it
outside the hashed tree, exclude the tool's own work dir from every walk, and
re-derive rather than trust every field that is used as a capability.

**Files to change**
- `vulnhunter-fix/vulnhunter_fix/graph/config.py:51-53` — `_EXCLUDED_DIR_PARTS`
- `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96` — `_load_cache_if_valid`
- `vulnhunter-fix/vulnhunter_fix/graph/build.py:63-82` — `_content_hash`
- `vulnhunter-fix/vulnhunter_fix/graph/query.py:44` — `self._source_root` from `doc.root_dir`

**Fix**
1. **Never trust `root_dir` from the cache.** `GraphQuery.__init__` must require
   the caller to pass `source_root` explicitly, or must verify
   `Path(doc.root_dir).resolve() == expected_root.resolve()` and reject the
   document otherwise. This alone kills the grep-root redirection, and it is the
   single highest-value line in the fix.
2. Add `.vulnhunter-fix`, `.work`, and the cache subdir name to
   `_EXCLUDED_DIR_PARTS` so the tool's own artifacts are never walked as
   repository source (in-place mode roots the work dir *inside* the repo).
3. Make `_content_hash` cover **file names of all files**, not only files with a
   supported language suffix, or — better — hash the sorted list of
   `(relpath, size, sha256)` for every walked entry. The self-exclusion is the
   defect; a hash that cannot see the artifact it protects is not an integrity
   control.
4. Bind the cache to the run, not to the tree: write it under a directory the
   attacker cannot populate (outside the repo, e.g. `$XDG_CACHE_HOME`), or store
   an HMAC over the serialized document keyed by a per-installation secret and
   verify it at `:92` before `from_dict`. A pre-existing cache file inside a
   freshly cloned repo should be deleted, not read.
5. Validate the deserialized document structurally before use: `backend` and
   `confidence` must be members of their enums, and `nodes`/`edges` must
   reference files that exist under the real root.

**Why this works**: items 1 and 2 remove the two reachability preconditions
(cache inside the hashed tree; `root_dir` used as a filesystem capability);
items 3 and 4 remove the forgery primitive itself. The class — "unauthenticated
on-disk state promoted to a trusted graph" — is closed, so a future field added
to `GraphDocument` cannot become the next `root_dir`.

**Interaction**: this fix also removes half of the VULN-032 hash-oracle impact,
but does **not** substitute for VULN-032's containment fix.

---

### VULN-032 — `graph/config.py:96-133`

**Strategy**: Make `safe_walk_files` live up to its name by adding the two
missing controls — link rejection and root containment — inside the walker, so
all four call sites are protected without changes.

**Files to change**
- `vulnhunter-fix/vulnhunter_fix/graph/config.py:96-133` — `safe_walk_files`
- (no changes needed at `build.py:78`, `fallback.py:55`,
  `sweep-root-causes.py:231`, `language-detect.py:101` — that is the point)

**Fix**
1. Resolve the root once: `root_resolved = root.resolve(strict=False)`.
2. For every candidate, **before** `is_file()`:
   ```
   if path.is_symlink():            # lstat-based, does NOT dereference
       continue
   ```
   Rejecting links outright is the simplest correct policy for a source walker.
3. Independently, enforce containment on the resolved path:
   ```
   resolved = path.resolve(strict=False)
   if not resolved.is_relative_to(root_resolved):
       continue
   ```
   Keep **both** checks. (2) alone misses a symlinked *parent directory*
   discovered during recursion; (3) alone permits an intra-root link that a
   later refactor could redirect.
4. Apply the exclusion check to the **resolved** path's parts as well as the
   lexical ones, so a link cannot launder a path out of an excluded directory.
5. Update the docstring: "safe" currently means permission-tolerant only. State
   the containment guarantee explicitly so the next reader does not have to
   re-derive its absence.

**Why this works**: the read of out-of-tree content happens because a path that
escapes the root is *yielded*. Fixing the yield point closes every consumer at
once — the content hash, the fallback graph builder, the sweep scanner and the
language detector — and any future consumer. Fixing the four call sites
individually would be the "fix the instance" anti-pattern and would leave the
fifth caller exposed.

**Note**: `pathlib.Path.rglob`'s directory-symlink recursion behavior varies by
Python version. Checks (2)+(3) are version-independent and cover both the file
and directory cases.

---

### VULN-033 — `sweep-root-causes.py:137`

**Strategy**: Validate the identifier at the boundary and confine the resolved
path — belt and braces — then close the schema gap that let the value through.

**Files to change**
- `vulnhunter-fix/scripts/sweep-root-causes.py:137-153` — `_load_triage_sidecar`
- `vulnhunter-fix/references/result-schema.json:103` — the `vuln_id` property
- `vulnhunter-fix/scripts/sweep-root-causes.py:121-134` — `_load_results` (validation point)

**Fix**
1. In `_load_triage_sidecar`, reject any `vuln_id` that does not match
   `^VULN-\d+$` — the same pattern `triage-schema.json:16-19` already enforces.
   Return `{}` **and log a warning**; a malformed id is a bug, not a silent
   miss.
2. Add the identical `"pattern": "^VULN-\\d+$"` to `result-schema.json:103`.
   The two schemas describing the same identifier must not disagree; the
   disagreement *is* the root cause.
3. Independently confine the path, because a pattern check alone is a
   single point of failure:
   ```
   path = (triage_dir / f"{vuln_id}.json").resolve()
   if not path.is_relative_to(triage_dir.resolve()):
       return {}
   ```
   This is what stops the absolute-path override (`Path(a) / "/abs"` discards
   `a` — a `pathlib` behavior that is easy to forget and worth defending
   against structurally).
4. Grep for the same `dir / f"{untrusted}.json"` shape elsewhere in
   `scripts/` and apply the same treatment; the schema-asymmetry root cause is
   likely to have produced siblings.

**Why this works**: (1) and (2) remove the input, (3) removes the primitive even
if a future caller bypasses (1). Together they close both traversal and
absolute-override, which are distinct mechanisms that a single `..`-stripping
sanitizer would not have covered.

---

### VULN-034 — `sweep-root-causes.py:341`

**Strategy**: Make anchoring failure a first-class, per-finding outcome, and
derive the run-level `sweep_incomplete` from *all* preconditions rather than
graph availability alone.

**Files to change**
- `vulnhunter-fix/scripts/sweep-root-causes.py:284-288` — the `sink` fallback chain
- `vulnhunter-fix/scripts/sweep-root-causes.py:315-334` — the row dict
- `vulnhunter-fix/scripts/sweep-root-causes.py:337-343` — the return payload
- `vulnhunter-fix/scripts/sweep-root-causes.py:198-207` — `_sweep_ok`
- `vulnhunter-fix/scripts/sweep-root-causes.py:353-354` — the `--triage-dir` argument

**Fix**
1. **Delete the never-matching placeholder** at `:287`. If neither the sidecar
   nor the result carries a `sink_symbol`, that is an error condition, not a
   value. Set `sink = None` and record `anchor_ok = False` on the row.
2. Add `"anchored": bool` and `"anchor_reason": str | None` to every row, so the
   artifact distinguishes "anchored, found no siblings" from "never anchored".
3. Change `:341` to
   `"sweep_incomplete": (not graph_ok) or any(not r["anchored"] for r in rows)`.
   `main()`'s non-zero exit at `:361` then fires for both causes with no further
   change.
4. Make `_sweep_ok` return an explicit `"unknown"` (not `"yes (n/a)"`) when the
   finding was never anchored, and make `delivery._derive_verdict` treat an
   unknown `sweep_ok` as **not** satisfying `yes_or_na` — so the verdict
   degrades to `NEEDS_REWORK` rather than resolving to `FULL`.
5. Make `--triage-dir` **required**. Its help text already says it is "required
   for reliable Pass-1 anchoring"; `default=None` contradicts that. If backward
   compatibility matters, keep it optional but emit a warning to stderr and set
   `sweep_incomplete`.

**Why this works**: this is the configuration-provable class — the vulnerability
is the absence of a control — so the fix is to add the missing signal and wire
the existing fail-closed machinery to it. The `graph_ok` precedent at `:265-267`
already establishes the intended pattern ("anchoring impossible ⇒ INCOMPLETE ⇒
fail closed"); the fix extends it to the second, equally fatal precondition.
Item 4 is what makes the fix *load-bearing* rather than cosmetic: without it the
degraded state is reported but still resolves to a green verdict.

---

### VULN-035 — `sweep-root-causes.py:278`

**Strategy**: Give an unmapped CWE a defined, safe destination, and derive the
`pattern` field from what actually ran.

**Files to change**
- `vulnhunter-fix/scripts/sweep-root-causes.py:278` — the routing lookup
- `vulnhunter-fix/scripts/sweep-root-causes.py:299-300` — the pattern-set lookup
- `vulnhunter-fix/scripts/sweep-root-causes.py:319-322` — the `pattern` / `captured_annotation` fields
- `vulnhunter-fix/scripts/sweep-root-causes.py:34-44` — `CWE_CLASS_ROUTING`

**Fix**
1. Remove the `None` outcome. Either:
   - `cwe_class = CWE_CLASS_ROUTING.get(cwe_int, "config")` — mirroring the
     fallback the same line already applies to unparseable CWEs; or (preferred)
   - route to a new `"unclassified"` class whose pattern set is the **union** of
     all classes, so an unmapped CWE gets a broader scan rather than none.
     Under-scanning is the failure mode being fixed; over-scanning is cheap.
2. Assert at module import (or in a unit test) that every value in
   `CWE_CLASS_ROUTING` is a key present in the parsed
   `references/sweep-patterns.md`, so the table and the pattern file cannot
   drift apart silently.
3. Emit `"cwe_class_mapped": bool` on the row, and derive
   `"pattern"` from what ran:
   `"graph+regex"` only when the graph anchored **and** `patterns` was
   non-empty; otherwise `"graph-only"` / `"regex-only"` / `"none"`.
   Today `:319` derives it from `fallback_only`, a graph-backend property that
   says nothing about the regex pass.
4. If an empty pattern set is ever reached, set the run's `sweep_incomplete`
   (shares the mechanism added for VULN-034) and log the class to stderr.

**Why this works**: it converts a silent no-op into either a broader scan or a
loud failure, and it removes the ability of a single unmapped integer to disable
half the algorithm. Item 2 closes the class permanently — the table can no
longer grow out of sync with the pattern file — which merely adding CWE-59 to
the table would not do (the next unmapped CWE would reopen it).

**Note**: this batch alone assigned CWE-59, CWE-93, CWE-116, CWE-863, CWE-1023
and CWE-732; only CWE-863 is in the 30-entry table. The gap is the common case,
not an edge case.

---

### VULN-036 — `parse_results.py:42`

**Strategy**: Replace the ambiguous `|`-join with an unambiguous encoding, and
hoist the derivation into one shared implementation so the three producers
cannot drift.

**Files to change**
- `vulnhunter-fix/scripts/parse_results.py:34-43` — `compute_vulnfix_key`
- `vulnhunter-fix/vulnhunter_fix/delivery.py:329-340` — `compute_idempotency_key`
- `vulnhunter-fix/scripts/issue_intake.py` — `compute_vulnfix_key`
- `vulnhunter-fix/references/idempotency-key-rule.md` — the documented formula
- `vulnhunter-fix/scripts/check-idempotency.py` — Gate 4

**Fix**
1. Replace the join with a length-prefixed or canonical-JSON encoding, e.g.
   ```
   raw = json.dumps([location, primary_cwe(cwe), root_cause],
                    separators=(",", ":"), ensure_ascii=True).encode()
   ```
   or hash each field's own digest:
   `sha256(b"".join(sha256(f.encode()).digest() for f in fields))`.
   Either makes the mapping injective: no rearrangement of pipes across field
   boundaries can produce a second pre-image.
2. **Move the function to one place.** Define it once in
   `vulnhunter_fix/delivery.py` (or a small shared module) and have
   `parse_results.py` and `issue_intake.py` import it. Three independent copies
   of a formula that *must* agree byte-for-byte is the structural reason this
   defect can be half-fixed.
3. Normalize `location` to a canonical repo-relative form before hashing, and
   normalize `root_cause` whitespace. `idempotency-key-rule.md` currently
   documents "passed through as-is; no normalization" as a *requirement*, which
   pushes the burden onto every caller — update the rule alongside the code.
4. Widen the key from 16 to at least 32 hex chars. Not the attack path here
   (the collisions are constructed, not brute-forced) but it removes the
   birthday bound as a separate concern while the format is being changed
   anyway.
5. This is a **format change**: existing `<!-- vulnfix-key: ... -->` markers stop
   matching. Ship a migration — accept both old and new markers for one release,
   or bump the marker name to `vulnfix-key2:` and have Gate 4 accept either —
   otherwise the first run after the fix re-delivers every previously handled
   finding. `check-idempotency.py` validates `[0-9a-f]{16}`, so widening the key
   requires updating it in the same change.

**Why this works**: injective encoding is the standard remedy for delimiter
collision and removes the primitive entirely rather than filtering the specific
characters (filtering `|` out of `location` would still leave `root_cause` free,
and would silently mangle legitimate paths). Item 2 is what makes it a
class-level fix: after it, there is one derivation to audit instead of three.

---

## 4. Summary of proposed edits (NOT applied)

| File | Lines | Findings |
|---|---|---|
| `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py` | 198, 266-283, 305-333 | VULN-028 |
| `vulnhunter-fix/vulnhunter_fix/delivery.py` | 174-199, 234-275, 329-340 | VULN-029, VULN-030, VULN-036 |
| `vulnhunter-fix/vulnhunter_fix/graph/build.py` | 63-96 | VULN-031 |
| `vulnhunter-fix/vulnhunter_fix/graph/config.py` | 51-53, 96-133 | VULN-031, VULN-032 |
| `vulnhunter-fix/vulnhunter_fix/graph/query.py` | 44 | VULN-031 |
| `vulnhunter-fix/scripts/sweep-root-causes.py` | 137-153, 198-207, 278, 299-300, 315-343, 353-354 | VULN-033, VULN-034, VULN-035 |
| `vulnhunter-fix/scripts/parse_results.py` | 34-43 | VULN-036 |
| `vulnhunter-fix/scripts/issue_intake.py` | `compute_vulnfix_key` | VULN-036 |
| `vulnhunter-fix/scripts/check-idempotency.py` | key-shape check | VULN-036 |
| `vulnhunter-fix/references/result-schema.json` | 103 | VULN-033 |
| `vulnhunter-fix/references/idempotency-key-rule.md` | derivation section | VULN-036 |

Highest-value items in this batch, in order: **VULN-031** (a repo-committed file
becomes the authoritative graph and redirects a filesystem read root),
**VULN-032** (files outside the repo are read and their derived content
published), then **VULN-029** (the verification gate can be made to adjudicate
nothing at all).
