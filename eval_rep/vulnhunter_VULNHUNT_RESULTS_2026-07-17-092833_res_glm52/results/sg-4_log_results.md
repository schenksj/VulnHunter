# SG-4 Trace Results — LOG (Logic/Crypto) class group

**Agent**: partition SG-4 (vulnhunter-fix)
**Class group**: LOG — race conditions, cache isolation, credential scope,
resource exhaustion, prototype pollution, crypto issues, integer overflow
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`

## Scope note

This partition is a set of operator-driven CLI gate scripts and graph tooling
(`vulnhunter-fix/`). Per the Phase 1 trust model, app-layer auth = NONE,
there is no multi-tenant service, no authentication/authorization state to
cache, no IAM-policy/OAuth-scope generation, no rate limiting, and no
concurrent shared mutable state. Consequently most LOG classes have no
applicable sink here:

- **Prototype pollution**: N/A — Python, not JS.
- **Integer overflow**: N/A — CPython arbitrary-precision ints; no C/unsafe.
- **Race conditions**: No concurrent request model; `build_or_load` cache
  check-then-act has no security invariant (a race only rebuilds an
  equivalent content-addressed graph). `subprocess.run` calls are blocking
  with timeouts. No fire-and-forget async.
- **Cache isolation**: No authz-decision cache exists; the graph cache is
  content-hash keyed (not authorization).
- **Credential scope**: No credential/IAM-policy/token generation.

The only LOG sinks reachable by any assigned input are **resource
exhaustion (CWE-400)**: `json.loads` on attacker-controlled JSON, `re.*`
matching, and unbounded file reads during graph build. Each is evaluated
below.

---

## Dispositions

### #29 — PR body cell text → `file`,`line`
**validate-verification.py:95 (`_extract_citations`) → :100,105 (`_check_citation_exists`)**
- **Disposition**: CROSS-CLASS (input #29, sink `validate-verification.py:100`, suspected class: NAV/CWE-22)
- **LOG assessment**: The `file`/`line` from the PR-body cell reach
  `worktree / file` (path traversal, NAV) and a line-count existence oracle.
  The line-counting sink `sum(1 for _ in fh)` (:105) is a **streaming
  generator** — O(file) time, O(1) memory, no unbounded allocation. No LOG
  sink (no ReDoS, no crypto, no race). The exploitable issue is path
  traversal / information oracle → NAV class (Phase 1 lead C-3).

### #30 — PR body `Closes #N` → `body`
**validate_pr_body.py:107 (`read_text`) → :52 (`_CLOSE_KEYWORD_RE.finditer`)**
- **Disposition**: NO-MATCH (input #30)
- **LOG assessment**: `body` reaches `read_text()` (bounded by GitHub PR
  body size) and a single linear regex
  `r"\b(?:closes|fixes|resolves)\b[ \t]+#(\d+)"` — no nested quantifiers,
  no catastrophic backtracking. No crypto, race, resource, or integer sink.

### #31 — issue body markers → `results_dir`
**issue_intake.py:82 (`extract_markers`) → :153 (`enforce_homogeneity`); compute_vulnfix_key:193**
- **Disposition**: CROSS-CLASS (input #31, sink `issue_intake.py:82`+downstream path join, suspected class: NAV/CWE-22)
- **LOG assessment**: `results_dir` is captured by `([^\s<>]+)` and used
  *here* only for homogeneity string comparison. Its downstream path-join
  use is a NAV (CWE-22) concern (Phase 1 lead C-4).
  `compute_vulnfix_key` (:193) uses `hashlib.sha256(...)` as an
  **idempotency marker** (16-hex prefix), NOT a security boundary or
  credential — not a crypto sink. No LOG sink.

### #32 — findings.json / result.json / triage sidecar
**build_graph.py:145; run-gates.py:224; sweep-root-causes.py:127,150**
Fields: `location`, `sink`, `files_modified`, `vuln_id`

- **Disposition (LOG)**: SAFE (input #32, resource-exhaustion via `json.loads` — eliminated)
- **CROSS-CLASS** (input #32, sink `run-gates.py:88`, suspected class: INJ/CWE-88):
  `result.files_modified` spread into `check-scope.py` argv; leading `-`
  re-parsed as flag (Phase 1 lead C-8).
- **CROSS-CLASS** (input #32, sink `sweep-root-causes.py:146` & `build_graph.py:173`,
  suspected class: NAV/CWE-22): `vuln_id` joined to sidecar path
  `triage_dir / f"{vuln_id}.json"` / `sidecar_dir / f"{sidecar['vuln_id']}.json"`.
- **LOG assessment of json.loads**: `json.loads` is invoked on
  attacker-controlled (external-report) JSON at build_graph.py:145,
  run-gates.py:224, sweep-root-causes.py:127/150. CPython's `json` module
  is **not vulnerable to billion-laughs** (no XML entity expansion). Deep
  nesting is bounded by the C scanner's stack / `RecursionError`
  (pure-Python path) — a crash of the local gate script at worst, not a
  memory-exhaustion primitive, and the JSON is a small structured
  artifact. Not a CWE-400 candidate. `location`/`sink` flowing into
  `grep_callers_of` (fallback.py:119) is `re.escape`'d before regex
  embedding (`\b<escaped>\s*\(`) — linear, no ReDoS.

### #33 — fix diff → regex matching
**crypto-trust-chain-checkers.py:91; compute-completeness-tier.py:59; check-scope.py:57**
- **Disposition**: SAFE (input #33, ReDoS — eliminated)
- **CROSS-CLASS** (input #33, sink `check-scope.py:57`, suspected class: INJ/NAV/CWE-88+22):
  `check-scope` runs `git diff --name-only {base_ref}...{branch}`; the
  refspec/files flow is the C-10 argument/path concern.
- **LOG assessment**: The diff is the **haystack** for hardcoded regex
  matching only (never compiled from attacker input). Every pattern in
  `crypto-trust-chain-checkers.py` (ROTATION_PATTERNS, TRANSPORT_APPROVED/
  DENIED, `re.escape`'d term matching) and `compute-completeness-tier.py`
  is **linear** — no nested quantifiers, no overlapping alternation → no
  catastrophic backtracking regardless of haystack content. No crypto
  operation is **performed** — the script *detects* weak-crypto markers
  (`verify=False`, MD5, etc.) in the diff; it does not create ciphers,
  hash secrets, or disable TLS. No LOG sink.

### #34 — `--patterns` regex file
**sweep-root-causes.py:82 (`_load_patterns`) → :254 (`re.finditer(pat, text)`)**
- **Disposition**: SAFE (input #34, ReDoS — eliminated at Gate 2a)
- **Gate 2a (attacker-controlled?)**: The regex strings come from the
  `--patterns` file, trust = **local**. The operator controls the patterns
  file path and content; an external attacker does NOT. ReDoS requires an
  attacker-controlled *pattern* (or a hardcoded-vulnerable pattern +
  adversarial haystack). The pattern source is local-trust → not
  attacker-controlled → eliminated.
- **Verification of shipped patterns**: `references/sweep-patterns.md`
  patterns audited — all linear (e.g. `execute\(["'].*?%s`,
  `@app\.route\([^)]*\)[^\n]*\n(?:...)*`, `pickle\.loads\(`). No nested
  quantifiers on overlapping character classes. The per-file
  `MAX_SWEEP_FILE_BYTES = 1_000_000` cap and `re.error` swallow provide
  additional bounding. No ReDoS.

### #35 — graph cache `graph.json` → `GraphDocument`
**build.py:89 (`_load_cache_if_valid`); query.py:35 (`load_graph`)**
- **Disposition**: NO-MATCH (input #35)
- **LOG assessment**: `graph.json` is **internal**-trust (written by
  `build.py` from repo AST/grep; content-hash validated on reload).
  `GraphQuery` performs bounded BFS — `blast_radius` (max_depth=3, `seen`
  set), `reachable_from` (`seen` set, terminates), `god_nodes` (Counter,
  hardcoded top_n). No unbounded allocation, no non-termination, no
  crypto/race/integer sink.

### #36 — shell `REPO_URL` positional
**clone_repo.sh:8; check_repo_access.sh:8**
- **Disposition**: CROSS-CLASS (input #36, sink `clone_repo.sh:44,96,108`, suspected class: INJ/CWE-88)
- **LOG assessment**: `REPO_URL` flows (via sed-derived `OWNER_REPO`) into
  `gh repo fork` / `git clone` argv — shell argument injection (INJ).
  No crypto/race/resource/integer sink.

### #37 — shell `--fork-org` / `--fork-prefix`
**clone_repo.sh:20-21 → :40,44 (`$FORK_TARGET` unquoted)**
- **Disposition**: CROSS-CLASS (input #37, sink `clone_repo.sh:40,44`, suspected class: INJ/CWE-88)
- **LOG assessment**: `FORK_ORG`/`FORK_PREFIX` are local-trust and reach
  an unquoted `$FORK_TARGET` on `gh repo fork` (Phase 1 lead C-9, INJ).
  No LOG sink.

### #38 — shell `KEY` / `SLUG` / `BASE_BRANCH`
**setup_worktree.sh:26-28**
- **Disposition**: CROSS-CLASS (input #38, sink `setup_worktree.sh:107,109` & downstream git, suspected class: INJ/NAV/CWE-88+22)
- **LOG assessment**: `KEY` is regex-validated `^[0-9a-f]{16}$`; `SLUG`
  sanitized via tr/sed to `[a-z0-9-]`; `BASE_BRANCH` flows into
  `git fetch`/`git worktree add` refspec (Phase 1 lead C-10, INJ/NAV).
  `KEY` is a vulnfix idempotency marker (SHA-256 prefix), **not a secret**
  and not used in a crypto operation. No LOG sink.

### #40 — repo tree walked by graph build
**config.py:118 (`root.rglob`) → build.py:73-82 (`_content_hash`); fallback.py:45-55; sweep-root-causes.py:231-254**
- **Disposition**: DESIGN-INTENT (input #40, resource exhaustion — graph build reads the repo by design)
- **LOG assessment**:
  - **File reads** (`build.py:78 h.update(p.read_bytes())`,
    `fallback.py:55 path.read_text()`): these read whole source files
    without a per-file byte cap (unlike sweep's `MAX_SWEEP_FILE_BYTES`).
    However, building a graph **requires** reading the repo's source files
    — this is the application's core designed purpose. Per Gate 0: removing
    the repo-tree input removes the graphing feature entirely. The repo
    author (an external party submitting a fix PR) controlling file sizes
    is inherent to the operator choosing to analyze that repo; practical
    impact is bounded by git's own object/file-size limits (~100 MB) and
    the tool runs in the operator's local environment. The missing cap is
    a **robustness gap**, not a vulnerability — DESIGN-INTENT.
  - **ReDoS** (`sweep-root-causes.py:254 re.finditer(pat, text)`): `text`
    is attacker-influenced (external-repo), but `pat` is local-trust
    (input #34) and the shipped patterns are verified linear (no
    catastrophic backtracking) → no ReDoS.
  - **`safe_walk_files`** (:118) is a generator (`rglob`), not a
    materialized list; `sorted(iter_source_files(...))` in `_content_hash`
    materializes the file list — bounded by repo size, inherent to the
    feature.
  - No crypto/race/integer sink.

---

## Absent-input (CVB) analysis

Checked every input that gates a security-critical code block:
- `run-gates.py --result`: loaded `strict=True` (:267) — **fails closed**
  on missing/corrupt result (no silent default to FULL/VERIFIED).
- `sweep-root-causes.py --graph`: missing/unparseable graph →
  `sweep_incomplete=True`, exit 3 (:361) — **fails closed**.
- `sweep-root-causes.py --patterns` / `--results-dir` / `--repo-root`:
  argparse `required=True` — **fails closed**.
- `validate-verification.py --sidecars-dir`: when absent, sidecar is None
  and `_check_column7` **fails closed** on any `yes` column-7 cell (:279,
  the peer-review #3 fix) — not a bypass.
- `setup_worktree.sh KEY`: `^[0-9a-f]{16}$` regex guard — **fails closed**.

No Conditional Validation Bypass in LOG scope. The fail-open concerns in
this partition (argument injection, path traversal) belong to the
INJ/NAV class groups, not LOG.

---

## Summary table

| # | Disposition | LOG sink | Note |
|---|---|---|---|
| 29 | CROSS-CLASS (NAV/CWE-22) | none | path traversal + line oracle; streaming line-count, no unbounded alloc |
| 30 | NO-MATCH | none | linear regex on bounded PR body |
| 31 | CROSS-CLASS (NAV/CWE-22) | none | results_dir path join downstream; sha256 is idempotency marker not crypto |
| 32 | SAFE (LOG) + CROSS-CLASS (INJ/NAV) | json.loads (safe) | Python json not billion-laughs-vulnerable; files_modified→argv (INJ); vuln_id→path (NAV) |
| 33 | SAFE (LOG) + CROSS-CLASS (INJ/NAV) | regex match (safe) | diff is haystack only; hardcoded linear patterns; no crypto performed |
| 34 | SAFE | re.finditer (safe) | patterns local-trust (Gate 2a); shipped patterns verified linear |
| 35 | NO-MATCH | none | internal graph; bounded BFS |
| 36 | CROSS-CLASS (INJ/CWE-88) | none | git clone / gh fork argv |
| 37 | CROSS-CLASS (INJ/CWE-88) | none | unquoted $FORK_TARGET |
| 38 | CROSS-CLASS (INJ/NAV) | none | validated KEY/slug; refspec to git |
| 40 | DESIGN-INTENT | file reads / regex | graphing reads repo by design; patterns linear; no LOG vuln |

**LOG-class candidates found: 0.** All LOG-reachable sinks are eliminated:
resource-exhaustion paths are either design-intent (graph build reading the
repo), local-trust patterns (no ReDoS), or safe parsers (CPython json). No
crypto, race, cache-isolation, credential-scope, prototype-pollution, or
integer-overflow sinks exist in this partition.
