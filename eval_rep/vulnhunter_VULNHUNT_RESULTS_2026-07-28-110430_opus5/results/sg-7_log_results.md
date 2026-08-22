# SG-7 — LOG class trace results

**Partition:** SG-7 (fix graph build + root-cause sweep)
**Class group:** LOG (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow)
**Mode:** read-only static analysis (Grep/Glob/Read). No project code executed. Two standalone `re` timing scripts were run in the scratchpad against regex literals copied out of the source, to satisfy the Gate 2b "empirically verify, do not rely on training knowledge" rule; no project module was imported.

**Path prefix for all locations below:** `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/`

---

## Disposition table

| # | Input | Disposition |
|---|---|---|
| 67 | `build_graph.py:108-114,145` `finding["location"/"id"/"files"]` | **SAFE** (all LOG-class sinks) + **CROSS-CLASS (INJ)** |
| 68 | `sweep-root-causes.py:82,116,127,150` `patterns` / `graph` / `finding` | **CANDIDATE** ×2 (VULN-705, VULN-706); pattern-pass ReDoS **SAFE** (empirically disproved) |
| 75 | `graph/build.py:51` `GRAPHIFY_PARALLEL` | **SAFE** |
| 78 | `graph/build.py:74`, `graph/config.py:118` target-repo file tree | **CANDIDATE** ×4 (VULN-701..704) |
| 79 | `graph/fallback.py:111-131` `symbol_name` → grep pattern | **SAFE** |

Every assigned input has a disposition. Absent-input analysis completed (produced VULN-706).

---

## Candidates

### [VULN-701] Attacker-plantable graph cache is loaded with no authenticity check (in-place mode)

- **Input**: #78 — target-repo file tree (AP-A controls repository contents)
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / cache poisoning
- **Severity**: **Medium**
- **Location**: `vulnhunter_fix/graph/build.py:85-96` (`_load_cache_if_valid`), consumed at `scripts/build_graph.py:127`; second consumer `scripts/sweep-root-causes.py:112-118` (`_load_graph`)
- **Gate 0 (intended behavior?)**: No. The content-hash cache is a *performance* feature (REQ-GRA-005). Accepting a graph document authored by the scanned repository is not the designed purpose — the graph is meant to be *derived from* that repo by the tool, not supplied by it.
- **Gate 1 (reachable?)**: `build_or_load` → `scripts/build_graph.py:127`, invoked in production by `prompts/plan.md:72`. `sweep-root-causes.py` reads the same file per `prompts/sweep.md:23-31` and `prompts/verify.md:509-517`. Production-reachable on both paths.
- **Gate 2a (attacker-controlled?)**: Yes, in **in-place mode**, where the work-dir is `<target-repo>/.vulnhunter-fix/` (`build_graph.py:110-111`; `prompts/verify.md:491` — "graph at `.vulnhunter-fix/cache/graph.json`"). The cache file therefore lives **inside the repository whose contents AP-A controls**, so it can simply be committed. The gate that would normally stop this — the content hash — is defeated because:
  - `_content_hash` (`build.py:63-82`) is a deterministic, fully public function of the repo's own source files, so the attacker computes it offline; and
  - `.json` is not in `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`), so `iter_source_files` never hashes the planted `graph.json` — no chicken-and-egg problem.
  Fork mode (`.work/<repo>/`) is outside the clone and is not affected.
- **Gate 2b (sanitization?)**: None. `_load_cache_if_valid` checks exactly two things — `content_hash` equality (`build.py:92`) and `schema_version == "1"` (`build.py:94`). There is no signature/HMAC, no `root_dir` check, and no JSON-schema validation of `graph.json` (unlike the sidecars, which `scripts/validate-triage.py` validates). `GraphDocument.from_dict` (`schema.py:103-130`) then does unguarded `nd["kind"]`, `nd["name"]`, `nd["file"]`, `e["kind"]` lookups; the surrounding `try` at `build.py:88-91` catches only `OSError`/`json.JSONDecodeError`, so a planted node object missing a key raises an uncaught `KeyError`.
- **Gate 3 (new capability?)**: Three concrete outcomes not in the AP-A baseline ("can publish repository content the operator chooses to scan"):
  1. **Silently defeats the root-cause sweep.** A planted document with `"nodes": {}, "edges": []` makes `GraphQuery.callers_of` (`query.py:161-170`) and `pass1_symbol` (`sweep-root-causes.py:180-195`) return `[]`, so `found == 0` and `_sweep_ok` (`sweep-root-causes.py:198-207`) emits `"yes (n/a)"` into verification-table column 8 — the sweep reports complete while never having run. Sibling defects in the attacker's repo are guaranteed not to be found or filed.
  2. **Injects arbitrary attacker-authored strings** as `node.name` / `node.file` into `blast_radius`/`callers_of`, which `build_graph.py:92-103,174` writes verbatim into `graph_context/VULN-N.json`, which downstream prompts inline into the PR body, the 9-column verification table, and the model prompt.
  3. **Uncaught `KeyError` crash** of `build_graph.py` (see Gate 2b), a DoS on the remediation pipeline.
  I could find no existing path by which repository content otherwise controls the tool's internal graph state.
- **Entry Point**: EP-11 `scripts/build_graph.py` (`prompts/plan.md:72`), and `scripts/sweep-root-causes.py --graph` (`prompts/sweep.md`, `prompts/verify.md`).
- **Data Flow**: attacker commits `.vulnhunter-fix/cache/graph.json` to target repo → `build_graph.py:118` `work_dir` → `:123-125` `graph_path` → `:127 build_or_load` → `build.py:330 _content_hash` (matches, precomputed) → `build.py:331 _load_cache_if_valid` → `build.py:89 json.loads` → `build.py:96 GraphDocument.from_dict` → returned as `doc` → `build_graph.py:164 GraphQuery(doc)` → `:169 _build_sidecar` → `:174 sidecar_path.write_text` → `graph_context/VULN-N.json` → prompts/PR body/model prompt; and independently → `sweep-root-causes.py:264 _load_graph` → `:296 pass1_symbol` → `:333 _sweep_ok`.
- **Root Cause**: The cache-validity check treats a content hash — which is an *integrity* check against accidental staleness, computable by anyone — as an *authenticity* check, and the cache is stored inside the untrusted repository in in-place mode.
- **Exploitability**: Practical. Requires only committing one file to the repo and running the deterministic hash function offline. No timing, no race.

---

### [VULN-702] Quadratic-backtracking ReDoS in the Java fallback function-declaration regex

- **Input**: #78 — target-repo file tree (AP-A)
- **Class**: CWE-1333 (Inefficient Regular Expression Complexity) / CWE-400
- **Severity**: **Low**
- **Location**: `vulnhunter_fix/graph/fallback.py:28` (pattern definition), applied at `vulnhunter_fix/graph/fallback.py:59` (`pat.match(line)` inside `build_fallback_graph`)
- **Gate 0 (intended behavior?)**: No — the grep fallback is meant to degrade gracefully (REQ-GRA-006), not to hang.
- **Gate 1 (reachable?)**: `build_fallback_graph` ← `build.py:323` `build_graph` ← `build.py:334` `build_or_load` ← `scripts/build_graph.py:127` ← `prompts/plan.md:72`. The fallback path fires whenever `graphify` import fails, `graphify.detect` raises, no code files are detected, *or* any of `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`/… is set (`build.py:106-113` + `config.py:24-30`) — the last of which is the normal operating condition for this tool. Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes. `line` comes from `path.read_text(...).splitlines()` at `fallback.py:55-58`, where `path` is any `.java` file under the scanned repo root (`config.py:77-93` `iter_source_files`).
- **Gate 2b (sanitization?)**: None. There is no file-size cap, no line-length cap, and no regex timeout on this path. (The 1 MB cap `MAX_SWEEP_FILE_BYTES` at `sweep-root-causes.py:215` guards a *different* code path and does not apply here.)
- **Gate 2b — empirical verification**: I copied the literal pattern `r"^\s*(?:public|private|protected|static)?\s*[\w<>,\s]+\s+(\w+)\s*\("` into a standalone script and matched it against `"public " + " "*n`. Timings: n=2,000 → 0.043 s; n=8,000 → 0.623 s; n=32,000 → **10.0 s**. Clean quadratic (4× input → 16× time). Extrapolating, a single 1,000,000-character line costs ≈ 10^4 s (~2.8 h); a 10 MB file of spaces is an unbounded hang. The ambiguity is the overlap between `[\w<>,\s]+` and the following `\s+`/`\w+`, with the leading alternation group optional so the pattern anchors on any line.
- **Gate 2b — negative controls (recorded so they are not re-investigated)**: `_ENCLOSING_FN_RE` (`fallback.py:87-90`) and the `python`/`go`/`typescript`/`javascript` entries of `CALL_PATTERN_LANG` measured **linear** on the same harness (32,000 chars → ≤ 0.004 s) — their quantifiers are separated by literal keywords or disjoint character classes. Not ReDoS.
- **Gate 3 (new capability?)**: The attacker hangs the operator's remediation run indefinitely with a single crafted `.java` file, with no observable error. The AP-A baseline is "can publish repository content"; it does not include causing the tool to consume the operator's machine indefinitely. Not achievable via any other path I found in this partition — every other whole-tree regex is either linear (above) or byte-capped (`sweep-root-causes.py:244`).
- **Entry Point**: EP-11 `scripts/build_graph.py`
- **Data Flow**: attacker `.java` file → `config.py:118 root.rglob("*")` → `config.py:91-93 iter_source_files` → `fallback.py:45` → `fallback.py:55 read_text` → `fallback.py:58 splitlines` → `fallback.py:59 pat.match(line)` (java pattern, `fallback.py:28`)
- **Root Cause**: An ambiguous, unanchored character-class quantifier (`[\w<>,\s]+` adjacent to `\s+` and `\w+`) applied to unbounded attacker-controlled lines with no size cap or timeout.
- **Exploitability**: Trivial to trigger, but the impact is a local-CLI hang, so severity stays Low.

---

### [VULN-703] Unbounded whole-file reads in the content-hash and fallback walkers (no size cap)

- **Input**: #78 — target-repo file tree (AP-A)
- **Class**: CWE-400 (Uncontrolled Resource Consumption — unbounded allocation)
- **Severity**: **Low**
- **Location**: `vulnhunter_fix/graph/build.py:78` (`p.read_bytes()`) and `vulnhunter_fix/graph/fallback.py:55` (`path.read_text(...)`); shared root cause `vulnhunter_fix/graph/config.py:77-93` / `:96-133` (walker yields files with no size filter)
- **Gate 0 (intended behavior?)**: No. Hashing and grepping sources is intended; loading an arbitrarily large single file wholly into memory is not.
- **Gate 1 (reachable?)**: `_content_hash` is called at `build.py:319` and `build.py:330`, both on the `scripts/build_graph.py:127` production path. `build_fallback_graph` reachability as in VULN-702.
- **Gate 2a (attacker-controlled?)**: Yes — file sizes and count are entirely AP-A's choice.
- **Gate 2b (sanitization?)**: None. `iter_source_files`/`safe_walk_files` guard only `is_file()` and excluded directory parts (`config.py:122-133`); they never `stat()` for size. `read_bytes()` allocates the whole file; `read_text()` allocates 1–4× that as a `str`. The `except OSError` at `build.py:80` does not catch `MemoryError`.
- **Gate 2b — amplification**: `build_or_load` computes `_content_hash` at `build.py:330` and then calls `build_graph`, which computes it **again** at `build.py:319`. Every cache miss therefore re-reads the entire repository twice.
- **Gate 3 (new capability?)**: A single `huge.py` in the scanned repo drives the tool into swap/OOM (uncaught `MemoryError`, since only `OSError` is handled). The attacker terminates the operator's remediation run. Not in the AP-A baseline.
- **Entry Point**: EP-11 `scripts/build_graph.py`
- **Data Flow**: attacker file → `config.py:118 rglob` → `config.py:91-93` → `build.py:74 sorted(iter_source_files(root))` → `build.py:78 p.read_bytes()`; parallel path → `fallback.py:45` → `fallback.py:55 read_text`
- **Root Cause**: The shared file walker has no per-file size cap, and both consumers read whole files into memory. The equivalent sweep path *does* cap at 1 MB (`sweep-root-causes.py:215,244`), so the guard exists in the codebase but was not applied here.
- **Exploitability**: Trivial, low impact (local DoS).

---

### [VULN-704] `_enclosing_symbol` re-reads the whole file once per grep hit — quadratic I/O amplification

- **Input**: #78 — target-repo file tree (AP-A); reached via #67/#79 symbol name
- **Class**: CWE-400 (Uncontrolled Resource Consumption)
- **Severity**: **Low**
- **Location**: `vulnhunter_fix/graph/fallback.py:148` (call) → `vulnhunter_fix/graph/fallback.py:99-108` (`_enclosing_symbol`, full `read_text` + `splitlines` per invocation)
- **Gate 0 (intended behavior?)**: No — this is an implementation inefficiency, not a feature.
- **Gate 1 (reachable?)**: `grep_callers_of` ← `query.py:159 GraphQuery.callers_of` (grep backend) ← `build_graph.py:77`; also ← `sweep-root-causes.py:173-177 pass1_symbol`. Both production.
- **Gate 2a (attacker-controlled?)**: Yes. The number of grep hits is the number of `<symbol>(` occurrences the attacker plants in the repo, and the file size is also attacker-chosen.
- **Gate 2b (sanitization?)**: None. `grep_callers_of` bounds only the `grep` subprocess itself (`timeout=30`, `fallback.py:131`); the Python post-processing loop at `fallback.py:135-151` is unbounded — no hit cap, no file-content cache, no size cap. `grep -rIin` can legitimately return hundreds of thousands of lines within 30 s.
- **Gate 3 (new capability?)**: A file containing N occurrences of the target symbol causes N full re-reads of that file: N=100,000 in a 1 MB file ≈ 100 GB of read+decode+split work per `callers_of` call, and `pass1_symbol` invokes it once per VERIFIED finding. Operator's run hangs. Not in the AP-A baseline.
- **Entry Point**: EP-11 `scripts/build_graph.py`; also `scripts/sweep-root-causes.py`
- **Data Flow**: attacker repo file with many `sym(` occurrences → `fallback.py:127-131 grep` → `fallback.py:135` loop → `fallback.py:148 _enclosing_symbol(abs_path, line_no)` → `fallback.py:100 read_text` + `:103 splitlines` (repeated per hit)
- **Root Cause**: No memoization of file contents across hits in the same file, and no cap on the number of grep hits processed.
- **Exploitability**: Trivial, low impact (local DoS).

---

### [VULN-705] `pass2_pattern` re-walks and re-scans the entire repository once per finding

- **Input**: #68 — `finding` records + repo tree
- **Class**: CWE-400 (Uncontrolled Resource Consumption)
- **Severity**: **Low**
- **Location**: `scripts/sweep-root-causes.py:300` (call inside the per-finding loop) → `scripts/sweep-root-causes.py:218-259`
- **Gate 0 (intended behavior?)**: No. The module's own comment at `:210-214` acknowledges the per-finding re-read as a defect and fixes only half of it (per-file byte cap), leaving the per-finding repetition.
- **Gate 1 (reachable?)**: `sweep()` ← `main()` ← `prompts/sweep.md:23`, `prompts/verify.md:509`. Production.
- **Gate 2a (attacker-controlled?)**: Partly. AP-A controls the file count and per-file content (each up to the 1 MB cap); the finding count is model/scan-derived (**M**).
- **Gate 2b (sanitization?)**: Partial — `MAX_SWEEP_FILE_BYTES = 1_000_000` (`:215`, enforced at `:244`) caps a *single* file, and `sweep_excluded_dirs` (`:230`) skips vendored trees. There is **no** cap on total file count, total bytes, or the number of `pass2_pattern` invocations, and no result reuse between findings (`patterns_by_class` is stable per CWE class, so the same regex set is re-run over the same tree repeatedly).
- **Gate 3 (new capability?)**: Total work is O(findings × files × 1 MB × patterns). 20,000 files at 999 KB each × 20 findings × 6 patterns ≈ 2.4 PB of regex scanning — an indefinite hang of the delivery phase. The AP-A baseline does not include this.
- **Entry Point**: `scripts/sweep-root-causes.py` (Phase 3c)
- **Data Flow**: attacker repo tree → `sweep-root-causes.py:263 repo_root` → `:276` per-finding loop → `:300 pass2_pattern(repo_root, ...)` → `:231 safe_walk_files` → `:249 read_text` → `:254 re.finditer`
- **Root Cause**: The whole-tree scan is inside the per-finding loop instead of being computed once per CWE class and reused.
- **Exploitability**: Trivial, low impact (local DoS). Note the *patterns themselves* were empirically cleared of ReDoS — see the SAFE section.

---

### [VULN-706] Missing triage sidecar silently disables Pass-1 anchoring while the sweep reports success (fail-open)

- **Input**: #68 — `--triage-dir` / triage sidecar (**absent-input analysis**)
- **Class**: CWE-754 (Improper Check for Unusual or Exceptional Conditions) — missing error check on a security-critical path
- **Severity**: **Low**
- **Location**: `scripts/sweep-root-causes.py:283-288` (silent placeholder fallback) and `scripts/sweep-root-causes.py:198-207` (`_sweep_ok` reports `yes (n/a)`)
- **Gate 0 (intended behavior?)**: Gate 0 does not apply — this is a security check (sibling-defect sweep) being conditionally skipped. The module docstring at `:16-22` explicitly states "pass-1 anchoring is only correct when the sidecar exists," yet no code enforces it. The adjacent `graph` input **does** fail closed (`:266-268`, `:361-368`, exit 3), which establishes the intended posture and shows this branch is an oversight, not a design decision.
- **Gate 1 (reachable?)**: `sweep()` ← `main()` ← `prompts/sweep.md:23`, `prompts/verify.md:509`. `--triage-dir` is declared `default=None` (`:353`) — optional at the CLI level. Production-reachable.
- **Gate 2a (attacker-controlled?)**: **Weak** — recorded honestly. The condition fires when (a) `--triage-dir` is omitted, (b) the sidecar file is absent, or (c) `finding["vuln_id"]` does not match the sidecar filename that `build_graph.py:173` wrote (which uppercases via `VULN_ID_RE`/`.upper()` at `build_graph.py:66-70`, so any case or spelling drift in a worker's `vuln_id` misses). None of these is directly AP-A-controlled; (c) is reachable via **M** (model-authored `vuln_id` spelling in the result JSON). This finding is retained under the absent-input rule ("CVB findings are immune to DESIGN-INTENT and Gate 0 dismissal") but I am not claiming strong attacker control.
- **Gate 2b (sanitization?)**: None. `_load_triage_sidecar` returns `{}` on every failure mode (`:144-153`); `sink` then falls through to `f"{file_path}:{cwe}"` (`:287`), and `pass1_symbol` greps for e.g. `\bCWE\-89\s*\(` — a pattern that by construction never matches source code. Nothing records that the anchor was a placeholder.
- **Gate 3 (new capability?)**: The run emits `sweep_incomplete: false`, `found: 0`, and `sweep_ok: "yes (n/a)"` (`:333`, `:341`) into verification-table column 8, asserting "sweep complete" for a sweep whose graph-anchored pass could not have matched anything. Sibling defects are then neither amended (Path A) nor filed as follow-up issues (Path B), and a `VERIFIED_FULL` tier that should have been downgraded to `MITIGATION` (REQ-SWP-006, `:330-331`) is not downgraded. The outcome — a false "complete" attestation in a delivered PR — is not obtainable by any other path I found.
- **Entry Point**: `scripts/sweep-root-causes.py` (Phase 3c)
- **Data Flow**: `--triage-dir` omitted/miss → `:283 _load_triage_sidecar` returns `{}` → `:284-288 sink` = never-matching placeholder → `:296 pass1_symbol` returns `[]` → `:302 found = 0 + len(pass2_hits)` → `:333 _sweep_ok(0, 0)` = `"yes (n/a)"` → `:341 sweep_incomplete: false` → exit 0 → `render_verification_table` column 8
- **Root Cause**: A missing optional input degrades a completeness check to a silent no-op instead of failing closed, unlike the sibling `--graph` input in the same function.
- **Exploitability**: Not attacker-driven in the usual sense; it is a fail-open condition that makes the tool's own completeness attestation unreliable.

---

## SAFE dispositions (LOG-class sinks only)

**#67 — `finding["id"]` → sidecar filename** (`build_graph.py:66-70,173`): SAFE. `VULN_ID_RE = re.compile(r"VULN-\d+", re.IGNORECASE)` and the code takes `m.group(0).upper()`, discarding everything else in the string; a finding with no match raises `ValueError` and is skipped (`:69`, `:170-172`). The written filename is therefore always `VULN-<digits>.json` — no separator, traversal, or collision vector survives. (Traversal would be NAV class in any case; recorded here because the recon lead asked for it.)

**#67 — `finding["location"]` → `GraphQuery.callers_of` / `blast_radius`**: SAFE for LOG sinks. `_match_symbol` (`query.py:241-268`), `_resolve_file_key` (`query.py:77-91`) and `blast_radius` (`query.py:93-111`) operate purely on in-memory dicts with a `max_depth=3` bound and a `seen` set — no unbounded recursion, no file/exec sink. See VULN-701 for the case where the graph *document* itself is attacker-supplied.

**#68 — `--patterns` regex set → `re.finditer` over the repo tree** (`sweep-root-causes.py:252-258`): SAFE. The recon lead flagged possible ReDoS. I extracted all 18 patterns from `references/sweep-patterns.md` and timed the six with plausible ambiguity (`authz` route/`is_admin`, `execute\([\"\'].*?\%s`, `subprocess\.\w+\([^)]*shell\s*=\s*True`, `while\s+True\s*:.*?read\(`, the logger/secret pattern, the IAM `Resource` pattern) against adversarial inputs at n = 4,000 / 16,000 / 64,000: every one returned in < 0.001 s with no superlinear growth. The `@app\.route` pattern's `(?:...)*` group is non-nullable (each iteration must consume a literal `@` and a `\n`), so it is not a nested quantifier. Additionally the source of the patterns is `references/sweep-patterns.md` under the operator-installed `$SKILL_DIR` (AP-C), not the untrusted repo, and `re.error` is caught at `:257`. The per-finding re-scan *volume* is a separate finding — VULN-705.

**#75 — `GRAPHIFY_PARALLEL`** (`build.py:35-56`): SAFE. The value is `.strip().lower()`-matched against two fixed allow-lists and the function returns a plain `bool` (`:52-56`). No worker count, pool size, timeout, or numeric quantity is derived from it, so no unbounded value can be supplied; it only selects between graphify's own sequential and default-parallel modes. Not a resource-exhaustion lever.

**#79 — `symbol_name` → grep pattern** (`fallback.py:111-131`): SAFE. All three sub-checks from the recon lead verified:
  (a) `re.escape` is applied on the single construction site (`fallback.py:119`); there is no other path that builds this pattern.
  (b) The pattern is passed as a distinct element of an argv **list** to `subprocess.run` with no `shell=True` (`fallback.py:127-131`) — no shell interpretation.
  (c) The argument-injection (CWE-88) concern does not apply: the pattern is `rf"\b{re.escape(symbol_name)}\s*\("`, so it **always begins with the literal `\b`** and can never present as an option to grep, regardless of `symbol_name`. Independently, Python's `re.escape` escapes `-`.
  The search **root** is `root.resolve()` (`fallback.py:118`), which is always absolute and therefore also cannot begin with `-` even if `--repo-root` were given an option-like value. The `--include=` list is hardcoded. Resource-exhaustion aspects of the *post-processing* of grep output are VULN-704.

**Cache isolation / cache-key checks (LOG class, proactive)**: the `_content_hash` key (`build.py:74-79`) concatenates `relpath + b"\0" + contents + b"\0"` over a `sorted()` file list. NUL is not legal in POSIX filenames, so the delimiter is unforgeable and the "`ab`+`cd` == `abc`+`d`" collision class does not apply. Cache scoping is also sound: `graph.json` is per-work-dir and additionally hash-gated, so two different repos cannot serve each other's graph. No credential, authorization decision, or session state is cached anywhere in this partition, so the cache-key-completeness and revocation-window checks are not applicable. The only cache defect found is the *authenticity* gap, VULN-701.

**Race conditions (LOG class, proactive)**: `_save_cache` (`build.py:99-101`) writes `graph.json` non-atomically, and `build_or_load` hashes the tree before building (check-then-act, `build.py:330` vs `:319-323`). Both were evaluated and **eliminated at Gate 3**: a torn concurrent read fails `json.loads` and is caught at `build.py:90`, returning `None` → clean rebuild (fail-closed); and the document is persisted with the hash computed by `build_graph` itself (`build.py:319`), which is re-derived on the next run, so a mid-scan tree change causes at worst a rebuild, not a stale-but-accepted cache. No read-modify-write counter, no fire-and-forget async, no TOCTOU across an API boundary exists in this partition. Sidecar writes (`build_graph.py:173-174`) are last-writer-wins over distinct per-VULN filenames.

**Crypto / integer overflow / prototype pollution (LOG class, proactive)**: no cipher, KDF, RNG, TLS-verification setting, or credential/policy-generation artifact exists anywhere in the SG-7 file scope. SHA-256 (`build.py:73`) is used solely as a cache key, not as a security primitive. `check_backend_isolation` (`config.py:64-70`) logs only env-var *names*, never values (`build.py:108-112`) — no CWE-532. No arithmetic on user-controlled values feeds an allocation size, index, or loop bound (`_parse_source_location`, `build.py:201-211`, is fully `try`-guarded and returns 0 on failure; `cluster_score.py:70-78` uses `int(count)` in a sum with no allocation consequence). The codebase is Python — prototype pollution is not applicable.

**`scripts/cluster_score.py`**: no LOG-class sink. Reviewed in full; `annotate_clusters_json:140` (`next(r for r in raw if r.get("name") == c.name)`) mis-associates metadata when two clusters share a name, but this is a correctness nit with no security consequence and no unbounded resource use.

**`scripts/_skill_bootstrap.py`**: no LOG-class sink. The `os.execv` at `:57` is guarded by `os.path.isfile(_VENV_PY)`, a `realpath` interpreter comparison, and the `VULNFIX_SKILL_REEXEC` env sentinel (`:49-53`), so it cannot loop. `_SKILL_ROOT` is derived from `__file__`, not from any assigned input — control of it requires filesystem write access to the installed skill tree, which is already outside the trust boundary per `_common.md`.

---

## CROSS-CLASS referrals

**CROSS-CLASS (input #78 / #67, `scripts/build_graph.py:174`, suspected class: INJ)** — Symbol names and file paths harvested from the untrusted target repository (`fallback.py:62-72` node names; `fallback.py:150` `file:symbol` strings; `query.py:169` caller strings) are written verbatim into `graph_context/VULN-N.json` (`build_graph.py:92-103,174`) with no escaping, length limit, or content filtering. Those sidecars are read back by `prompts/verify.md` / `prompts/sweep.md` and inlined into the model's prompt, the 9-column verification table, and the delivered PR body. A repository-content attacker (AP-A) can therefore place instruction-shaped text into a model prompt and into GitHub content posted under the operator's identity. `prompts/sweep.md:7` carries a prose-only prompt-injection warning; there is no code-level control. Referred to the INJ trace agent for the prompt-injection / content-injection evaluation.

**CROSS-CLASS (input #78, `vulnhunter_fix/graph/config.py:118`, suspected class: NAV)** — `root.rglob("*")` in `safe_walk_files` applies no symlink check before yielding files, and the consumers at `build.py:78` (`read_bytes`) and `fallback.py:55` (`read_text`) read whatever it yields. `pathlib`'s recursive selector does not *descend* into symlinked directories, but a symlinked **file** with a matching suffix (e.g. `notes.py -> /Users/<op>/.ssh/id_rsa`) is yielded and read. In `build_fallback_graph` the contents are filtered to function-declaration matches before landing in `graph.json`, so disclosure is narrow, but the read itself crosses the repo boundary. Referred to the NAV trace agent for the path-confinement evaluation.
