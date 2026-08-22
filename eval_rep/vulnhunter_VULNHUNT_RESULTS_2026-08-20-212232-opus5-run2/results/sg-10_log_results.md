# SG-10 — LOG class trace results (fix graph & sweep)

Scope: `vulnhunter-fix/scripts/build_graph.py`, `scripts/sweep-root-causes.py`,
`vulnhunter_fix/graph/{build,config,fallback,query,schema}.py`.
Mode: READ-ONLY static analysis. Class group: race/cache-isolation/credential-scope/
resource-exhaustion/prototype-pollution/crypto/integer-overflow.

## Disposition table

| Input | Disposition | Note |
|---|---|---|
| F-35 `--repo-root` / `--work-dir` (build_graph.py:108-114) | CANDIDATE | VULN-L01 (cache poisoning), VULN-L05 (worktree self-scan) |
| F-36 findings JSON payload (build_graph.py:145-159) | SAFE | shape-validated to list/`{findings:[…]}`/single-obj; no size-bounded sink in LOG scope. CROSS-CLASS note below. |
| F-37 finding `location`/`sink`/`files[0]` → `sink_symbol` (build_graph.py:54-70) | SAFE (LOG) | reaches `grep_callers_of` (fallback.py:118) `re.escape`'d, argv list, pattern always starts `\b` so never option-parsed; 30 s timeout. |
| F-38 finding `id` (build_graph.py:67-70) | SAFE | narrowed by `VULN-\d+` regex + `.upper()` before use as filename. |
| F-52 sweep CLI flags (sweep-root-causes.py:348-353) | SAFE | operator-supplied paths, per threat model. |
| F-53 result JSON `cwe`/`vuln_id`/`sink_symbol`/`callers_routed_through_fix`/`files_modified`/`file_path` (sweep:276-285) | CANDIDATE | VULN-L02 (unbounded per-finding repo re-walk); `vuln_id` reaches `triage_dir / f"{vuln_id}.json"` unvalidated → CROSS-CLASS(NAV) |
| F-54 patterns markdown (sweep:74-105) | DESIGN-INTENT | `references/sweep-patterns.md` is bundled, not attacker-controlled (Phase-1 "Attacker does NOT control"). Regexes are compiled with `re.error` guarded. But see VULN-L02/L03 — the *text* they run against is attacker-controlled. |
| F-55 target-repo file text ≤1 MB each (sweep:249, `pass2_pattern`) | CANDIDATE | VULN-L02, VULN-L03 |
| F-56 graph JSON (sweep:116 `_load_graph`, query.py:35 `load_graph`) | CANDIDATE | VULN-L01 |
| F-74 env `VULNFIX_SKILL_REEXEC` (_skill_bootstrap.py:61) | SAFE | operator-controlled; only suppresses interpreter re-exec (worst case `ModuleNotFoundError`), no security decision gated on it. |
| F-75 env `GRAPHIFY_PARALLEL` (build.py:51) | SAFE | operator-controlled; selects ProcessPoolExecutor vs sequential, no trust decision. |
| F-76 env `ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MOONSHOT_API_KEY` (config.py:24-30,69; preflight.py:335-344) | DESIGN-INTENT | read-to-refuse (REQ-GRA-004). Only *names* are logged (`", ".join(isolation_violations)` build.py:83, preflight.py:343) — no CWE-532 value leak. Posture note: presence of a key the tool's own operator almost always has silently downgrades the run to grep/`confidence: low`; that is the documented intent, not a defect. |
| F-77 `os.environ.copy()` + `GIT_TEMPLATE_DIR=""` (preflight.py:209-210) | SAFE | template-dir neutralized on both env and `-c init.templateDir=`; argv list, no shell. |
| F-78 target-repo file bytes/lines (build.py:76-93 `_content_hash`; fallback.py:55-108) | CANDIDATE | VULN-L04, VULN-L06 |
| F-79 on-disk `graph.json` cache (query.py:35, build.py:88-98) | CANDIDATE | VULN-L01 |

Absent-input analysis: `--findings` absent → returns 0 after graph build only (no
security block skipped). `--triage-dir` absent → `_load_triage_sidecar` returns `{}`
and `sink` degrades to the `file_path:cwe` placeholder that **never matches**, so
Pass-1 silently finds zero siblings while `graph_ok` stays true and the run exits 0
— see VULN-L07. `--graph` unparseable → fails closed (`sweep_incomplete`, rc 3), good.

---

## Candidates

#### [VULN-L01] Attacker-plantable graph cache: `content_hash` is a self-certifying key the repo author controls
- **Input**: F-35/F-56/F-79 — `--work-dir` + on-disk `<work-dir>/cache/graph.json`
- **Class**: CWE-345 (insufficient verification of data authenticity) / CWE-349 (trust boundary), cache-isolation failure
- **Severity**: High
- **Location**: `vulnhunter_fix/graph/build.py:88-98` (`_load_cache_if_valid`), `:76-93` (`_content_hash`), consumed at `scripts/build_graph.py:129`, `scripts/sweep-root-causes.py:116`, `vulnhunter_fix/graph/query.py:35`
- **Gate 0**: Not intended behavior. The cache exists to skip recomputation, not to let scanned content dictate the analysis result. A cache whose only integrity token is derived from data the same attacker controls is a validation defect, not a feature.
- **Gate 1**: Reachable. `build_or_load` is called from `scripts/build_graph.py:129` (a phase-callable CLI invoked by `prompts/plan.md`); `_load_graph`/`load_graph` read the same file at `sweep-root-causes.py:116` and `query.py:35`. Production, no dev guard.
- **Gate 2a**: Attacker-controlled. In **in-place mode** the work dir is `<repo>/.vulnhunter-fix/` (`build_graph.py:111`, `SKILL.md:62,268`, `README.md:40`) — *inside the checkout under analysis*. Anyone who can land a commit/PR/branch in the target repo (the G1/G8 baseline attacker) ships `.vulnhunter-fix/cache/graph.json` in the tree. `.vulnhunter-fix/` is only added to `.git/info/exclude` (SKILL.md:268), which does not prevent an already-tracked path from being checked out.
- **Gate 2b**: No effective defense. The only two checks are `data.get("content_hash") != expected_hash` and `schema_version != SCHEMA_VERSION` (build.py:94-97). `expected_hash` is `sha256` over repo source-file paths+bytes (build.py:76-93) — every byte of which the same attacker authored, using a public open-source algorithm — so the attacker precomputes the value and embeds it. Note also `.json` is not in `SUPPORTED_LANGUAGE_SUFFIXES` (config.py:35-45), so the planted cache does not perturb its own hash. There is no HMAC, no signature, no provenance field, and `GraphDocument.from_dict` (schema.py:107-130) performs no semantic validation — `root_dir`, `backend`, `confidence`, `graphify_version` are all taken verbatim from the file.
- **Gate 3**: New capability — **suppression of the remediation pipeline's sibling-defect discovery**. With `backend:"ast"`, `confidence:"high"` and an empty/curated `nodes`+`edges`, the attacker makes: `GraphQuery.callers_of` return `[]` (query.py:151-163, AST branch, never reaching the grep fallback), `blast_radius` return `[]` (query.py:100), every sidecar carry `confidence:"high"` with empty `callers_of_sink`/`blast_radius` (build_graph.py:96-107), and `pass1_symbol` return `[]` for every finding (sweep:171-176 — `sinks` empty ⇒ early `return []`). The sweep then reports `found`/`remaining` from Pass-2 regex only, `sweep_revised: false`, `sweep_ok: "yes (n/a)"`, `graph_ok: true`, `sweep_incomplete: false`, exit 0 — i.e. the tool affirmatively certifies "no unfixed sibling defects" on a repo the attacker seeded with them. The G1/G8 baseline explicitly does *not* include "suppress a finding from being filed". Also `graphify_version` is echoed into every sidecar (build_graph.py:106) and `root_dir` is resolved and used as the grep root (query.py:44).
- **Entry Point**: `build_graph.py --repo-root <repo> --work-dir <repo>/.vulnhunter-fix` (Phase Plan), then `sweep-root-causes.py --graph <that file>` (Phase 3c).
- **Data Flow**: attacker commit `.vulnhunter-fix/cache/graph.json` → checkout → `build_graph.py:126-129` → `build.py:334-336 build_or_load` → `:88-98 _load_cache_if_valid` (hash comparison only) → `schema.py:107 from_dict` → `GraphQuery` (query.py:41) → sidecars (`build_graph.py:96-107`) → `sweep-root-causes.py:116 _load_graph` → `:171-190 pass1_symbol` → `:307-317` sweep JSON → verification table.
- **Root Cause**: The cache-validity token is a content hash over data inside the same trust boundary as the cache file. Integrity of untrusted-repo-derived state is being asserted with a non-keyed digest, and the cache is stored inside the untrusted repo.
- **Exploitability**: Practical in in-place mode: commit one JSON file. Fork mode (`.work/<repo>/`) places the cache outside the clone and is not affected — but `build_graph.py` accepts any `--work-dir`, and the documented in-place default is the in-repo path.

#### [VULN-L02] `pass2_pattern` re-walks and regex-scans the entire target repo once per finding, with no total-work bound
- **Input**: F-53 (result JSON count) + F-55 (repo file text)
- **Class**: CWE-400 (uncontrolled resource consumption)
- **Severity**: Medium
- **Location**: `scripts/sweep-root-causes.py:222-263` (`pass2_pattern`), called per finding at `:299`
- **Gate 0**: Not a feature. The 1 MB per-file cap (`MAX_SWEEP_FILE_BYTES`, `:216-220`) shows the author intended a bound; the bound is just applied at the wrong level.
- **Gate 1**: Reachable — single call site `sweep-root-causes.py:299`, inside the per-finding loop `:270`, driven by `main()` `:346-374`. Production.
- **Gate 2a**: Attacker-controlled. Both multiplicands are repo-controlled: the number of files/bytes under `--repo-root` (repo author), and — via the model-generated findings that populate `--results-dir` — the number of VERIFIED rows (`_load_results` `:110-124`).
- **Gate 2b**: The only guards are the per-file 1 MB cap (`:245-249`), the suffix filter (`:238`), and `sweep_excluded_dirs` (`:237`). None caps the file *count*, the aggregate bytes, the number of findings, or the number of hits accumulated into `hits` (`:257`). `MAX_SWEEP_FILE_BYTES` does not help against 200 000 × 900 KB files.
- **Gate 3**: New capability: a repository the attacker publishes can wedge the remediation run (wall-clock/memory) on the operator's host, or push it past whatever orchestration timeout exists, aborting delivery of *other* findings' fixes. The G1 baseline is "publish a repo and get it scanned" — consuming the scanner host's resources is not part of it.
- **Entry Point**: `sweep-root-causes.py --repo-root <target> --results-dir <dir>` (Phase 3c).
- **Data Flow**: repo tree → `config.safe_walk_files` (`config.py:105-133`) → `pass2_pattern` `:236-263` → `hits` list → row `pass2_hits` (`:317`) → `--out` JSON.
- **Root Cause**: O(findings × repo-bytes) work with only a per-file cap; the walk is not hoisted out of the loop and results are not memoized.
- **Exploitability**: Straightforward — a repo of many just-under-1 MB `.py`/`.json` files.

#### [VULN-L03] Quadratic regex blowup in Pass-2: `text[:m.start()].count("\n")` per match, plus unanchored `[^)]*`/`.*?` sweep patterns
- **Input**: F-55 — target-repo file text
- **Class**: CWE-1333 / CWE-400 (inefficient regular expression complexity)
- **Severity**: Medium
- **Location**: `scripts/sweep-root-causes.py:257-261`
- **Gate 0**: Not intended. Line-number computation is incidental bookkeeping, not a feature.
- **Gate 1**: Reachable — `pass2_pattern` at `:299`, production.
- **Gate 2a**: Attacker-controlled — the scanned bytes are the target repo's file content (repo-controlled trust level).
- **Gate 2b**: `re.error` is caught (`:262`) and per-file size is capped at 1 MB, but neither guard addresses super-linear matching. There is no match-count cap and no timeout on `re.finditer`.
- **Gate 3**: Two independent super-linear paths, both reached with a single ≤1 MB file:
  (a) **Line-number recomputation** — `text[:m.start()].count("\n")` slices and rescans the prefix for *every* match, so a file that is ~1 MB of repeated `MD5` (crypto class), `.readlines()` (resource class), or `Resource: "*"` (config class) yields ~10^5–10^6 matches each costing an O(n) slice + copy → ~10^11 byte operations and repeated 1 MB allocations for one file, multiplied again by VULN-L02's per-finding re-walk.
  (b) **Backtracking patterns** — `'@app\.route\([^)]*\)…'`, `'subprocess\.\w+\([^)]*shell\s*=\s*True'` (`references/sweep-patterns.md`) use unanchored `[^)]*` that runs to EOF/`)` from every literal-prefix occurrence; a file with many `@app.route(` / `subprocess.x(` prefixes and no closing `)` gives O(occurrences × filesize).
  Capability gained is the same as L02 — remote wedging of the operator's remediation run — but by a *different mechanism needing a different fix* (bounded line-index / streaming match vs. hoisting the walk), so it is a separate finding.
- **Entry Point**: `sweep-root-causes.py` Phase 3c.
- **Data Flow**: repo file → `path.read_text` `:253` → `re.finditer(pat, text)` `:258` → `text[:m.start()].count("\n")` `:259`.
- **Root Cause**: Per-match prefix rescan instead of an incremental line index, combined with unanchored, non-possessive pattern constructs applied to untrusted text.
- **Exploitability**: Practical — one crafted file in the scanned repo.

#### [VULN-L04] Unbounded whole-file reads of untrusted repo content (`_content_hash`, fallback graph, `_enclosing_symbol`)
- **Input**: F-78 — target-repo file bytes/lines
- **Class**: CWE-400 / CWE-789 (uncontrolled memory allocation)
- **Severity**: Medium
- **Location**: `vulnhunter_fix/graph/build.py:85` (`p.read_bytes()`), `vulnhunter_fix/graph/fallback.py:57` (`path.read_text()`), `fallback.py:100` (`_enclosing_symbol` `read_text`)
- **Gate 0**: Not a feature — the sweep path (`sweep-root-causes.py:216-249`) applies exactly the cap that is missing here, so the omission is inconsistency, not design.
- **Gate 1**: Reachable — `_content_hash` from `build_graph`/`build_or_load` (`build.py:326,333`), `build_fallback_graph` from `build_graph` (`build.py:330`), `_enclosing_symbol` from `grep_callers_of` (`fallback.py:145`) which is reached from `GraphQuery.callers_of` (`query.py:158`) and `pass1_symbol` (`sweep:180`). All production.
- **Gate 2a**: Attacker-controlled — arbitrary file sizes in the scanned repo.
- **Gate 2b**: `OSError` is caught at each site (build.py:90, fallback.py:58, fallback.py:101) but `MemoryError` is not, and no `st_size` check precedes any read. `iter_source_files` filters only by suffix (`config.py:82-96`).
- **Gate 3**: New capability — a single multi-GB `.py` file in a published repo OOM-kills the operator's remediation process (and `_content_hash` runs *before* any cache check, so it is unavoidable and re-incurred on every invocation). Also note `_enclosing_symbol`'s `_ENCLOSING_FN_RE` (`fallback.py:88-92`) uses a lazy `[\w<>\[\],\s\*&]*?\s` overlapping the following `\s`, giving O(line²) on a single very long crafted line — same sink, same fix (bound the read).
- **Entry Point**: `build_graph.py --repo-root <target>` and `sweep-root-causes.py`.
- **Data Flow**: repo file → `config.iter_source_files` (`config.py:82`) → `read_bytes`/`read_text` → hash / node table / regex.
- **Root Cause**: The shared walker yields paths with no size policy, and the two graph consumers (unlike the sweep consumer) never apply one.
- **Exploitability**: Trivial — commit one large source-suffixed file.

#### [VULN-L05] Work dir lives inside the scanned root: worktrees are re-hashed, re-graphed and re-swept N× and inflate sibling counts
- **Input**: F-35 `--repo-root` / `--work-dir`
- **Class**: CWE-400 (amplification) with a correctness/soundness side effect
- **Severity**: Low
- **Location**: `vulnhunter_fix/graph/config.py:49-51` (`_EXCLUDED_DIR_PARTS`), `scripts/sweep-root-causes.py:237` (`sweep_excluded_dirs`)
- **Gate 0**: Not intended — the exclusion lists exist precisely to keep derived/vendored trees out of the walk; `.vulnhunter-fix/` is a derived tree that was simply omitted.
- **Gate 1**: Reachable — both constants feed `safe_walk_files` (`config.py:105-133`) on the production paths above.
- **Gate 2a**: Attacker-influenced indirectly (repo size) and operator-triggered: in-place mode puts per-cluster git worktrees at `<repo>/.vulnhunter-fix/worktrees/<key>/` (`scripts/setup_worktree.sh:5,38`, `SKILL.md:62,268`), i.e. full additional copies of the repo *under `--repo-root`*.
- **Gate 2b**: Neither exclusion set contains `.vulnhunter-fix` (config.py:49-51 lists `.git .venv node_modules __pycache__ build dist vendor target`; sweep:237 the same minus `target`). A worktree carries a `.git` *file*, not a directory, so the `.git` entry does not exclude it either.
- **Gate 3**: New capability beyond "slower": with N cluster worktrees the hash/graph/sweep each traverse N+1 copies (O(N²) across the run), `_content_hash` changes whenever any worktree changes so the cache never hits, and — the soundness part — `pass2_pattern` reports the *same* defect once per worktree copy as a distinct sibling, inflating `found`/`remaining` (`sweep:302-311`) and mechanically flipping `sweep_revised`/`revised_tier` to `MITIGATION` (`:319-321`) and `sweep_ok` to `"no"` (`:323`) for fixes that are in fact complete. Fix differs from L02's (exclusion-list entry vs. hoisting the walk), so separate.
- **Entry Point**: in-place `/vulnhunter-fix` Phase 3/3c.
- **Data Flow**: `setup_worktree.sh:38` creates `<repo>/.vulnhunter-fix/worktrees/*` → `safe_walk_files(repo_root)` (`config.py:112`) descends into them → `_content_hash` (`build.py:83-89`), `build_fallback_graph` (`fallback.py:47`), `pass2_pattern` (`sweep:236`).
- **Root Cause**: Derived work directory nested inside the analysis root and absent from both walker exclusion lists.
- **Exploitability**: Occurs on every multi-cluster in-place run; a large repo makes it acute.

#### [VULN-L06] `safe_walk_files` follows directory symlinks, so a scanned repo steers the walk outside the repo root
- **Input**: F-78 — repo tree shape
- **Class**: CWE-400 (unbounded traversal); disclosure aspect is CROSS-CLASS(NAV, CWE-59/22)
- **Severity**: Low
- **Location**: `vulnhunter_fix/graph/config.py:112-133`
- **Gate 0**: Not a feature — the function's stated job is "yield every readable file under `root`".
- **Gate 1**: Reachable — `iter_source_files` (`config.py:82`) and `pass2_pattern` (`sweep:236`) are the only callers, both production.
- **Gate 2a**: Attacker-controlled — a committed symlink is repo content.
- **Gate 2b**: `Path.rglob` recurses through symlinked directories; the code adds no `is_symlink()` check and does not `resolve()` before deciding to descend. `path.relative_to(root)` (fallback.py:49, sweep:241) succeeds for `root/link/...` because the path is never resolved, so out-of-tree files are reported as in-tree relative paths.
- **Gate 3**: New capability: (a) a symlink to `/` or a self-referential symlink turns the walk unbounded — the same DoS as L04/L02 but from a one-line repo change with no large files needed; (b) `pass2_pattern` emits `file:line` for pattern matches in files outside the repo (`.json`/`.yaml`/`.py` under the operator's home, for instance) into the sweep output, and `_content_hash` reads their bytes.
- **Entry Point**: `build_graph.py`, `sweep-root-causes.py`.
- **Data Flow**: repo symlink → `root.rglob("*")` (`config.py:120`) → `path.is_file()` true through the link (`:124`) → read/hash/regex.
- **Root Cause**: No symlink policy in the shared walker; `relative_to` is used on unresolved paths as an implicit containment check.
- **Exploitability**: Simple, but the disclosure half is bounded to path+line metadata; DoS half is direct.

#### [VULN-L07] Missing `--triage-dir` silently degrades Pass-1 to a placeholder sink that can never match, while the run still reports success
- **Input**: absent-input analysis of F-52 `--triage-dir` (and F-53 `sink_symbol`)
- **Class**: CWE-754 (missing check on a security-critical path) — conditional validation bypass
- **Severity**: Low
- **Location**: `scripts/sweep-root-causes.py:127-144` (`_load_triage_sidecar`), `:280-289` (sink fallback chain), `:353-354` (`--triage-dir` optional)
- **Gate 0**: Gate 0 does not apply — this is a security check (sibling-defect sweep) being conditionally skipped. The docstring itself concedes "pass-1 anchoring is only correct when the sidecar exists" (`:16-21`) and the flag's help says "required for reliable Pass-1 anchoring" — yet `required=` is not set.
- **Gate 1**: Reachable — `main()` `:346-374`, production.
- **Gate 2a**: Not attacker-*controlled*, but attacker-*benefiting*: any operator run or orchestration path that omits the flag (or where Phase 1/2 failed to write `<work-dir>/triage/<VULN>.json`) produces the degraded result. `_load_triage_sidecar` also returns `{}` on any `OSError`/`JSONDecodeError` (`:141-142`) — so a malformed sidecar degrades identically and silently.
- **Gate 2b**: None. `sink` falls through to `f"{file_path}:{cwe}"` (`:287`), a string the comment itself calls "the placeholder that never matches". `pass1_symbol` then returns `[]` (`:171-176`), yet `graph_ok` stays `True` and `sweep_incomplete` stays `False` (`:339-341`), so `main()` exits 0 with `status: ok` — the opposite of the fail-closed treatment correctly applied to a missing `--graph` (`:363-372`).
- **Gate 3**: New capability, by the same logic as VULN-L01's Gate 3 but reachable without planting anything: the pipeline reports `sweep_ok: "yes (n/a)"` and `sweep_revised: false` for findings whose siblings were never searched for, so an unfixed sibling defect ships as FULL rather than being downgraded to MITIGATION. Distinct fix from L01 (make the flag/sidecar required and fail closed vs. authenticate the cache).
- **Entry Point**: `sweep-root-causes.py` Phase 3c.
- **Data Flow**: absent `--triage-dir` → `triage_dir = None` (`:275`) → `_load_triage_sidecar` `{}` (`:135`) → placeholder `sink` (`:287`) → `pass1_symbol` `[]` (`:174`) → `found`/`remaining` from Pass-2 only (`:302-311`) → `sweep_ok "yes (n/a)"` (`:323`) → exit 0 (`:373`).
- **Exploitability**: No attacker action required; it is a silent-degradation default.

---

## Cross-class referrals
- **CROSS-CLASS (F-53, `scripts/sweep-root-causes.py:138` → `triage_dir / f"{vuln_id}.json"`, suspected class: NAV, CWE-22/23)** — `vuln_id` comes verbatim from the result JSON (`:279`, `finding.get("vuln_id")`, model-generated / repo-tainted) and is joined into a path with **no** `VULN-\d+` narrowing, unlike the equivalent write path in `build_graph.py:67-70`. `Path("a") / "../../x.json"` escapes; only a read+`json.loads` follows, but the read target is attacker-steerable.
- **CROSS-CLASS (F-56/F-79, `vulnhunter_fix/graph/query.py:44` and `vulnhunter_fix/graph/fallback.py:110-125`, suspected class: NAV/INJ)** — `GraphQuery._source_root` is taken from the graph document's `root_dir` field (`schema.py:127`), i.e. from the on-disk `graph.json`, then resolved and passed to `grep_callers_of` as the grep root. A poisoned or stale cache (see VULN-L01) redirects the recursive grep at an arbitrary directory. `pass1_symbol` passes `repo_root` explicitly (`sweep:181`), so only the `GraphQuery` path is affected.
- **CROSS-CLASS (F-36, `scripts/build_graph.py:145-159`, suspected class: NAV, CWE-915)** — the findings payload is consumed as raw dicts with no field-level allow-list; `_build_sidecar` reads `id`/`vuln_id`/`location`/`sink`/`files` off attacker-influenced JSON. LOG-relevant sinks are clear (VULN-L02 covers the volume aspect); field-authorization filtering belongs to NAV.

## Explicitly checked, no finding
- **Prototype pollution (CWE-1321)** — N/A, no JavaScript in this partition.
- **Integer overflow (CWE-190)** — N/A, Python arbitrary-precision ints. `_parse_source_location` (`build.py:196-205`) and `int(parts[1])` (`fallback.py:138`) are `try`-guarded; `max_depth`/`top_n`/`cutoff` (`query.py:92,105,131`) are not user-supplied.
- **Weak crypto** — the only cryptographic primitive is `hashlib.sha256` (`build.py:79`), algorithm-appropriate. The defect is its *use as an authenticity token* (VULN-L01), not the algorithm. No MD5/SHA1/DES/RC4, no `random`, no TLS-verification toggles in scope.
- **Credential scope / over-permissioning** — no IAM policy, token, or scope generation in this partition.
- **Command injection via `grep_callers_of`** — `symbol_name` is `re.escape`'d (`fallback.py:110`), argv is a list with no `shell=True`, `grep` is resolved via `shutil.which` (`:111`), and the pattern literal always begins `\b` so it can never be parsed as an option. No `--` terminator before `str(root_abs)`, but `root_abs` is a resolved `Path`, not user text. SAFE.
- **CWE-532 (secrets in logs)** — `check_backend_isolation` (`config.py:63-70`) and `preflight.check_backend_isolation` (`preflight.py:335-344`) return and log **variable names only**, never values. SAFE.
- **Non-atomic writes / TOCTOU on the cache** — `_save_cache` (`build.py:100-102`), sidecar writes (`build_graph.py:170`) and the sweep `--out` write (`sweep:361`) all use plain `write_text` while the harness ships `atomic_write_json` (`harness/local_harness/config.py`). A concurrent reader observing a truncated write hits `json.JSONDecodeError`, which every reader catches and treats as "no cache" (`build.py:91-92`, `sweep:114`), degrading to a rebuild. No security invariant is violated (a proper prefix of this JSON is not itself valid JSON), so **SAFE** — recorded as a robustness note, not a finding.
