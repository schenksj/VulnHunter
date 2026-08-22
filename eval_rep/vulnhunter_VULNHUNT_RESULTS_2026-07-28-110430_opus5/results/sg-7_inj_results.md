# SG-7 — INJ trace results

Partition: fix graph build + root-cause sweep (`vulnhunter-fix/`)
Class group: INJ (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
Mode: read-only static analysis (Grep/Glob/Read). No project code executed.

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 67 | `finding["location"/"id"/"files"]` (`scripts/build_graph.py:108-114,145`) | **SAFE** (id), **SAFE** (location/files) — see notes |
| 68 | `patterns`, `graph`, `finding` (`scripts/sweep-root-causes.py:82,116,127,150`) | **CANDIDATE** VULN-702 (`vuln_id` → sidecar path traversal); patterns **SAFE**; graph **SAFE** in this script |
| 75 | `GRAPHIFY_PARALLEL` (`vulnhunter_fix/graph/build.py:51`) | **SAFE** |
| 78 | Target repo file tree (`vulnhunter_fix/graph/build.py:74`; `config.py:118`) | **CANDIDATE** VULN-701 (cache poisoning → grep root traversal), **CANDIDATE** VULN-703 (symlink read outside root), **CROSS-CLASS** (CWE-400) |
| 79 | `symbol_name` → grep pattern (`vulnhunter_fix/graph/fallback.py:111-131`) | **SAFE** |

---

## SAFE dispositions (with evidence)

### #67 — `finding["id"]` → sidecar write path
`scripts/build_graph.py:66-70` runs `VULN_ID_RE = re.compile(r"VULN-\d+", re.IGNORECASE)` `.search()` over the raw id and uses **only `m.group(0).upper()`** at line 173 (`sidecar_dir / f"{sidecar['vuln_id']}.json"`). The written basename is therefore constrained to `VULN-` + digits. No `/`, `..`, NUL, or absolute-path component can survive. Path traversal on the **write** path (recon lead) is **not present**. SAFE.

### #67 — `finding["location"]` / `finding["sink"]` / `finding["files"][0]` → `sink_symbol`
`_sink_symbol_from_finding` (`build_graph.py:46-61`) returns the raw string. Consumers:
- `GraphQuery.callers_of` (`query.py:150-170`) — AST backend: pure dict/`qualified_name` comparison, no filesystem or process use. Grep backend: `grep_callers_of(self._source_root, symbol.split(":",1)[-1])`.
- `GraphQuery.blast_radius` (`query.py:93-111`) — pure dict lookups over `_by_file`.

The value never reaches a file `open()`, a path join, or a shell. In the grep branch it becomes a regex operand (see #79). SAFE for INJ sinks. *(The dangerous parameter on that call is the grep **root**, which comes from the graph document, not from the finding — reported under #78 / VULN-701.)*

### #68 — `--patterns` file → `re.finditer` over the whole tree
`_load_patterns` (`sweep-root-causes.py:73-109`) parses `references/sweep-patterns.md`; the parsed strings become regexes applied to every source file in `pass2_pattern` (`:252-258`). Recon lead posits attacker-supplied regex → ReDoS.
**Gate 2a fails:** every invocation in the shipped prompts passes the skill-tree file: `prompts/sweep.md:27` and `prompts/verify.md:515` both use `--patterns references/sweep-patterns.md`, resolved under `SKILL_DIR` (`$HOME/.claude/skills/...`). `_common.md` explicitly places the operator's `$HOME` and installed skill tree **outside** attacker control. The patterns file is never written from repo content or model output. SAFE — not attacker-controlled.
Bounding controls also present: `MAX_SWEEP_FILE_BYTES = 1_000_000` (`:215,244`) and `except re.error: continue` (`:257`).

### #68 — `--graph` document in `sweep-root-causes.py`
Unlike `build_graph.py`, the sweep script does **not** derive its grep root from the graph. `pass1_symbol` receives `repo_root=repo_root` from `sweep(args)` (`:296`, `:263`) — the CLI `--repo-root`, an AP-C value. `grep_callers_of(Path(repo_root), bare)` (`:177`) is therefore rooted at the operator-supplied clone. The graph-derived `sink_symbol` is `re.escape`d downstream. SAFE.

### #75 — `GRAPHIFY_PARALLEL`
`build.py:51-56`: `os.environ.get(...).strip().lower()` then membership tests against `("1","true","yes")` / `("0","false","no")`. The value is discarded; only a `bool` propagates to `graphify.extract(..., parallel=<bool>)` (`:142`). No interpolation, no numeric/unbounded parse — the recon lead's "unbounded value causes resource exhaustion" does not apply (it is not a worker count). SAFE.

Also checked per recon lead: `graph/config.py` backend selection is **not** attacker-influenced into an import or subprocess. `check_backend_isolation` (`config.py:64-70`) only reads a fixed tuple of env-var *names* and returns those that are set; backend choice is a literal `"ast"`/`"grep"` decided in `build.py:320-323`. The only import is the hardcoded `import graphify` (`build.py:116`). SAFE.

### #79 — `symbol_name` → grep pattern (recon lead (a)/(b)/(c) all verified)
`fallback.py:111-131`:
- **(a) `re.escape` on every path** — line 119 `pattern = rf"\b{re.escape(symbol_name)}\s*\("` is the single, unconditional construction site. There is no alternate branch that skips it. ✔
- **(b) separate argv element, no shell** — `subprocess.run([grep, "-rIin", ..., "-E", pattern, str(root_abs)], ...)` (`:127-131`) is a list with no `shell=True`. Verified no `shell=`, `os.system`, `eval`, or `exec` anywhere in the partition's file scope. ✔
- **(c) cannot be read as a grep option (CWE-88)** — the pattern is a fixed prefix `\b`, so it can never begin with `-`; additionally it is positioned as the operand of `-E`, which consumes the next argv element. ✔
- Bounded by `timeout=30` and `check=False`.
SAFE.

---

## CANDIDATES

### [VULN-701] Untrusted repo can poison the graph cache and redirect the grep root outside the repository
- **Input**: #78 — target repo file tree (`vulnhunter_fix/graph/build.py:74`, `config.py:118`); realized via the attacker-authored file `<repo>/.vulnhunter-fix/cache/graph.json`
- **Class**: CWE-22 (Path Traversal / external control of file-system search root), with CWE-502-style trust-boundary violation on the cached document
- **Severity**: **High** — unauthenticated AP-A (publisher of a scanned repo/fork) obtains arbitrary-directory enumeration on the operator's machine, and the results are written into artifacts that later phases render into GitHub PR/issue bodies under the operator's identity.
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96` (cache validation) → `vulnhunter-fix/vulnhunter_fix/graph/query.py:44` (`_source_root` from `doc.root_dir`) → `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127-131` (`grep ... str(root_abs)`)

- **Gate 0 (intended behavior?)** — **Passes.** The cache exists to skip a rebuild; it is not a feature for the scanned repository to choose where the tool greps. Removing the attacker's ability to supply `root_dir` loses no intended feature — `build_or_load` already knows the real root (it is passed as `root_dir` at `build.py:326-330` and immediately discarded in favor of the cached value at `query.py:44`).
- **Gate 1 (reachable?)** — **Passes.** `build_or_load` is called at `scripts/build_graph.py:127`; `GraphQuery(doc)` at `:164`; `query.callers_of(sink_symbol)` at `:77`; `query.blast_radius` at `:84`. `build_graph.py` is a mandatory, non-optional phase step: `prompts/plan.md:72-75` ("Rigor actions (both modes — mandatory) … Do not proceed to Phase 3 until each has run"). Production path, no dev-only guard.
- **Gate 2a (attacker-controlled?)** — **Passes.** In in-place mode the work-dir *is inside the target repo*: `build_graph.py:110-111` ("In-place mode: `<repo>/.vulnhunter-fix/`"), `prompts/plan.md:70`, and `prompts/deliver.md:460` confirms `.vulnhunter-fix/` lives under the repo root. The cache path is `work_dir/"cache"/"graph.json"` (`build_graph.py:123-125`). AP-A controls all repo contents, therefore controls this file.
- **Gate 2b (sanitization?)** — **Fails; the only two checks are bypassable.** `_load_cache_if_valid` (`build.py:85-96`) accepts the cache if `content_hash` matches and `schema_version == "1"`.
  1. `schema_version` — the attacker writes the literal `"1"`.
  2. `content_hash` — `_content_hash` (`build.py:63-82`) hashes `sorted(iter_source_files(root))` as `relpath \0 bytes \0`. `iter_source_files` (`config.py:77-93`) filters to `SUPPORTED_LANGUAGE_SUFFIXES` = `{.py,.go,.java,.ts,.tsx,.js,.jsx,.rs,.rb}` (`config.py:35-45`). **`graph.json` is `.json`, so the poisoned cache file is excluded from its own hash input**, and every remaining hash input is repo content the attacker authored. The hash is a deterministic SHA-256 the attacker computes offline and commits. It is an integrity check against *accidental staleness*, not against a repo-content adversary — there is no signature, no MAC, and no keyed material.
  There is **no** validation of `root_dir`, `backend`, `nodes`, or `edges` in `GraphDocument.from_dict` (`schema.py:102-130`) — it is a straight field copy with `data.get(...)` defaults.
- **Gate 2b, second sanitizer check** — `query.py:44` `Path(doc.root_dir).resolve()`. `.resolve()` **normalizes** a path; it does not **confine** it. It is not a containment check (no `is_relative_to`, no allow-list) and is a scope mismatch for the sink, which is "which directory tree does grep walk."
- **Gate 3 (new capability?)** — **Passes.** Per `_common.md`, the AP-A baseline is *"can publish repository content the operator chooses to scan"* and explicitly excludes causing the tool to read outside its work dirs. New capability obtained:
  - Set `"backend": "grep"` and `"root_dir": "/Users/<victim>"` (or `/`). `callers_of` takes the grep branch (`query.py:158-159`) and `grep_callers_of` runs `grep -rIin --include=*.py --include=*.go … -E "\b<sym>\s*\(" /Users/<victim>` (`fallback.py:127-131`) — a recursive read of the operator's entire home directory, well outside the scanned repo.
  - Matching paths and enclosing symbol names are returned as `file:symbol` (`fallback.py:148-151`) and written verbatim into `<work-dir>/graph_context/VULN-NNN.json` (`build_graph.py:173-174`), an artifact later phases read and render into PR/issue bodies (`prompts/verify.md:522` column 7 "enumerates `graph.callers_of(sink_symbol)`"). Private source-tree layout and function names leave the machine under the operator's GitHub identity.
  - `_enclosing_symbol` (`fallback.py:93-108`) then `read_text()`s each of those out-of-repo absolute paths.
  - Independently, the attacker controls all `nodes`/`edges`, so `blast_radius` and `callers_of` emit arbitrary attacker-chosen strings into the sidecar consumed by downstream LLM phases (prompt-injection carrier into a semi-trusted artifact).
  No existing path gives AP-A any of these outcomes.
- **Entry Point**: EP-11 `scripts/build_graph.py` (invoked by `prompts/plan.md:72`), in-place mode.
- **Data Flow**:
  1. AP-A commits `<repo>/.vulnhunter-fix/cache/graph.json` with attacker-chosen `root_dir`/`backend`/`nodes`, plus a precomputed `content_hash` and `schema_version:"1"`.
  2. `scripts/build_graph.py:117-127` — `work_dir` resolves inside the repo; `cache_dir/"graph.json"` is the attacker's file; `build_or_load(str(repo_root), graph_path)`.
  3. `build.py:330-332` — `_content_hash(root)` recomputes the attacker's precomputed value (cache file itself not hashed, `config.py:77-93`).
  4. `build.py:85-96` `_load_cache_if_valid` — both checks pass → `GraphDocument.from_dict(data)` (`schema.py:102-130`), no field validation.
  5. `scripts/build_graph.py:164` `GraphQuery(doc)` → `query.py:44` `self._source_root = Path(doc.root_dir).resolve()`.
  6. `scripts/build_graph.py:77` `query.callers_of(...)` → `query.py:158-159` (grep branch) → `fallback.py:118` `root_abs = root.resolve()` → `fallback.py:127-131` `subprocess.run([grep, "-rIin", …, str(root_abs)])`.
  7. `fallback.py:148` `_enclosing_symbol(abs_path, …)` reads out-of-repo files; results → `scripts/build_graph.py:77 → :92-103 → :173-174` sidecar on disk.
- **Root Cause**: The graph cache is stored inside the untrusted repository tree and is trusted on the strength of an unkeyed content hash that excludes the cache file itself; the cached `root_dir` then overrides the caller-supplied, known-good repo root as the filesystem search root, with no containment check.
- **Exploitability**: High. Single committed file, no race, no user interaction beyond running the skill on the repo. The hash is fully deterministic and computable offline from the repo the attacker authored.

### [VULN-702] `vuln_id` from worker result JSON traverses out of `--triage-dir`
- **Input**: #68 — `finding.get("vuln_id")` read from `<results-dir>/*_result.json` (trust **M**, LLM worker output derived from AP-A repo content)
- **Class**: CWE-22 (Relative Path Traversal, read)
- **Severity**: **Low** — an out-of-directory read whose only observable effect is the `sink_symbol` used to seed a grep; no content is echoed and the read target must be valid JSON ending in `.json`.
- **Location**: `vulnhunter-fix/scripts/sweep-root-causes.py:146` — `path = triage_dir / f"{vuln_id}.json"`
- **Gate 0** — Passes. Loading a sidecar by id is intended; escaping the directory is not.
- **Gate 1** — Passes. `_load_triage_sidecar` called at `:283` inside the per-finding loop of `sweep()`, which is invoked from `main` (`:357`). Production path; `prompts/sweep.md:23-31` and `prompts/verify.md:511-517` both pass `--triage-dir`.
- **Gate 2a** — Passes. `vuln_id` comes from `_load_results` (`:121-134`), which `json.loads` every `*_result.json` in `--results-dir` with no schema validation at read time. `references/result-schema.json:103` constrains `vuln_id` only as `{"type": "string", "minLength": 1}` — **no pattern**. Contrast `references/triage-schema.json:16-19`, which *does* enforce `"pattern": "^VULN-\\d+$"`; the constraint exists on one side of the boundary and not the other.
- **Gate 2b** — Fails. No sanitization between `:283` and `:146`. Only the falsy-guard `if not triage_dir or not vuln_id` (`:144`). `Path.__truediv__` with a `..`-bearing or absolute segment escapes: `Path("/w/graph_context") / "../../../etc/hosts.json"` → traversal; an absolute `vuln_id` replaces the base entirely.
- **Gate 3** — Passes, narrowly. The process gains a read of a JSON file outside the designated sidecar directory, whose `sink_symbol` then seeds `grep_callers_of` (`:296` → `:177`). This is not part of the AP-A/AP-B baseline. Impact is bounded (attacker cannot read back file *contents*), hence Low.
- **Entry Point**: EP-11 `scripts/sweep-root-causes.py`
- **Data Flow**: `*_result.json` (`:125-127`) → `finding["vuln_id"]` (`:283`) → `_load_triage_sidecar(triage_dir, vuln_id)` (`:137-153`) → `triage_dir / f"{vuln_id}.json"` (`:146`) → `path.read_text()` (`:150`) → `triage["sink_symbol"]` (`:285`) → `pass1_symbol` (`:296`) → `grep_callers_of` (`fallback.py:119`).
- **Root Cause**: `vuln_id` is interpolated into a path join without the `^VULN-\d+$` validation that the triage schema already defines for the same field.
- **Exploitability**: Requires influencing a worker's `vuln_id`, which is model-authored from untrusted repo content. Low practical yield, trivially fixed.

### [VULN-703] Symlinks in the scanned repo are followed, reading files outside the repo root
- **Input**: #78 — target repo file tree
- **Class**: CWE-22 / CWE-59 (link following → read outside intended directory)
- **Severity**: **Low** — the disclosure channel is narrow (matched declaration lines / file:line pairs, not raw content).
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/config.py:118-133` (`safe_walk_files`) → `fallback.py:55` (`read_text`), `build.py:78` (`read_bytes`), `sweep-root-causes.py:249` (`read_text`)
- **Gate 0** — Passes. Enumerating repo sources is intended; dereferencing a link to `/Users/<victim>/…` is not.
- **Gate 1** — Passes. `safe_walk_files` / `iter_source_files` are called from `build.py:74` (`_content_hash`, on every `build_or_load`), `fallback.py:45` (`build_fallback_graph`), and `sweep-root-causes.py:231` (`pass2_pattern`).
- **Gate 2a** — Passes. AP-A commits the symlink; git preserves symlinks in checkouts.
- **Gate 2b** — Fails. `safe_walk_files` (`config.py:122-133`) guards only `is_file()`/`.parts` against `OSError` and excludes vendored **directory names**; there is no `is_symlink()` check, no `resolve()`-then-`is_relative_to(root)` containment. `path.is_file()` follows the link, and `relative_to(root)` succeeds because the *link's own* path is under `root`.
- **Gate 3** — Passes, narrowly. `evil.py -> /Users/<victim>/private/thing` is read; `CALL_PATTERN_LANG` (`fallback.py:25-31`) extracts declaration names into `graph.json` nodes, and `pass2_pattern` (`sweep-root-causes.py:252-256`) emits `(rel, line_no, pattern)` for regex hits — both persisted artifacts that later phases render. Out-of-repo content influences on-disk output; not in the AP-A baseline. Kept Low because raw file content is not reproduced.
- **Entry Point**: EP-11 `scripts/build_graph.py` and `scripts/sweep-root-causes.py`
- **Data Flow**: repo symlink with a supported suffix → `config.py:118 rglob("*")` → `:123 is_file()` (follows link) → `iter_source_files` yields it (`:91-93`) → `build.py:78 p.read_bytes()` / `fallback.py:55 read_text()` → node names into `graph.json` → sidecars.
- **Root Cause**: The shared walker hardens against permission errors but never establishes that a yielded path's *target* stays inside `root`.
- **Exploitability**: Requires the graphify AST path to be unavailable for the `fallback.py` variant (`build.py:104-160` returns `None` on import failure — the documented common case per its own docstring), but `_content_hash` (`build.py:74-81`) and `pass2_pattern` follow links unconditionally on every run.

---

## CROSS-CLASS referrals

- **CROSS-CLASS (input #78, `vulnhunter_fix/graph/build.py:74-81`, suspected class: LOG/resource — CWE-400)** — `_content_hash` iterates `iter_source_files` and calls `p.read_bytes()` with **no per-file size cap**, on every `build_or_load` invocation. This is a notable asymmetry: the sweep path explicitly caps at `MAX_SWEEP_FILE_BYTES = 1_000_000` (`sweep-root-causes.py:215, 244`) with a comment citing exactly this concern, and `fallback.py:55` is likewise uncapped. A single multi-GB `.py` file in an AP-A repo is read fully into memory. Uncontrolled resource consumption is outside the INJ class group; routing to the resource/DoS owner.
- **CROSS-CLASS (input #78, `vulnhunter_fix/graph/schema.py:102-130`, suspected class: NAV/integrity — CWE-502-adjacent)** — `GraphDocument.from_dict` performs no validation of any field. Reported above as the enabling mechanism for VULN-701, but the general "attacker-authored artifact deserialized into a trusted in-process document" concern spans class groups; noted for the orchestrator's dedupe.

## NO-MATCH

None. Every assigned input either reached an INJ-class sink (candidates above) or was dispositioned SAFE with a cited guard.

## Notes on files in scope with no assigned input

- `scripts/cluster_score.py` — reviewed for completeness. `clusters.json` is model-authored, but the script only reads `name`/`members`/`severity_breakdown` for arithmetic and a generic-name regex check; `int(count)` in `score_breakdown` (`:77`) can raise on non-numeric input but reaches no INJ sink. No path, process, query, or markup sink. No candidate.
- `scripts/_skill_bootstrap.py` — shared node; its `os.execv` re-exec is tracked in `_common.md` as an SG-shared item and is not driven by any SG-7 input.

## Absent-input analysis (mandatory)

- **`--findings` omitted** (`build_graph.py:136-137`) — returns 0 after building the graph; no sidecars written. Fails closed. No CVB.
- **`--triage-dir` omitted** (`sweep-root-causes.py:271`, `:144`) — `triage_dir` is `None`, `_load_triage_sidecar` returns `{}`, and `sink` falls back to `finding.get("sink_symbol")` and then to the never-matching `f"{file_path}:{cwe}"` placeholder (`:284-288`). This *degrades* sibling detection silently, but the script's own docstring (`:19-22`) acknowledges it and the graph-missing case does fail closed (`:361-368`, exit 3). Not a security-check bypass — no CVB.
- **`--graph` missing/unparseable** (`_load_graph` `:112-118` returns `None`) — explicitly fails **closed**: `sweep_incomplete: true` and exit code 3 (`:266-268`, `:361-368`). Correct.
- **`GRAPHIFY_PARALLEL` unset** (`build.py:56`) — defaults by platform. No security check gated on it. No CVB.
- **Cache file absent** (`build.py:86-87`) — returns `None`, forcing a fresh build. Fails closed. Note the inverse (cache *present* and attacker-authored) is VULN-701.
