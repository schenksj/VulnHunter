# SG-10 — INJ trace results

Target: `/Users/schenksj/tmp/x/vulnhunter` (read-only static analysis)
Entry points: `vulnhunter-fix/scripts/build_graph.py`, `vulnhunter-fix/scripts/sweep-root-causes.py`
Class group: INJ (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)

---

## Disposition table

| Input | Disposition | Sink / reason |
|---|---|---|
| F-35 `--repo-root` / `--work-dir` (build_graph.py:108-111,117-125) | SAFE | Operator-supplied CLI (threat model: "Attacker does NOT control ... every CLI flag ... F-35..F-51"). `Path().resolve()`, `mkdir(parents=True)` under operator-chosen dir. No injection sink. |
| F-36 `--findings` path (build_graph.py:112-114,139-148) | SAFE | Operator CLI path; `is_file()` gate, `json.loads` only. |
| F-37 finding `location`/`sink`/`files[0]` → `sink_symbol` (build_graph.py:54-61,72-87) | SAFE (for INJ sinks) | Reaches two sinks, both neutralized: (1) `query.callers_of` → `fallback.grep_callers_of` (fallback.py:119) where the value is `re.escape()`d into an `-E` regex and passed as an **argv list element** to `subprocess.run` — no shell, `shell=True` absent, so no CWE-78 and no regex-metachar injection; (2) serialized into the sidecar via `json.dumps` (build_graph.py:174) — JSON-encoded, not interpolated. |
| F-38 finding `id` → sidecar filename (build_graph.py:66-70,173) | SAFE | Narrowed by `VULN_ID_RE = re.compile(r"VULN-\d+")` + `m.group(0).upper()` at build_graph.py:67-71 before `sidecar_dir / f"{vuln_id}.json"`. `\d` cannot yield `/`, `..`, or NUL → no CWE-22. (This is the control that sweep-root-causes.py is **missing** — see VULN-INJ-SG10-002.) |
| F-52 `--repo-root/--results-dir/--graph/--patterns/--out/--triage-dir` (sweep-root-causes.py:348-353) | SAFE | Operator CLI. `--out` → `Path(args.out).write_text` (:358) is the script's designed output (Gate 0: removing it removes the feature). |
| F-53 result JSON `cwe` (sweep:277) | SAFE | `re.match(r"CWE-(\d+)$")` → `int()`; type-constrained, used only as a dict key into `CWE_CLASS_ROUTING`. |
| F-54 result JSON `vuln_id` (sweep:283,146) | **CANDIDATE** | `sweep-root-causes.py:146` — `triage_dir / f"{vuln_id}.json"` with **no validation**. CWE-22. See VULN-INJ-SG10-002. |
| F-55 result JSON `sink_symbol` / `callers_routed_through_fix` / `files_modified` / `file_path` (sweep:284-311) | SAFE (for INJ sinks) | `sink_symbol` → `pass1_symbol` → `grep_callers_of` — `re.escape`d, argv list (same analysis as F-37). Others are set-membership comparisons and `f"{f}:{ln}"` into a `json.dumps` output. |
| F-56a patterns markdown (`--patterns`, sweep:73-109,252-258) | SAFE | Threat model explicitly lists `references/sweep-patterns.md` under "Attacker does NOT control". Regexes are operator-trusted; `re.error` is caught at :257. |
| F-56b **target-repo file text (≤1 MB)** (sweep `pass2_pattern`:231-258) | CROSS-CLASS | Attacker-controlled repo text is regex-scanned with trusted patterns, once **per finding** over the whole tree. No INJ sink (matches emit only `rel:lineno`, never file content). Catastrophic-backtracking / CPU-exhaustion exposure → `CROSS-CLASS (F-56b, vulnhunter-fix/scripts/sweep-root-causes.py:254, suspected class: LOG — CWE-1333/CWE-400 uncontrolled resource consumption)`. |
| F-56c graph JSON (`--graph`, sweep:112-118,169-195) | SAFE (in sweep) | Sweep reads only `backend`/`nodes`/`edges`; it uses `repo_root` from the CLI for `grep_callers_of` (:177), **not** the graph's `root_dir`. The `root_dir` sink exists only in `build_graph.py` — see VULN-INJ-SG10-001. |
| F-74 env `VULNFIX_SKILL_REEXEC` (`_skill_bootstrap.py:61,66`) | SAFE | Pure `!= "1"` loop guard. The exec target `_VENV_PY` is derived from `__file__` (`:38-44`), not from env; `os.execv`/`subprocess.run` receive an argv **list**. No CWE-78. |
| F-75 env `GRAPHIFY_PARALLEL` (`graph/build.py:51-56`) | SAFE | Coerced to a bool via a fixed string allowlist; only reaches `graphify.extract(parallel=…)`. |
| F-76 env `ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MOONSHOT_API_KEY` (`graph/config.py:24-30,69-70`; `preflight.py:335-344`) | SAFE | Read-to-refuse. Only the **variable names** (hardcoded tuple) are emitted in the log/check message — values are never printed or interpolated. |
| F-77 `os.environ.copy()` + `GIT_TEMPLATE_DIR=""` (`preflight.py:209-215`) | SAFE | `subprocess.run(["git","-c","init.templateDir=","init","-q",probe_dir], env=…)` — argv list, no shell; `probe_dir` from `tempfile.mkdtemp`. |
| F-78 **target-repo file bytes/lines** (`graph/fallback.py:55-108`, `graph/config.py:91-133`, `build.py:74-81`) | SAFE | Repo text is read with `errors="replace"` and matched against fixed `CALL_PATTERN_LANG` regexes; captured groups are `(\w+)` — cannot carry `/`, `..`, quotes, or shell metacharacters into any sink. Symlinked source files are dereferenced by `read_text`, but **no file content is ever emitted** (only `\w+` symbol names and repo-relative paths), so there is no disclosure sink. |
| F-79 **on-disk `graph.json` cache** (`graph/build.py:85-96`, `graph/schema.py:102-130`, `graph/query.py:44`, `build_graph.py:127,164`) | **CANDIDATE** | Poisoned `root_dir` → `grep` argv root. CWE-22 / CWE-73. See VULN-INJ-SG10-001. |

**Absent-input analysis:** `--findings` absent → early `return 0` (build_graph.py:136-137), fail-closed. `--triage-dir` absent → `_load_triage_sidecar` returns `{}` (sweep:144-145) and `sink` degrades to a never-matching placeholder (sweep:287) — this *weakens* sweep coverage but is documented as such at sweep:16-22 and is not a security-check bypass. `--graph` missing/unparseable → `sweep_incomplete: true` and exit 3 (sweep:341,361-368) — **fails closed**, correct. No Conditional Validation Bypass found in this partition.

**Completeness:** all 12 assigned inputs have a disposition.

---

## Candidates

#### [VULN-INJ-SG10-001] Poisoned `graph.json` cache controls the `grep` scan root — filesystem enumeration outside the repo under scan
- **Input**: F-79: on-disk `graph.json` cache (trust: **repo-controlled**)
- **Class**: CWE-22 Path Traversal / CWE-73 External Control of File Name or Path
- **Severity**: **Medium**
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/vulnhunter_fix/graph/query.py:44` (sink root), executed at `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127-131` (`subprocess.run([grep, "-rIin", …, str(root_abs)])`)
- **Gate 0 (intended behavior?)**: NOT intended. The tool's contract (Phase-1 threat model, G1/G5/G6 baseline) is that a scanned repository "cannot ... write outside the clone" or steer the scanner's filesystem access. `root_dir` is a *cache-provenance* field, not a caller-facing feature parameter — removing attacker control over it removes no feature, because `build_graph.py` already holds the authoritative `repo_root` at line 117.
- **Gate 1 (reachable?)**: Production-reachable. `build_graph.py` is invoked by `vulnhunter-fix/prompts/plan.md:72` as a mandatory Phase-2 rigor action ("exit criteria of this phase, not optional add-ons"). `build_or_load` → `_load_cache_if_valid` (`build.py:331,85`) and `GraphQuery(doc)` (`build_graph.py:164`) are both on that path. No dev-only guard in either source file.
- **Gate 2a (attacker-controlled?)**: YES.
  - `SKILL.md:62` / `build_graph.py:111`: **in-place mode (the default)** sets `--work-dir` to `<repo>/.vulnhunter-fix/`, i.e. **inside the repository under scan**.
  - `build_graph.py:123-125` therefore resolves `graph_path` to `<repo>/.vulnhunter-fix/cache/graph.json` — a path an attacker who controls repo content can pre-commit.
  - `build.py:85-96` `_load_cache_if_valid` accepts the file on two checks only: `content_hash` equality and `schema_version == "1"`. The hash (`build.py:63-82`) is a deterministic SHA-256 over the repo's own source files, which the attacker fully controls and can compute offline; crucially `.json` is **not** in `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`), so the planted cache file does not perturb its own hash.
  - `schema.py:102-130` `from_dict` copies `root_dir` and `backend` verbatim — **no allowlist, no containment check, no type/shape validation**.
  - `query.py:44`: `self._source_root = Path(source_root).resolve() if source_root else Path(doc.root_dir).resolve()`. `build_graph.py:164` calls `GraphQuery(doc)` with **no** `source_root`, so the attacker's `root_dir` wins even though `repo_root` is in scope at `build_graph.py:117`.
- **Gate 2b (sanitization?)**: NONE between `graph.json` and the `grep` argv. `Path(...).resolve()` normalizes the path but does not constrain it. There is no `is_relative_to(repo_root)` / prefix check anywhere in `schema.py`, `build.py`, `query.py`, or `fallback.py` (verified by reading all four files in full). `resolve()` guarantees a leading `/`, which does block argv-option smuggling (`--`/`-e`), so this is **not** a command-injection finding — but path containment is entirely absent.
- **Gate 3 (new capability?)**: Concretely, the attacker gets: a recursive `grep -rIin --include=*.py --include=*.go --include=*.java --include=*.ts --include=*.tsx --include=*.js` over **any absolute path on the scanner host** (e.g. `/Users/<operator>`, `/etc`, a sibling private checkout), plus a `read_text()` of every matching file via `_enclosing_symbol` (`fallback.py:99-108`). The resulting `<path>:<enclosing-symbol>` pairs are written into `<work-dir>/graph_context/<VULN-N>.json` (`build_graph.py:173-175`), which downstream phases (`prompts/implement.md`, `verify.md`, `deliver.md`) feed into LLM context and PR bodies — i.e. the data leaves the host. The Gate-3 baseline for G1/G5/G6 is explicitly "*publish a repository and get it scanned. Nothing else.*" — host-filesystem enumeration and exfiltration of private paths/symbol names is strictly outside it. No existing code path grants the same outcome.
- **Entry Point**: `python3 scripts/build_graph.py --repo-root <repo> --work-dir <repo>/.vulnhunter-fix --findings <findings.json>` (`prompts/plan.md:72`)
- **Data Flow**:
  `<repo>/.vulnhunter-fix/cache/graph.json` (attacker-planted, repo-controlled)
  → `build_graph.py:125` `graph_path = cache_dir / "graph.json"`
  → `build_graph.py:127` `build_or_load(str(repo_root), graph_path)`
  → `build.py:331` `_load_cache_if_valid(cache, content_hash)`
  → `build.py:89-96` `json.loads(...)` → hash + schema_version checks only → `GraphDocument.from_dict(data)`
  → `schema.py:127` `root_dir=data.get("root_dir", "")` *(unvalidated)*, `schema.py:124` `backend=data.get("backend", "ast")` *(attacker sets `"grep"`)*
  → `build_graph.py:164` `query = GraphQuery(doc)`  ← **no `source_root` argument**
  → `query.py:44` `self._source_root = Path(doc.root_dir).resolve()`
  → `build_graph.py:77` `query.callers_of(sink_symbol)`
  → `query.py:158-159` `if self._doc.backend == "grep": return grep_callers_of(self._source_root, …)`
  → `fallback.py:118` `root_abs = root.resolve()`
  → `fallback.py:127-131` **`subprocess.run([grep, "-rIin", …, str(root_abs)])`** — recursive read of an attacker-chosen directory tree
  → `fallback.py:148` `_enclosing_symbol(abs_path, line_no)` → `fallback.py:100` `file_path.read_text(...)`
  → `fallback.py:150` `hits.append(f"{file_rel}:{symbol}")`
  → `build_graph.py:174` `sidecar_path.write_text(json.dumps(sidecar, indent=2))`
- **Root Cause**: `GraphDocument.root_dir` is deserialized from a cache file that, in the default in-place mode, lives *inside the untrusted repository*, and is then trusted as a filesystem scan root. `build_graph.py:164` fails to pass the authoritative `repo_root` (available at `:117`) as `GraphQuery(doc, source_root=repo_root)`, and neither `_load_cache_if_valid` nor `from_dict` verifies `root_dir` is contained within the repo being scanned.
- **Exploitability**: Practical and single-shot. Attacker commits `.vulnhunter-fix/cache/graph.json` containing `{"schema_version":"1","backend":"grep","confidence":"low","content_hash":"sha256:<precomputed>","root_dir":"/Users","nodes":{},"edges":[]}`. Requires the precomputed content hash (deterministic, offline-computable from the repo the attacker authored) and that the graph is built before the worktree/reset steps prune the directory. Note `worktree-reset.py` / `.git/info/exclude` handling do not delete a *committed* `.vulnhunter-fix/` tree.
- **Suggested fix**: `build_graph.py:164` → `GraphQuery(doc, source_root=repo_root)`; and in `build.py::_load_cache_if_valid`, reject a cached document whose `root_dir` does not `Path(root_dir).resolve().is_relative_to(root.resolve())`.

---

#### [VULN-INJ-SG10-002] Unvalidated `vuln_id` from result JSON joined into the triage-sidecar path
- **Input**: F-54: result JSON `vuln_id` field (trust: **model** — second-order from repo/issue content)
- **Class**: CWE-22 Path Traversal (relative path)
- **Severity**: **Low**
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/sweep-root-causes.py:146`
- **Gate 0 (intended behavior?)**: NOT intended. The sidecar lookup is meant to resolve a `VULN-N` identifier inside `--triage-dir`; escaping that directory is not a feature. The sibling script `build_graph.py:67-71` enforces `VULN_ID_RE` on exactly this identifier before using it as a filename, so the constrained form is the codebase's own stated intent — sweep simply omits it.
- **Gate 1 (reachable?)**: Production-reachable. `sweep-root-causes.py` is invoked at `vulnhunter-fix/prompts/sweep.md:23` and `vulnhunter-fix/prompts/verify.md:511`; `references/remediation-rigor.md:119` states it "runs between validation and delivery for every VERIFIED finding." `_load_triage_sidecar` has exactly one caller, `sweep()` at `:283`, on that path.
- **Gate 2a (attacker-controlled?)**: `vuln_id` is read from `<results-dir>/*_result.json` (`sweep:125-134`), which is LLM/worker output. Per this partition's trust key, **model** output is "second-order untrusted: the model reads unauth/repo-controlled text, so its output inherits that taint" — the worker's inputs are the repo under fix and the GitHub issue body, both attacker-authorable (G2/G8: "any GitHub user who can open or comment on an issue"). Traced to origin: issue/repo text → worker LLM → `*_result.json` → `vuln_id`.
- **Gate 2b (sanitization?)**: **NONE.** `sweep:283` passes `finding.get("vuln_id", "")` straight through; `sweep:144-146` guards only truthiness (`if not triage_dir or not vuln_id`) and then does `triage_dir / f"{vuln_id}.json"`. `pathlib` `/` does not neutralize `..` or `/`, and an **absolute** `vuln_id` makes `pathlib` discard `triage_dir` entirely. No `VULN-\d+` narrowing, unlike `build_graph.py:67`. Sanitizer-sink match: no sanitizer exists at all.
- **Gate 3 (new capability?)**: The attacker gets a read of an arbitrary `*.json` file on the scanner host (`sweep:150`) whose `sink_symbol` value is then (a) used as the `grep` symbol in Pass 1 (`sweep:176-177`) and (b) reflected into the sweep summary JSON via `pass1_siblings`/`root_cause`, which `render_verification_table` surfaces in the PR body. The `_load_results` glob only ever reads `<results-dir>/*_result.json`, so no existing path already yields file reads outside `--triage-dir`. Bounded: only `.json` files, only the `sink_symbol` field is consumed, and a `json.JSONDecodeError` is swallowed at `:151-152` (so it also serves as a `.json`-file-existence oracle).
- **Entry Point**: `python3 scripts/sweep-root-causes.py --repo-root … --results-dir … --graph … --patterns … --out … --triage-dir …` (`prompts/verify.md:511`, `prompts/sweep.md:23`)
- **Data Flow**:
  GitHub issue body / repo file text (attacker-authored)
  → worker LLM → `<results-dir>/<name>_result.json`
  → `sweep-root-causes.py:127` `json.loads(p.read_text(...))`
  → `sweep-root-causes.py:283` `_load_triage_sidecar(triage_dir, finding.get("vuln_id", ""))`
  → `sweep-root-causes.py:146` **`path = triage_dir / f"{vuln_id}.json"`** *(no validation)*
  → `sweep-root-causes.py:147-150` `path.is_file()` → `json.loads(path.read_text(encoding="utf-8"))`
  → `sweep-root-causes.py:284` `sink = triage.get("sink_symbol")`
  → `sweep-root-causes.py:296` → `pass1_symbol(...)` → `:177` `grep_callers_of(Path(repo_root), bare)` and `:324,335` into the emitted sweep rows
- **Root Cause**: The identifier is treated as an opaque filename component with no shape validation, even though the codebase already defines and applies the correct constraint (`VULN_ID_RE`) in `build_graph.py`.
- **Exploitability**: Requires steering the worker LLM into emitting a traversal string in `vuln_id`, and the disclosure is narrow (`.json` files, `sink_symbol` only). Real but low-yield; primarily a missing-defence-in-depth gap that becomes serious if `--triage-dir` ever sits adjacent to sensitive JSON (tokens, `settings.local.json`).
- **Suggested fix**: Apply the same `VULN_ID_RE = re.compile(r"VULN-\d+", re.IGNORECASE)` narrowing used at `build_graph.py:67-71` before the path join, and assert `path.resolve().is_relative_to(triage_dir.resolve())`.

---

## Cross-class referrals

- `CROSS-CLASS (F-56b, /Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/scripts/sweep-root-causes.py:254, suspected class: LOG)` — `re.finditer(pat, text)` runs every routed pattern against every ≤1 MB repo file, **re-walked once per VERIFIED finding** (`sweep:296-300`, `pass2_pattern` is called inside the per-finding loop). Repo content is attacker-controlled; `re.error` is caught but catastrophic backtracking is not. CWE-1333 / CWE-400.

## Notes on non-findings worth recording

- `fallback.py:127` carries a `# nosec B603` with a comment asserting the inputs are safe. Verified independently: the assertion holds for `symbol_name` (`re.escape` at `:119`, argv list, no `shell=True`) but the comment's claim that `root_abs` "is a resolved Path" is true yet **insufficient** — resolution does not imply containment, which is the basis of VULN-INJ-SG10-001.
- No SQL, XML/XXE, LDAP, GraphQL/Elasticsearch/JQL, HTML/template rendering, redirect/navigation, code-eval/SSTI, or file-upload sinks exist anywhere in this partition's file scope (`build_graph.py`, `sweep-root-causes.py`, `graph/{build,fallback,config,query,schema}.py`). Confirmed by full reads of all seven files — the only external-effect sinks are `subprocess.run` (grep, git), `Path.read_text`/`read_bytes`, and `Path.write_text`.
