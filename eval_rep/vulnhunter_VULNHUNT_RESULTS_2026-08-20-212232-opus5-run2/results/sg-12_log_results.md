# SG-12 — LOG class trace results (installers & preflight)

Class group: Race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow.
Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Static analysis only.

## Disposition table (all 8 assigned inputs resolved)

| # | Input | Disposition |
|---|---|---|
| H-33 | env `HOME` (guarded) | SAFE |
| H-34 | env `USERPROFILE` (guarded) | SAFE |
| H-35 | `SCRIPT_DIR` from `$0` / `%~dp0` | SAFE (LOG); CROSS-CLASS note (INJ) |
| H-36 | PATH lookup for `python3.11` / `py` | DESIGN-INTENT |
| H-37 | PyPI network fetch `graphifyy>=0.8.14,<0.9.0` | **CANDIDATE** (VULN-L01) |
| F-74 | env `VULNFIX_SKILL_REEXEC` | SAFE |
| F-75 | env `GRAPHIFY_PARALLEL` | SAFE |
| F-76 | env `ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MOONSHOT_API_KEY` | SAFE |
| F-77 | `os.environ.copy()` + `GIT_TEMPLATE_DIR=""` | SAFE |
| F-78 | target-repo file bytes/lines | **CANDIDATE ×2** (VULN-L02, VULN-L03) |
| F-79 | on-disk `graph.json` cache | **CANDIDATE ×2** (VULN-L04, VULN-L05) + CROSS-CLASS(NAV) |

---

## Candidates

### [VULN-L01] Bundled venv deps installed from PyPI with no integrity verification
- **Input**: H-37 — PyPI network fetch of `graphifyy>=0.8.14,<0.9.0` and `jsonschema>=4.18`
- **Class**: CWE-494 (Download of Code Without Integrity Check) / CWE-1357 (unpinned 3rd-party component)
- **Severity**: Medium
- **Location**: `install.sh:19,58,60`; `install.cmd:114,116,122`
- **Gate 0**: Installing runtime deps is intended. The *absence of integrity
  verification* is not a feature — Gate 0 does not exempt it.
- **Gate 1**: Reachable. `build_vulnfix_venv` is called unconditionally from the
  install loop (`install.sh:132-134`, `install.cmd:77-82`) for the
  `vulnhunter-fix` skill. Production path, not test-only.
- **Gate 2a**: The bytes executed come from whoever resolves the PyPI name
  `graphifyy` at install time. Threat model G9 explicitly names this actor
  ("a local user with write access to `$HOME/.claude/skills` **or to
  PyPI-resolvable dependency names**").
- **Gate 2b**: None. No `--require-hashes`, no lockfile, no `--index-url`
  pin, no `--only-binary`, no `--no-deps`. `pip install` executes arbitrary
  `setup.py`/build-backend code from the resolved sdist. The range
  `>=0.8.14,<0.9.0` still admits any future 0.8.x publish. The smoke test
  (`install.sh:65-74`) *imports* the freshly installed package, so even a
  wheel-only payload executes.
- **Gate 3**: New capability — arbitrary code execution in the operator's user
  context at install time. The host runs the agent with the operator's GitHub
  and Anthropic credentials (threat model G3/G4), so this is credential theft,
  not just local exec. G9's stated baseline is "whatever local write access
  they already hold"; PyPI-name control is not local write access.
- **Entry Point**: G9 — `./install.sh` / `install.cmd`
- **Data Flow**: `install.sh:19` `VULNFIX_DEPS` -> `:60` `"$venv/bin/pip" install "${VULNFIX_DEPS[@]}"` -> arbitrary remote build/`__init__` code -> `:65-70` `import graphify` (second execution)
- **Root Cause**: Version-range dependency resolution with no hash pinning or
  index pinning in an installer that runs on the machine holding the tool's
  credentials.
- **Exploitability**: Requires control of the `graphifyy` distribution (or of a
  higher-priority index in the operator's pip config). No user interaction
  beyond a normal install/update.

### [VULN-L02] Cubic-backtracking ReDoS in the Java fallback function-declaration regex
- **Input**: F-78 — target-repo file bytes/lines
- **Class**: CWE-1333 (Inefficient Regular Expression Complexity) / CWE-400
- **Severity**: Medium
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:28` (pattern), applied at `fallback.py:59`
- **Gate 0**: Parsing scanned-repo source is the tool's purpose; hanging on a
  crafted file is not. Not exempt.
- **Gate 1**: Reachable. `fallback.py:59` is inside `build_fallback_graph`,
  called from `build.py:build_graph` -> `build.py:326 build_or_load` ->
  `scripts/build_graph.py:127`, which `prompts/plan.md:72` invokes as a
  mandatory Phase-2 rigor action on every run. Fallback fires whenever
  graphify is absent, isolation env vars are set (`build.py:103-111`), or
  `graphify.detect/extract` raises.
- **Gate 2a**: Yes. Content of the repository under fix — "repo-controlled,
  adversarial by definition" per the partition trust key. Any `.java` file in
  the target repo reaches this line.
- **Gate 2b**: None. No line-length cap, no file-size cap, no regex timeout,
  no `regex`-module timeout. `text.splitlines()` (`fallback.py:58`) means a
  file with no newline is one arbitrarily long "line".
- **Gate 3**: New capability — an unauthenticated repo author wedges the
  remediation pipeline indefinitely with a single small file. Measured on
  CPython 3 with input `"public " + " "*N + "x"`:

  | N | time |
  |---|---|
  | 500 | 0.44 s |
  | 1000 | 3.65 s |
  | 2000 | 29.3 s |

  8x per doubling — O(N^3). N = 8000 (an 8 KB line) is ~30 minutes; N = 50000
  is days. The 30 s `subprocess` timeout in `grep_callers_of` does not apply
  here — this is in-process `re.match`.
- **Entry Point**: G1/G7/G8 — any repo the skill is pointed at
- **Data Flow**: repo file bytes -> `config.py:118 root.rglob("*")` -> `config.py:91 iter_source_files` -> `fallback.py:45,55 path.read_text()` -> `fallback.py:58 splitlines()` -> `fallback.py:59 pat.match(line)` with `CALL_PATTERN_LANG["java"]`
- **Root Cause**: `^\s*(?:public|private|protected|static)?\s*[\w<>,\s]+\s+(\w+)\s*\(`
  chains three overlapping quantifiers over whitespace — `\s*`, `[\w<>,\s]+`,
  `\s+` — so a non-matching whitespace run is re-split cubically.
- **Exploitability**: Trivial. One `.java` file containing
  `public` + several thousand spaces + any non-`(` character. The other
  patterns in `CALL_PATTERN_LANG` and `_ENCLOSING_FN_RE` (`fallback.py:87-90`)
  were measured linear and are not affected.

### [VULN-L03] Unbounded whole-file reads over an attacker-controlled repo
- **Input**: F-78 — target-repo file bytes
- **Class**: CWE-400 (Uncontrolled Resource Consumption — unbounded allocation)
- **Severity**: Low
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:55`, `fallback.py:100`; also `build.py:76-78` (`p.read_bytes()`)
- **Gate 0**: Reading source files is intended; reading them without any size
  bound is the defect.
- **Gate 1**: Same production path as VULN-L02. `_enclosing_symbol`
  (`fallback.py:100`) is additionally reached per grep hit from
  `grep_callers_of` (`fallback.py:148`), which `query.py:159` and
  `sweep-root-causes.py:177` call.
- **Gate 2a**: Yes — repo-controlled file content and file count.
- **Gate 2b**: None. `read_text` / `read_bytes` with no `st_size` check.
  `config.py:96-133 safe_walk_files` guards `OSError` but imposes no size or
  count limit. `_content_hash` (`build.py:76`) additionally re-reads every
  source file on every invocation.
- **Gate 3**: New capability — memory exhaustion / OOM-kill of the fix process
  from a repo containing one multi-GB file with a supported suffix. Distinct
  from VULN-L02 (different sink, different fix: a size cap vs. a bounded regex).
- **Entry Point**: G1/G7/G8
- **Data Flow**: repo files -> `config.py:118 rglob` -> `fallback.py:45` -> `fallback.py:55 read_text()` (whole file resident, plus `splitlines()` list)
- **Root Cause**: No per-file or aggregate size ceiling on the source walker.
- **Exploitability**: Straightforward but low impact — self-limited DoS of a
  developer-invoked tool.

### [VULN-L04] Graph cache accepts an attacker-plantable `graph.json` (content hash is not an authenticity check)
- **Input**: F-79 — on-disk `graph.json` cache
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity); LOG "Cache/State Isolation Failure"
- **Severity**: High
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/build.py:84-95` (`_load_cache_if_valid`), reached from `build.py:326-336` (`build_or_load`)
- **Gate 0**: Caching is intended. Treating a *freshness* key as an
  *authenticity* control is not.
- **Gate 1**: Reachable. `scripts/build_graph.py:123-127` computes
  `cache_dir = work_dir / "cache"`, `graph_path = cache_dir / "graph.json"`,
  then calls `build_or_load`. `prompts/plan.md:71-75` documents the in-place
  work-dir as **`<repo>/.vulnhunter-fix/`** — i.e. *inside the target
  repository*, which the attacker authored.
- **Gate 2a**: Yes. In in-place mode the cache path is inside the repo under
  fix. The repo author ships `.vulnhunter-fix/cache/graph.json` in the tree.
- **Gate 2b**: The only gates are `data.get("content_hash") != expected_hash`
  (`build.py:92`) and a `schema_version` equality check (`build.py:94`).
  `_content_hash` (`build.py:72-81`) is an unkeyed SHA-256 over the repo's
  own source files in sorted order — **the repo author can compute it
  themselves**, because every input to it is their own content. There is no
  MAC, no signature, and no owner/permission check on the cache file.
  Note `.json` is not in `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`), so
  the planted cache file does not perturb its own hash.
- **Gate 3**: New capability — the attacker chooses the call graph the
  remediation and verification phases reason over. Concretely: plant a graph
  with `backend:"ast"`, `confidence:"high"`, and `edges: []`.
  `build_graph.py:76-77` then emits `callers_of_sink: []` into the triage
  sidecar; `build_graph.py:89` stamps `confidence:"high"` so no
  `(grep_fallback)` annotation is required; `validate-verification.py:159,215`
  checks the verification table's column 7 against that same empty
  `callers_of_sink`, so "All call sites covered?" passes vacuously while a
  real vulnerable caller is left unfixed. This is audit/verification-integrity
  subversion, and the attacker cannot achieve it by any other cited path —
  they cannot otherwise suppress a finding (threat model, G2/G8 baseline:
  "does **not** grant them ... suppressing a finding").
- **Entry Point**: G8 — `scripts/build_graph.py` during Phase 2 (Plan)
- **Data Flow**: attacker-committed `<repo>/.vulnhunter-fix/cache/graph.json` -> `build_graph.py:125-127` -> `build.py:331 _load_cache_if_valid` -> `build.py:95 GraphDocument.from_dict` -> `build_graph.py:164 GraphQuery(doc)` -> `build_graph.py:76 query.callers_of()` -> triage sidecar `callers_of_sink` -> `validate-verification.py:159,215`
- **Root Cause**: The cache's integrity key is derived entirely from
  attacker-supplied content, so it proves the cache is *current* but says
  nothing about who produced it. Compounded by siting the cache inside the
  untrusted repository in in-place mode.
- **Exploitability**: Requires only committing one file to the repo the skill
  is pointed at, plus running the same public hash function locally. No race,
  no timing, single attempt.

### [VULN-L05] `sweep-root-causes.py` loads `graph.json` with no validation at all
- **Input**: F-79 — on-disk `graph.json` cache
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/sweep-root-causes.py:112-118` (`_load_graph`), consumed at `:264,:293`
- **Gate 0**: Same as VULN-L04.
- **Gate 1**: Reachable — `sweep-root-causes.py:264` `graph = _load_graph(Path(args.graph))`
  is on the mandatory sweep path (`references/sweep-algorithm.md:13`,
  `prompts/verify.md`). Production script.
- **Gate 2a**: Yes — `--graph` points at the same in-repo
  `.vulnhunter-fix/cache/graph.json` in in-place mode.
- **Gate 2b**: **None whatsoever.** Unlike `build.py:92-94`, `_load_graph`
  performs no `content_hash` comparison and no `schema_version` comparison —
  it returns `json.loads(path.read_text())` verbatim. A stale or planted graph
  is accepted even when the repo content has since changed.
- **Gate 3**: New capability — the attacker controls the symbol set the
  root-cause sweep anchors on, so sibling instances of the same vulnerability
  class are never enumerated and the sweep reports complete. Separate finding
  from VULN-L04: fixing `_load_cache_if_valid` would not fix this call site
  (it does not go through `build_or_load`), and the correct fix here is
  different (validate, or take the document from `build_or_load` instead of
  re-reading the file).
- **Entry Point**: G8 — sweep phase
- **Data Flow**: planted `graph.json` -> `sweep-root-causes.py:114 json.loads` -> `:264` -> `:293` symbol-pass anchoring
- **Root Cause**: A second, independent reader of the graph cache that skipped
  even the freshness check the first reader has.
- **Exploitability**: Same prerequisite as VULN-L04 but strictly easier — no
  hash needs to be computed.

---

## CROSS-CLASS

- **CROSS-CLASS (F-79, `vulnhunter-fix/vulnhunter_fix/graph/query.py:42` and `:159`, suspected class: NAV)** —
  `GraphQuery.__init__` sets `self._source_root = Path(doc.root_dir).resolve()`
  when no `source_root` argument is passed, and `build_graph.py:164` constructs
  it exactly that way (`GraphQuery(doc)`). `root_dir` is a plain string read
  out of the possibly-planted `graph.json` (`build.py:95` / `schema.py:120`).
  With `backend:"grep"` and `root_dir:"/"` (or `"$HOME/.ssh"`), `query.py:159`
  passes that path to `grep_callers_of`, which at `fallback.py:127-131` runs
  `grep -rIin ... <attacker-chosen absolute path>` and returns matching file
  paths plus enclosing symbol names into the triage sidecar. Path confinement
  / out-of-repo read — NAV territory. Within my class it is also a CWE-400
  amplifier (filesystem-wide grep), but bounded by the 30 s timeout at
  `fallback.py:130`, so I am not raising it separately as a LOG candidate.

- **CROSS-CLASS (H-35, `install.sh:65-70`, suspected class: INJ)** —
  `"$py" -c "... sys.path.insert(0, '$skill_dir/scripts') ..."` interpolates
  `$skill_dir` into a single-quoted Python string literal. `skill_dir` is
  `$SKILLS_PARENT/$name` = `$HOME/.claude/skills/vulnhunter-fix`, so a `'` in
  `$HOME` breaks out into Python code. Recording as CROSS-CLASS only and with
  low confidence: the partition threat model states "Attacker does **NOT**
  control ... `$HOME`/`$USERPROFILE`", so Gate 2a fails for the INJ agent too.
  Flagged for completeness, not as a finding.

- **CROSS-CLASS (H-35, `install.cmd:106`, suspected class: INJ)** —
  `call %PYEXE% -m venv "%venv%"` leaves `%PYEXE%` unquoted, but `find_python`
  (`install.cmd:140-166`) only ever assigns it from the hardcoded literals
  `py -3.11`, `python3.13`, `python3.12`, `python3.11`, `python`. Not
  attacker-influenced. Noted, not a finding.

---

## SAFE / DESIGN-INTENT dispositions (with reasons)

- **SAFE (H-33, env `HOME`)** — Emptiness-guarded at `install.sh:6-9` and
  `uninstall.sh:7-10` before any `rm -rf` derives from it, which is the stated
  hazard. Traced forward to `SKILLS_PARENT` (`install.sh:12`), `dst`
  (`:96`), `rm -rf "$dst"` (`:118`), `cp -R "$src" "$dst"` (`:122`) and
  `uninstall.sh:12,20-26`: all quoted, none reach a LOG-class sink (no crypto,
  no allocation sizing, no counter, no cache key). Not attacker-controlled per
  the partition threat model.
- **SAFE (H-34, env `USERPROFILE`)** — Same shape, guarded at `install.cmd:7-10`
  and `uninstall.cmd:8`. `SKILLS_PARENT` (`install.cmd:14`) -> `dst` (`:42`) ->
  `rmdir /s /q "%dst%"` (`:58`), quoted throughout. No LOG sink.
- **SAFE (H-35, `SCRIPT_DIR`)** — `install.sh:11` resolves it via
  `cd "$(dirname "$0")" && pwd`, so it is an existing absolute path by
  construction; `install.cmd:12-13` uses `%~dp0` with the trailing separator
  stripped. Consumers are `cp -R`, `git -C`, and the `SKILLS` array — no LOG
  sink. See CROSS-CLASS notes above for the INJ observations.
- **DESIGN-INTENT (H-36, PATH lookup for `python3.11` / `py`)** —
  `find_python` (`install.sh:24-41`, `install.cmd:140-166`) resolves an
  interpreter through `command -v` / `where`, i.e. the operator's `PATH`.
  Anyone who can prepend to the operator's `PATH` already has code execution
  in that shell, so no trust boundary is crossed (Gate 3: same outcome already
  available). Candidate interpreters are hardcoded literals; the absolute
  fallbacks (`install.sh:29-31`) are root-owned system paths. No LOG sink.
- **SAFE (F-74, env `VULNFIX_SKILL_REEXEC`)** — `_skill_bootstrap.py:61` reads
  it only as a `!= "1"` loop guard and `:66` sets it. Setting it to `1`
  suppresses the re-exec, which causes an ABI mismatch and a plain
  `ModuleNotFoundError` (see the module docstring, lines 9-13) — a
  functionality failure, not a security-control bypass. It gates no
  authentication, authorization, or validation block, so the absent-input
  analysis yields nothing: absent means "do the re-exec", the safer branch.
  Value never reaches a LOG sink.
- **SAFE (F-75, env `GRAPHIFY_PARALLEL`)** — `build.py:51-56` lowercases and
  strips the value and compares it against fixed allow-lists
  (`"1"/"true"/"yes"` and `"0"/"false"/"no"`), returning a `bool`; anything
  else falls through to the platform default at `:56`. The bool reaches
  `graphify.extract(..., parallel=...)` (`build.py:145`) as a type-constrained
  flag. No allocation size, counter, or cache key derives from it, and it does
  not participate in `_content_hash`.
- **SAFE (F-76, `ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MOONSHOT_API_KEY`)** —
  Read-to-refuse only. `config.py:64-70 check_backend_isolation` tests
  `env.get(name)` for truthiness and returns the list of **names**, never the
  values; `preflight.py` `check_backend_isolation` does the same. Traced both
  consumers of that name list: `build.py:106-111` logs the joined *names* via
  `log.warning`, and preflight's `check()` embeds the *names* in its message.
  Explicit CWE-532 check performed — no secret value is logged, formatted, or
  written to any artifact. Absent-input analysis: when the vars are absent the
  isolation check *passes*, which is the intended fail-closed direction (the
  check exists to detect their presence). Noted but not a finding:
  `build.py:103-111` degrades to grep fallback rather than aborting when
  isolation is violated, whereas `preflight.py` hard-fails — a
  strictness inconsistency with no attacker input behind it.
- **SAFE (F-77, `os.environ.copy()` + `GIT_TEMPLATE_DIR=""`)** —
  `preflight.py:209-210` copies the environment and *blanks*
  `GIT_TEMPLATE_DIR`, and the command at `:211-214` additionally passes
  `-c init.templateDir=` — belt and braces, both directions disabling the
  hook-template copy that would otherwise execute templated hooks. This is a
  hardening measure, not a sink. The probe directory comes from
  `tempfile.mkdtemp(prefix=".vulnfix-probe-", dir=".")` (`:208`), which creates
  a fresh 0700 directory with a random suffix — no predictable-path or
  symlink-race window. `argv` is a list, no shell. `timeout=15` bounds it.
