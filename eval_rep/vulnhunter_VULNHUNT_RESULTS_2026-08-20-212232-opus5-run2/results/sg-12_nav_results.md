# SG-12 — NAV class-group trace results (installers & preflight)

**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment, parameter
pollution.
**Scope traced:** `install.sh`, `install.cmd`, `uninstall.sh`, `uninstall.cmd`,
`vulnhunter-fix/scripts/preflight.py`, `vulnhunter-fix/scripts/_skill_bootstrap.py`,
plus the shared graph modules those inputs reach
(`vulnhunter_fix/graph/config.py`, `build.py`, `fallback.py`, `query.py`).
**Threat model row:** G9 (`install.*`/`uninstall.*`) — app-layer auth `NONE`,
identity binding `NONE`, per-resource authz `NONE`. Baseline attacker capability:
"whatever local write access they already hold." G8 for `preflight.py`.

**Structural note (why NAV yields little here):** this partition has no network
listener, no session, no request body, no route/handler, no principal-scoped
resource, and no outbound identity or security-signal header. There is therefore
no CSRF surface, no DTO to mass-assign, no confused-deputy outbound call, and no
resource identifier selecting between principals. The NAV-relevant work in this
partition is (a) the Missing Auth Assessment for the all-NONE G9 row, (b) the
mandatory absent-input / conditional-validation-bypass analysis of the
`HOME`/`USERPROFILE` and env-var guards, and (c) the authorization-scope-selection
question for `check_backend_isolation()` and `_detect_in_place_root()`. All three
are worked below.

---

## Per-input dispositions

### H-33 — env `HOME` (guarded) — `install.sh:6-9`, `uninstall.sh:7-10`
**SAFE (H-33 — guard fails closed; value is not attacker-controlled).**

- `[ -z "${HOME:-}" ]` uses `${HOME:-}`, which normalises **both unset and empty**
  to the empty string, so the guard catches the unset case as well as the
  set-to-empty case. It `exit 1`s — fails **closed**. This is the correct shape;
  no conditional-validation bypass.
- Downstream, `HOME` only selects the parent directory
  (`SKILLS_PARENT="$HOME/.claude/skills"`, `install.sh:12`, `uninstall.sh:12`).
  Every leaf name is a **hardcoded literal** (`vulnhunt`, `vulnhunt-fix-verify`,
  `vulnhunter-fix` — `install.sh:80-84`, `uninstall.sh:15`), so `rm -rf "$dst"`
  (`install.sh:118`, `uninstall.sh:25`) and `rm -rf "$venv"` (`install.sh:55`)
  cannot be steered to an arbitrary path by any *inbound* input.
- Gate 2a: Phase 1 threat model explicitly lists `$HOME`/`$USERPROFILE` under
  **"Attacker does NOT control"**. An actor who can set `HOME` for the operator's
  shell already has the operator's environment, which subsumes anything this
  achieves (Gate 3 fails).
- No authorization decision is made from `HOME`; it is a destination, not a
  trust signal.

### H-34 — env `USERPROFILE` (guarded) — `install.cmd:7-10`, `uninstall.cmd:8-11`
**SAFE (H-34 — guard fails closed; value is not attacker-controlled).**

- Explicitly verified the absent-input case rather than assuming it: in a **batch
  file** (as opposed to the interactive prompt) an undefined `%VAR%` expands to
  the empty string, so `if "%USERPROFILE%"=="" ( ... exit /b 1 )` catches **unset**
  as well as set-to-empty. Parity with the POSIX `${HOME:-}` guard is preserved —
  this is *not* the classic `%VAR%`-stays-literal fail-open.
- Same reasoning as H-33 for the destinations: `SKILLS_PARENT` is
  `%USERPROFILE%\.claude\skills` (`install.cmd:14`, `uninstall.cmd:13`) and the
  three skill names are literals in the `for %%S in (...)` list (`install.cmd:22`,
  `uninstall.cmd:17`), so `rmdir /s /q "%dst%"` (`install.cmd:58,100`,
  `uninstall.cmd:20`) has no caller-steerable component.
- Gate 2a fails (operator environment, per Phase 1). Gate 3 fails.

*Note forwarded to LOG, not a NAV finding:* `install.cmd:56` tests `if exist
"%dst%\"` (directory form only), so a **file or symlink** already occupying
`%dst%` is not removed before `robocopy` runs. This is a robustness gap in
destination handling, not an authorization or identity decision.

### H-35 — `SCRIPT_DIR` from `$0` / `%~dp0` — `install.sh:11`, `install.cmd:12-13`
**NO-MATCH (H-35).** — with one CROSS-CLASS forward.

- `SCRIPT_DIR` feeds `SKILLS=(...)` source paths (`install.sh:81-83`), the
  `cp -R "$src" "$dst"` copy (`:122`), `git -C "$SCRIPT_DIR" rev-parse HEAD`
  (`:126`), and the closing hint (`:142`). All are consistently double-quoted;
  `%SCRIPT_DIR%` likewise (`install.cmd:41,71`).
- It is a *source* selector, never an authorization scope, identity, or
  security-signal value. No NAV sink is reached. Whoever controls `$0` is the
  person invoking the installer — the same principal the installer runs as, so
  Gate 3 fails independently.

- **CROSS-CLASS (H-35, `install.sh:65-70`, suspected class: INJ)** —
  `SCRIPT_DIR`-derived `$skill_dir` is interpolated into a **single-quoted Python
  string literal** inside the smoke-test `python -c` program:
  `sys.path.insert(0, '$skill_dir/scripts')`. A `'` anywhere in the expanded
  `$HOME/.claude/skills/vulnhunter-fix` path breaks out of the literal into
  attacker-chosen Python. Not attacker-controlled under this threat model
  (HOME-derived), so it is low-value, but it is a quoting-context defect that
  belongs to INJ, not NAV.

### H-36 — PATH lookup for `python3.11` / `py` — `install.sh:24-41`, `install.cmd:140-166`
**CROSS-CLASS (H-36, `install.sh:25,34-38` and `install.cmd:148-165`, suspected
class: INJ — CWE-426 untrusted search path).**

- `command -v python3.11` / `where py` resolve an interpreter **from `PATH`**, and
  the result is then executed (`"$py" -m venv "$venv"` at `install.sh:57`;
  `call %PYEXE% -m venv "%venv%"` at `install.cmd:106`) and used to run the smoke
  test (`install.sh:65`). The three absolute Homebrew/system fallbacks
  (`install.sh:29-31`) are only consulted **after** the `PATH` lookup, so `PATH`
  wins.
- This is an execution/search-path issue, not an authentication, authorization,
  identity, or trust-signal decision — it is not mine. Forwarded to INJ.
- For the record on the NAV question that could have applied: the interpreter
  choice does not select an authorization scope or a permission set, so
  "Authorization-Scope Selection" does not fire.

### H-37 — PyPI network fetch `graphifyy>=0.8.14,<0.9.0` — `install.sh:19,58,60`; `install.cmd:114,116,122`
**CROSS-CLASS (H-37, `install.sh:60` / `install.cmd:122`, suspected class: INJ —
CWE-494 download of code without integrity check / dependency confusion).**

Recorded with detail because the partition data marks this input's trust level as
**remote code** and it must not be lost at the class boundary:

- `"$venv/bin/pip" install --quiet --disable-pip-version-check "${VULNFIX_DEPS[@]}"`
  (`install.sh:60`) and the `install.cmd:122` equivalent resolve
  `jsonschema>=4.18` and `graphifyy>=0.8.14,<0.9.0` from **whatever index pip is
  configured to use**. There is no `--index-url`, no `--no-index`, no
  `--require-hashes`, and no hash-pinned requirements file anywhere in the repo
  (the pin is a *version range*, which constrains the version, not the artifact).
  `pip install` executes package build/install code, so this is arbitrary code
  execution at install time under the operator's account.
- Range pinning explicitly admits **any future 0.8.x release** of `graphifyy`, so
  a later compromised or transferred release is picked up on the next
  `./install.sh` with no operator action.
- Version-checking after the fact (`preflight.py:335-339`,
  `graph/config.py:20-22`) validates the *version string* the installed
  distribution reports about itself — it is a shape check on already-executed
  code, not an integrity control, and cannot satisfy Gate 2b for this sink.
- Why not NAV: no identity is asserted, no authorization scope is selected, no
  trust signal is forwarded. It is supply-chain integrity — INJ's territory.

### F-74 — env `VULNFIX_SKILL_REEXEC` — `scripts/_skill_bootstrap.py:61,66`
**SAFE (F-74 — the gated block is not a security control; guard is a loop-breaker,
not a validation).**

Evaluated specifically against the Conditional Validation Bypass rule, because the
shape (`os.environ.get("VULNFIX_SKILL_REEXEC") != "1"` gating a block) is exactly
the pattern that rule targets:

- The gated block (`_skill_bootstrap.py:58-78`) performs **interpreter selection**:
  re-exec under `<skill>/.venv/bin/python3` so cpython-3.11-ABI native modules
  resolve. Setting `VULNFIX_SKILL_REEXEC=1` externally suppresses the re-exec;
  the script then runs under the caller's own interpreter and either imports the
  deps successfully or raises `ModuleNotFoundError`. **No authentication, session
  validation, authorization, CSRF, or rate-limiting check is skipped** — the CVB
  rule enumerates security-critical blocks, and this is not one.
- The variable is set by the parent immediately before the exec (`:66`) precisely
  so the child does not loop. The guard fails *toward doing less*, and the thing
  it stops doing is a compatibility convenience.
- Gate 2a additionally fails: env vars are operator-supplied and Phase 1 places
  operator env outside the attacker's control for this row. Gate 3 fails — a
  local actor who can set the operator's env can set `PATH` and point at any
  interpreter directly.
- Companion-input pattern checked: no credential or validated value is consumed
  elsewhere conditional on this variable's presence. The sibling conditions at
  `:59-62` (`os.path.isfile(_VENV_PY)`, `_same_interpreter`, `sys.argv[0] != "-c"`)
  likewise gate only the re-exec.

### F-75 — env `GRAPHIFY_PARALLEL` — `vulnhunter_fix/graph/build.py:51`
**SAFE (F-75 — selects an execution strategy, not an authorization scope or
validation path).**

- `_graphify_parallel()` (`build.py:44-58`) maps the value to a boolean that
  decides whether `graphify.extract()` may spawn a `ProcessPoolExecutor`. Both
  outcomes run the **same** extraction over the same inputs with the same
  privileges; neither branch skips a check.
- Explicitly tested against "Authorization-Scope Selection": the selected value
  does not load a different policy, permission set, or config object, and there is
  no `skipValidation`-style property reachable from it. Failure of the parallel
  path degrades to the grep fallback (`build.py` `_try_graphify_build` returns
  `None`), which is a **confidence** downgrade recorded in the document
  (`confidence="low"`, `fallback.py:78`), not a silently skipped control.
- Gate 2a fails (operator env, per Phase 1).

### F-76 — env `ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MOONSHOT_API_KEY` (read-to-refuse) — `graph/config.py:24-30,69`; `preflight.py:305-353`
**SAFE (F-76 — the control is an operator-facing self-attestation; Gate 2a and
Gate 3 both fail).** Two sub-paths traced independently, plus one recorded
observation.

Sub-path (a) — `preflight.py:342-353` `check_backend_isolation()`: reads the five
names from its **own local copy** of `CLOUD_LLM_ENV_VARS` (`preflight.py:311-317`,
duplicated from `graph/config.py:24-30`) and calls `check(..., False, ...)`, which
increments `CHECKS_FAILED` (`preflight.py:33-40`) and drives `sys.exit(1)` at
`preflight.py:419`. This path **fails closed** — a set key aborts preflight.

Sub-path (b) — `graph/build.py` `_try_graphify_build()` calls
`config.check_backend_isolation()` (`config.py:63-70`) and, on violation, **logs a
warning and falls back to grep mode** rather than refusing. Verified this is the
documented contract (REQ-GRA-006 fallback semantics), and that the fallback is
*more* restrictive, not less: `fallback.py:74-88` emits `backend="grep"`,
`confidence="low"`, `edges=[]`. Degrading to a lower-confidence local-only backend
is not a bypass of an authorization decision.

Observation recorded, not raised as a candidate: the isolation control is a
**five-name denylist**, so it does not observe `ANTHROPIC_AUTH_TOKEN`,
`ANTHROPIC_BASE_URL`, `AWS_BEARER_TOKEN_BEDROCK`, `GOOGLE_API_KEY`,
`AZURE_OPENAI_API_KEY`, or any provider config file. Under the NAV rules this
would be an incomplete security control — but Gate 2a eliminates it: the env is
**operator-supplied** (Phase 1: "the TOML/JSON config and every CLI flag ... are
operator-supplied"), and the only party the control constrains is the operator
themself. Gate 3 also fails: an operator who wants a cloud backend can install a
different `graphify`, edit the tuple, or simply not run preflight. There is no
cross-principal boundary for the denylist to protect. Flagged here so a future
run with an operator-hostile threat model can re-open it.

### F-77 — `os.environ.copy()` + `GIT_TEMPLATE_DIR=""` — `preflight.py:209-215`
**SAFE (F-77 for NAV) — with one CROSS-CLASS forward.**

- `check_git_clone_writable()` copies the environment, sets `GIT_TEMPLATE_DIR=""`,
  and additionally passes `-c init.templateDir=` on the argv (`preflight.py:211,
  216-219`). Both settings *disable* git's hook-template copy — this is
  **hardening** (it prevents templated hooks from being planted into the probe
  repo), the opposite of a bypass. The probe repo is created under a
  `tempfile.mkdtemp(prefix=".vulnfix-probe-", dir=".")` and unconditionally
  `shutil.rmtree`'d in `finally` (`preflight.py:231-232`).
- No identity, credential, or trust signal is placed into the child environment,
  and nothing downstream makes an authorization decision from it.

- **CROSS-CLASS (F-77, `preflight.py:245-262`, suspected class: INJ —
  CWE-829/CWE-78)** — `_detect_in_place_root()` runs `git rev-parse
  --show-toplevel` and `git remote get-url origin` **inside the caller's CWD**,
  which in in-place mode is the untrusted target repository, with the full
  inherited environment and **without** `safe.directory` handling or
  `-c core.fsmonitor=` / `-c core.hooksPath=` / `-c core.pager=` neutralisation.
  A repo-controlled `.git/config` can therefore steer these invocations. The
  `GIT_TEMPLATE_DIR` hardening at `:211` protects only the probe at `:216`, not
  these two calls. Same exposure at `preflight.py:284-289,301-306`
  (`git diff --quiet`, `git worktree prune`). This is code execution from
  repo-controlled config — INJ, not NAV.

**NAV sub-analysis of the same function (Authorization-Scope Selection), recorded
as SAFE:** `_detect_in_place_root()` decides in-place vs fork mode from a
**substring test on the origin URL** — `if "github" not in origin.lower(): return
None` (`preflight.py:261-262`). That is a weak host check by construction:
`https://evil.example/github/x.git`, `git@github.attacker.tld:x/y.git`, and
`https://not-github.example/a` all satisfy it, while a legitimate GitHub Enterprise
host that omits the token does not. I evaluated it as a scope selector and it does
**not** clear the bar for a candidate: the only consequences of the True branch are
(1) skipping the fork-mode `check_git_clone_writable` probe (`preflight.py:414-416`)
and (2) running `git diff --quiet` + `git worktree prune` against `top`
(`preflight.py:284-306`). No credential is scoped by it, no destination is chosen
from it, and no data is sent anywhere — `preflight.py` makes **no network calls at
all** (docstring `preflight.py:5-8`, confirmed: the only `subprocess` targets are
local `git`/`gh`/`claude` invocations). Gate 3 fails: the attacker gains nothing
they do not already have by being the repo. Recorded so that if this predicate is
ever reused to select a *push target*, a *credential*, or an *upload host*, it is
re-opened immediately — as a host allow-list it is unfit for that purpose.

### F-78 — target-repo file bytes / lines — `graph/fallback.py:55-108`, `graph/config.py:69-...`
**DESIGN-INTENT (F-78 — analysing untrusted repository content is the tool's
declared function; no NAV sink reached).** — with one CROSS-CLASS forward.

- Trace: `iter_source_files()` / `safe_walk_files()` (`config.py:69-120`) walk the
  target repo; `fallback.py:45-72` reads each file and regex-matches definition
  lines into `Node` records; those become a `GraphDocument` with
  `backend="grep"`, `confidence="low"`, `edges=[]` (`fallback.py:74-88`).
  `_enclosing_symbol()` (`fallback.py:96-113`) reads file text and walks backward
  for a definition line.
- Checked the security-signal-spoofing angle deliberately, since graph output does
  influence downstream reachability reasoning: a hostile repo can shape its own
  source so `grep_callers_of()` returns no callers and a finding looks
  unreachable. This does **not** qualify as a NAV candidate — the manipulated
  signal is *about the attacker's own code*, the attacker's Phase 1 baseline
  already includes "control every byte of file content", and no cross-principal
  trust decision is derived from it. Gate 0 (core design purpose) and Gate 3 both
  eliminate.
- `grep_callers_of()` (`fallback.py:115-133`) verified safe at its own sink:
  `symbol_name` is `re.escape`'d into the pattern, the pattern is passed as a
  **list** argv element positioned after `-E`, and `shell=` is not used —
  no argv or shell injection, and no NAV relevance.

- **CROSS-CLASS (F-78, `fallback.py:126-130`, suspected class: LOG)** —
  `subprocess.run([...grep...], timeout=30)` over a caller-supplied `root` with
  `-rIin` and no depth or size bound; a repo crafted for pathological recursion
  or file count consumes the full timeout on every symbol query. Availability,
  not authorization.

### F-79 — on-disk `graph.json` cache — `graph/query.py:33-36`, `graph/build.py:88-100`
**SAFE (F-79 — the cache path is not attacker-writable, and the affected helpers
have no production caller).**

Traced as a second-order store per the shared iteration rules rather than stopping
at the store boundary:

- **Writers.** `_save_cache()` (`build.py:99-101`) writes to a path supplied by
  `build_or_load`'s caller. **Readers.** `_load_cache_if_valid()`
  (`build.py:88-97`) and `load_graph()` (`query.py:33-36`) — the latter is a bare
  `json.loads` → `GraphDocument.from_dict` with **no** JSON-Schema validation,
  which is the shape that would matter if the file were attacker-writable.
- **Gate 2a — it is not.** The cache location is
  `Path(work_root)/repo_name/"cache"/"graph.json"`
  (`config.py:56-61`), rooted at the tool's own work directory, never inside the
  scanned repo. I grepped the whole `vulnhunter-fix` tree for
  `cache_dir_for_repo` / `graph_path_for_repo` / `load_graph` and found **only the
  definitions plus `tests/`** — zero production call sites, so Gate 1 also
  eliminates these two helpers as unreferenced.
- The one production reader of a graph file is `scripts/sweep-root-causes.py:264`,
  `_load_graph(Path(args.graph))` — path from an **operator-supplied CLI flag**,
  which Phase 1 places outside attacker control. `build_or_load`/`build_graph`
  (`build.py:316,334`) rebuild from source and gate reuse on a SHA-256
  `content_hash` over sorted file contents (`build.py:65-85`) plus a
  `schema_version` equality check (`build.py:94-97`), so a stale or mismatched
  file is discarded rather than trusted.
- Consequently no attacker-reachable write path exists into the store, and the
  missing schema validation in `load_graph()` has no attacker-controlled input to
  act on. Recorded as a hardening note for whoever later wires
  `graph_path_for_repo` into a repo-relative location: validate before
  `from_dict`.

---

## Mandatory absent-input analysis (all inputs, NAV)

Per the shared rules, each input that gates a security-critical block was
re-examined for its **omitted** case:

| Input | Omitted-case behaviour | Verdict |
|---|---|---|
| `HOME` (`install.sh:6`, `uninstall.sh:7`) | `${HOME:-}` normalises unset→empty; `exit 1` | **fails closed** |
| `USERPROFILE` (`install.cmd:7`, `uninstall.cmd:8`) | batch expands undefined `%VAR%` to empty; `exit /b 1` | **fails closed** |
| `VULNFIX_SKILL_REEXEC` (`_skill_bootstrap.py:61`) | absent → re-exec *happens* (the more-correct path); block is not a security control | not a CVB |
| `GRAPHIFY_PARALLEL` (`build.py:51`) | absent → platform default; same work either way | not a CVB |
| Cloud-LLM API keys (`config.py:69`, `preflight.py:344`) | absent → isolation check **passes**, which is the intended and safe direction | not a CVB |
| `.venv` interpreter missing (`_skill_bootstrap.py:59`) | dev-flow no-op by design; deps resolve or import fails loudly | not a CVB |
| `git` absent (`preflight.py:243`, `install.sh:126`) | `_detect_in_place_root` returns `None` → fork-mode probe runs instead, so a check still executes; `.installed-from` write is `\|\| true` best-effort metadata | not a CVB |
| `SKILL.md` missing (`install.sh:101-110`, `install.cmd:44-53`) | `vulnhunt` → hard `exit 1`; others → explicit skip | **fails closed** for the required skill |

No conditional-validation-bypass candidate found. Companion-input pairs were
checked as well (`VULNFIX_SKILL_REEXEC` × `.venv` presence; API keys ×
`GRAPHIFY_PARALLEL`): in no pair is a credential or validated value consumed
unconditionally while its validation is gated on the companion's presence.

## Missing Auth Assessment (G9/G8 all-NONE rows)

Applying the NAV class file's all-NONE decision procedure to every entry point in
this partition:

- `install.sh` / `install.cmd` / `uninstall.sh` / `uninstall.cmd` — **not a
  finding**. These are *self-service initiation*: the caller **is** the subject.
  They read from the checkout the caller invoked them from and write only to the
  caller's own `$HOME/.claude/skills/{vulnhunt,vulnhunt-fix-verify,vulnhunter-fix}`.
  No resource is scoped to a distinct principal, and no bearer-less identifier is
  used as an access-control token. Requiring authentication for a user to install
  software into their own home directory would be meaningless.
- `preflight.py` — **not a finding**. It is a *health/status* entry point: it
  prints pass/fail for local dependency, resource, and filesystem checks and exits
  0/1 (`preflight.py:378-423`). It reads no cross-principal resource, mutates
  nothing outside a self-cleaning temp probe (`preflight.py:206-232`) plus
  `git worktree prune` on the caller's own repo, and makes no network call.

## Post-trace audit: authorization-helper coverage (mandatory)

Grepped this partition's modules for the helper shapes the class file names
(`Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize*`) and for
decorator/guard forms. **No authorization helper is defined anywhere in this
partition**, so the structural test — "a handler that omits the helper while its
siblings invoke it" — has no positive baseline to compare against and produces no
candidate. Concretely:

- `preflight.py`'s sibling set is `check_python`, `check_git`, `check_gh_cli`,
  `check_claude_cli`, `check_graphifyy`, `check_backend_isolation`,
  `check_jsonschema`, `check_memory`, `check_disk_space`,
  `check_git_clone_writable`, `check_in_place_mode`. Every one is an
  **environment capability probe**; none authenticates or authorizes a caller, so
  none is an outlier. `check_in_place_mode` returning early when `top is None`
  (`preflight.py:277-278`) was examined as a possible skipped-guard: the block it
  skips is a working-tree-cleanliness/UX check, not a security control, and the
  fork-mode branch runs a different probe in its place.
- The installers have no handler structure at all — one linear flow per script.

## Summary

| Input | Disposition |
|---|---|
| H-33 `HOME` | SAFE — guard fails closed (`${HOME:-}` covers unset); destinations are literals; Gate 2a fails |
| H-34 `USERPROFILE` | SAFE — batch-file `%VAR%` expands empty when unset, so guard fails closed; Gate 2a fails |
| H-35 `SCRIPT_DIR` | NO-MATCH (NAV) + CROSS-CLASS(INJ) `install.sh:65-70` python `-c` quote context |
| H-36 PATH interpreter lookup | CROSS-CLASS(INJ, CWE-426) `install.sh:25,34-38`; `install.cmd:148-165` |
| H-37 PyPI fetch `graphifyy` | CROSS-CLASS(INJ, CWE-494) `install.sh:60`; `install.cmd:122` — unpinned artifact, range admits any future 0.8.x |
| F-74 `VULNFIX_SKILL_REEXEC` | SAFE — gates interpreter selection, not a security control; not a CVB |
| F-75 `GRAPHIFY_PARALLEL` | SAFE — execution strategy only; both branches identical in privilege |
| F-76 cloud-LLM API keys | SAFE — preflight fails closed; build.py degrades to lower-confidence backend; denylist incompleteness eliminated at Gate 2a/3 (operator-only boundary) |
| F-77 `os.environ.copy()`+`GIT_TEMPLATE_DIR=""` | SAFE (hardening) + CROSS-CLASS(INJ, CWE-829) `preflight.py:245-262,284-306` git-in-untrusted-CWD |
| F-78 target-repo bytes/lines | DESIGN-INTENT (Gate 0/Gate 3) + CROSS-CLASS(LOG) `fallback.py:126-130` unbounded grep |
| F-79 `graph.json` cache | SAFE — cache path not attacker-writable; `load_graph`/`graph_path_for_repo` have zero production callers (Gate 1) |

**NAV candidates: 0.** No CSRF, IDOR, auth-bypass, conditional-validation-bypass,
identity-spoofing, confused-deputy, security-signal-spoofing, mass-assignment, or
parameter-pollution finding in SG-12. The partition's genuine risk — unpinned
remote code fetched by `pip install` at install time (H-37) — is forwarded to INJ
with full detail rather than dropped at the class boundary.

**Forwarded:** 3 CROSS-CLASS(INJ) — H-35, H-36, H-37, F-77; 1 CROSS-CLASS(LOG) — F-78.

**Watch items for future runs (not findings today):** the five-name cloud-LLM
denylist (`graph/config.py:24-30`, duplicated at `preflight.py:311-317`) and the
`"github" in origin` substring host test (`preflight.py:261`). Both are unfit as
security boundaries and are only benign because no cross-principal boundary
currently depends on them.
