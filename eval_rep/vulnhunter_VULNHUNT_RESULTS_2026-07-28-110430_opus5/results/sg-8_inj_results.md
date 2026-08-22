# SG-8 — INJ trace results (fix intake + results parsing)

**Scope:** `vulnhunter-fix/scripts/parse_results.py`, `issue_intake.py`, `language-detect.py`, `preflight.py`, `_skill_bootstrap.py`
**Inputs assigned:** #64 (LLM-written README, **M**), #74 (GitHub issue body + `userContentEdits`, **U**/AP-B)
**Mode:** static read-only (Grep/Read only; no execution, no installs).

---

## Dispositions

| # | Disposition | Summary |
|---|---|---|
| 64 | **NO-MATCH (INJ)** + 1 non-INJ observation (OBS-1, ReDoS/quadratic regex) | README content reaches only regex parsing and `json.dumps` to stdout. No INJ sink in scope. |
| 74 | **SAFE (INJ)** — `results_dir` never reaches a filesystem/argv/URL sink in executable code; recon-lead CWE-22 hypothesis **not confirmed** for this path. Two out-of-scope/cross-class notes below. | |

---

## Input #64 — LLM-written README (`parse_results.py:329,373`)

**Entry point:** EP-10, `prompts/parse.md:29` → `python3 scripts/parse_results.py "$RESULTS_PATH"` (fork mode; `SKILL.md:356` confirms it is the fork/headless path — Gate 1 **passes**, production-reachable).

**Trace of `content` (`parse_results.py:329` `readme.read_text()`):**
- `parse_summary_table:56-72` → regex captures → dict fields only.
- `parse_finding_detail:80-126` → regex captures → dict fields only.
- `parse_code_smells:294-312` → `_extract_smell_section` / `_parse_smells_*` → dict fields only.
- `compute_vulnfix_key:34-43` → SHA-256 hash (terminal).
- `parse_results:356-365` → `json.dumps(..., indent=2)` to stdout (`:374`).

No branch of `content` reaches a path join, `subprocess`, `eval/exec`, template render, SQL, URL construction, or HTML output **inside the audited scope**.

**Recon-lead checks answered:**
- *"Does any capture get interpolated into a path?"* — **No.** The only path construction is `results_dir / "README.md"`, `/ "poc"`, `/ "exploit_tests"` (`:324,134,141,154,155`) — all constant segments joined to the CLI arg. `vuln_id` from the README is used in `find_related_files:130` only for a **substring comparison** against `f.name` (`:137,144`), never joined into a path.
- *"Into another regex?"* — **No regex injection.** Both dynamic patterns wrap the interpolated value in `re.escape`: `:81,87` (`re.escape(vuln_id)`, itself constrained to `VULN-\d+` by `:57`) and `:233` (`re.escape(label)`, from a hardcoded list at `:224-231`).
- *"Into argv?"* — not in this module; the JSON is consumed by the prompt layer. See CROSS-CLASS note X-1.
- *`results_path` / `f.name` → `iterdir` containment/symlinks* — `results_path` is `sys.argv[1]` (AP-C, the local operator, same privilege as running the binary) → **DESIGN-INTENT** for traversal purposes. `iterdir` (`:136,142,160,167`) does not follow directory symlinks and does not recurse; only `str(f)` is emitted, always lexically under `<results_dir>/poc` or `/exploit_tests`. `f.name` is never joined into a new path. See observation OBS-2 for the residual symlink-in-report-dir note.

**Disposition: NO-MATCH (#64)** — README content does not reach an INJ-class sink in scope.

### OBS-1 (non-INJ, Low) — quadratic/backtracking regexes over unbounded attacker-influenced README

Not a class in my group (no read/write/exec/disclosure capability — availability only), recorded because the partition brief asked for the ReDoS check. Reachable via AP-A (repo content steers the LLM that writes the README) in fork mode.

- `parse_results.py:80-90` — `rf'##\s*\[?{vuln_id}\]?[:\s]*(.+?)(?=\n##\s|\Z)'` with `re.DOTALL`. Lazy `.+?` under DOTALL expands to end-of-document at every `##` start position, re-evaluating the lookahead each step → **O(k·n)** per call, and `parse_finding_detail` is called once per confirmed finding (`:338`) → O(findings·k·n). A README with many `##` lines and no matching section is the worst case. Also `[:\s]*` overlaps the following `(.+?)`.
- `parse_results.py:232-235` — `rf"\*\*{label}\*\*\s*\|\s*([^\n|]+(?:\|[^\n|]+)*)\s*(?:\||$)"`: `[^\n|]+` (which matches spaces) followed by `\s*` is an ambiguous split → polynomial backtracking on long table cells; run once per label (7) per smell.
- `parse_results.py:56-63` — six lazy/greedy groups (`(.+?)`, `(CWE-[\d,\s\w/-]+?)`) anchored on `|`; bounded per line (no DOTALL) but polynomial in a single long line.

No timeout, no size cap on `readme.read_text()` (`:329`). Impact is a hung local parse step, not data access → **Low / availability only**. Fix would be a `re.DOTALL` section split on line boundaries plus an input-size guard.

### OBS-2 (informational) — `discover_all_vuln_files` emits paths without symlink resolution

`parse_results.py:159-171` lists `<results_dir>/poc` and `/exploit_tests` and emits `str(f)` for anything whose name matches `VULN-(\d+)`. In fork mode the results dir is a `git clone --depth 1` of a results repo (`prompts/parse.md:16`), so its contents are repo-controlled; a symlink named `VULN-001_poc.md` → `/etc/passwd` would be emitted as a `poc` path and read by the downstream phase (`prompts/parse.md:41`). `parse_results.py` itself only *lists* — it never opens these files — and the reading consumer is prompt markdown, which `_common.md`'s ignore list excludes. Recorded as informational, not a candidate; the containing `poc/` prefix is preserved so this is a symlink-follow (CWE-59) question at the consumer, not traversal here.

---

## Input #74 — GitHub issue body + `userContentEdits` (`issue_intake.py:56,93,143`)

**Attacker:** AP-B (anyone who can comment on/edit an issue). Gate 2a: **attacker-controlled**, confirmed.

**Trace of `markers.results_dir` (`issue_intake.py:40-42,82`):**
- Extraction regex `_RE_RESULTS_DIR = r"<!--\s*vulnhunt-results-dir:\s*([^\s<>]+)\s*-->"` (`:40`) — the field is documented as a "results-dir **basename**" (`:53`) but `[^\s<>]+` accepts `../../../etc`, `/abs/path`, `$(cmd)`, backticks, quotes, `%2e%2e`. **No containment or shape validation anywhere in the module.**
- Consumers, exhaustively grepped repo-wide (`grep -rn "results_dir\|intake.json" --include=*.py --include=*.sh`, tests excluded): the only in-module consumer is `enforce_homogeneity:143-165`, which uses it as a **set-tuple element and an f-string in a `ValueError` message** (`:153,160`). Terminal.
- Outside the module there is **no Python or shell consumer**. The only consumer is `prompts/parse_issues.md` (skill-prompt markdown — explicitly on `_common.md`'s never-report/never-trace ignore list), and even there it is used as a **JSON dict key** in the alias cache (`parse_issues.md:341,431-441`), *not* joined into a filesystem path.

**Recon-lead hypothesis result — NOT confirmed.** The `verify_extract.py` → `verify_resolve.py:249-252` gap (unbound marker → filesystem path) does **not** replicate here: `vulnhunt-results-dir` never becomes a path in this pipeline. The report path used downstream is derived from a *different* value (`Full report:` URL), see X-2.

**Disposition: SAFE (#74)** — `results_dir` reaches no INJ-class sink; the value is hash/dict-key/error-string only. Recommend hardening the regex to `[A-Za-z0-9._-]+` with an explicit "no separators, no `..`" check anyway (defense in depth against a future consumer that does join it), but there is no exploitable path today.

**Trace of `body` / `edits` (other fields):** `vulnfix_key` is `[0-9a-f]{16}`-constrained (`:34`) and `finding_id` is `VULN-\d{3}`-constrained (`:37`) — type-constrained, **SAFE**. `reconstruct_original:93-123` returns a string only; see X-3.

### X-1 — CROSS-CLASS (input #64, `prompts/parse.md` → downstream phases, suspected class: INJ, other partition)

`parse_results.py`'s stdout JSON carries fully attacker/LLM-influenced free-text fields (`title`, `location`, `root_cause`, `proposed_fix.*`, `files_to_change`). `_common.md`'s trust-boundary table already flags "LLM output → subprocess argv" at `run-gates.py:267-293` and `analyze_misses.py:262-280` (no schema validation, no `--` separator) — those sinks are outside SG-8's file scope. Flagging the producer→consumer link so the owning partition can join it: the values reaching those argv builders originate here, unvalidated.

### X-2 — Out-of-scope note (ignored-file sink), path traversal via `Full report:` URL

`prompts/parse_issues.md:359-362,412` splits the attacker-supplied `Full report:` URL on `/blob/` and joins the right-hand remainder to `$PUBLISH_CLONE` with **no `..` rejection and no containment check** (`REPORT_PATH="$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"`); only the *host* is allowlisted (`:370-380`), not the path. `README.md` is then read from that path (`:478`). This is CWE-22 in AP-B's reach, but the sink file is skill-prompt markdown, which `_common.md` instructs me to never report or trace through — recorded here as a note for the orchestrator only, **not** filed as a candidate.

### X-3 — CROSS-CLASS/dead-code note (input #74, `issue_intake.py:93-123`, suspected class: NAV/integrity)

`reconstruct_original` is documented as recovering "the closest available to the body at creation time" but returns `sorted_edits[0]["diff"]`, which the same docstring defines as "the body snapshot at that edit's **after-state**" (`:100-102`) — i.e. the body *after* the first edit, which is attacker-controlled if AP-B makes that first edit. Same "oldest edit is authoritative" assumption as `_body_reconstruct.py:81`.
**Gate 1 eliminates it:** grep across `--include=*.py --include=*.sh --include=*.md` (tests excluded) returns **zero production call sites** — the module docstring states it plainly (`:11-13`, "Currently unused — the v1 in-place flow trusts current bodies and skips edited ones"). **Dead code, not a vulnerability.** Flagged for the NAV agent in case a caller is added.

---

## Additional in-scope files (no assigned input, audited per brief)

- **`preflight.py`** — **SAFE.** Recon lead's CWE-59/CWE-22 hypothesis on the cwd `mkdtemp` + `rmtree` does **not** hold: `probe_dir` is the return value of `tempfile.mkdtemp(prefix=".vulnfix-probe-", dir=".")` (`:151`), i.e. an `O_EXCL`-created, unpredictable, 0700 real directory — not a glob, not a predictable name. `shutil.rmtree(probe_dir, ignore_errors=True)` (`:176`) targets exactly that handle, and `rmtree` refuses a symlinked root. No pre-planted symlink or directory in cwd can redirect the delete. All `subprocess` calls (`:71,90,106,154,190,199,228,232,245`) use constant argv lists with no `shell=True` and no user-controlled elements (`probe_dir` at `:155` is mkdtemp-generated, not user input). Takes no CLI args. No INJ sink.
- **`language-detect.py`** — **SAFE.** `argv[1]` is an operator-supplied repo root (AP-C). Target-tree contents reach only `Path.suffix.lower()` and a `Counter` (`:101-108`); **no file is opened, imported, or executed**, and no name is passed to a subprocess — extension/content dispatch cannot be steered into exec or import. `safe_walk_files` (`vulnhunter_fix/graph/config.py:96-133`) uses `rglob` + guarded `is_file()`; it *does* follow symlinks, but since nothing is read the only effect is an inflated language vote (`:113-116`) — no capability gained. Output is `json.dumps` of a value from the fixed `SUFFIX_MAP` enum plus signal strings.
- **`_skill_bootstrap.py`** — **NO-MATCH for INJ.** `os.execv(_VENV_PY, [_VENV_PY, *sys.argv])` (`:57`) — argv[0] is a path derived from `__file__`, not user input, and `sys.argv` is passed through positionally to the same script, so no argument injection is introduced by the re-exec. The real exposure (installed-skill-dir write access → arbitrary interpreter execution on import) is already recorded in `_common.md`'s trust-boundary table as a filesystem-write prerequisite; it is not an injection of attacker *data* into a command and requires a privilege the AP-A/AP-B profiles do not have. No new candidate.

---

## Absent-input analysis (mandatory)

- **#74, all three markers absent** — `extract_markers:64-77` **fails closed**: any missing marker raises `MarkerExtractionError` naming the missing ones. No fall-through, no default value. Not a CVB.
- **#74, `edits` absent/empty** — `reconstruct_original:105-106` returns `current_body` unchanged; missing `editedAt`/`diff`/non-str `diff` all raise `DiffApplyError` (`:108-122`). Fails closed. (Moot — dead code, X-3.)
- **#74, heterogeneous records** — `enforce_homogeneity:151` raises on empty input and `:162` raises on >1 distinct tuple. Fails closed. Note the tuple lowercases `owner`/`repo` but **not** `results_dir` (`:153`), so two issues differing only in marker case are treated as distinct scans → the run aborts (fail-closed direction). Not a bypass.
- **#64, README absent** — `parse_results:326-327` returns an `{"error": ...}` object rather than proceeding. Fails closed.
- **#64, sections/table absent** — `parse_summary_table` returns `[]`, `_extract_smell_section:197-198` returns `""`, `parse_finding_detail:92-93` returns `{}`. All degrade to empty, no default-permit behavior. Note `:333` filters on `status.lower() == "confirmed"`, so an absent/garbled status field **excludes** the finding (fail-closed for the fix pipeline; a suppression risk for completeness, but not a security bypass in my class group).

No conditional-validation-bypass candidates in this partition.

---

## Coverage statement

Both assigned inputs (#64, #74) have a disposition. All five in-scope files were read end to end. All consumers of `extract_markers` / `reconstruct_original` / `enforce_homogeneity` / `parse_results` were enumerated repo-wide before recording SAFE, per the "exhaust every consumer" rule. **Zero CANDIDATEs** filed from SG-8.
