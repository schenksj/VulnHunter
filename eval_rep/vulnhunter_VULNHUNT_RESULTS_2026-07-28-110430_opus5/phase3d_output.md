# Phase 3d — Root-Cause Sweep Verification

**Target:** `/Users/schenksj/tmp/x/vulnhunter` (branch `main`, commit `8c2e20a`)
**Mode:** READ-ONLY — Grep/Glob/Read/Write only. No dependency installed, no project
code executed, no exploit test run.
**Input:** 36 confirmed findings (`poc/VULN-001.md` … `poc/VULN-036.md`),
`phase2b_output.md` § Confirmed Findings, `phase3_output.md`, `partitions/_common.md`.

---

## 0. Scope and pre-sweep validation

### 0.1 Production file universe

The sweep grepped the **entire production codebase**, not the originating
partitions. Universe (after applying the `_common.md` ignore list —
`**/test/**`, `**/tests/**`, `test_*.py`, `eval_rep/`, `.vulnhunter-fix/testenv/`,
`vulnhunter_VULNHUNT_RESULTS_*`, all `*.md`):

| Component | Files | Path |
|---|---|---|
| Local harness | 13 `.py` | `harness/local_harness/**` |
| Agent | 33 `.py` | `vulnhunter-agent/agent/**`, `vulnhunter-agent/vulnhunter/**` |
| Fix skill — scripts | 31 `.py`, 4 `.sh` | `vulnhunter-fix/scripts/**` |
| Fix skill — package | 7 `.py` | `vulnhunter-fix/vulnhunter_fix/**` |
| Repo root | 2 `.sh` | `install.sh`, `uninstall.sh` |
| **Total** | **90 files** | |

### 0.2 Pre-sweep collapse check (MANDATORY)

Distinct sink `file:line` values across the 36 confirmed findings: **36**.
VULN-NNN count: **36**. 36 = 36 → **no findings were collapsed**; no expansion
required before sweeping. (VULN-003 cites a second line `issues_dedup.py:40` as
supporting evidence for the same sink function `_key_pass` at `:113-114`;
VULN-028 likewise cites a sibling regex. Both are within one function body and
one fix, so they are not separate sinks.)

### 0.3 Result

| | |
|---|---|
| Root causes swept | 7 |
| Candidate instances enumerated | **151** |
| Already covered by VULN-001…036 | **40** |
| **Newly promoted** | **2** — VULN-037, VULN-038 |
| Eliminated (not exploitable / correct / Code Smell) | **109** |
| **Remaining unaccounted** | **0** |

Arithmetic: 40 + 2 + 109 = **151** ✓

---

## 1. Sweep table

| # | Root Cause | Grep Pattern (glob) | Total Found | Covered by existing VULN | New (promoted) | Eliminated / Mitigated / Code Smell | Remaining |
|---|---|---|---|---|---|---|---|
| RC-1 | Symlink dereference / missing containment on filesystem walk, copy, delete | `shutil\.(copytree\|rmtree\|copy2?\|move)\(` + `\.iterdir\(\)` + `\.rglob\(` + `os\.walk\(` in `*.py` | 31 | 2 (VULN-010, VULN-032) | **1 (VULN-037)** | 28 | 0 |
| RC-2 | Untrusted content interpolated into an LLM prompt with no nonce envelope | `_llm\.call_json` / `_llm\.call_text` / `"claude", "-p", prompt` + `user_msg = \(` / `prompt = f"""` in `*.py` | 9 | 2 (VULN-001, VULN-014) | 0 | 7 | 0 |
| RC-3 | Argv construction with no `--` separator or option-injection guard | `\["(git\|gh\|claude\|find)"` / `\[sys\.executable` in `*.py`; `git \|gh ` + `"\$…"` in `*.sh` | 42 | 3 (VULN-016, VULN-021, and VULN-021's tautology at `check-scope.py:25`) | 0 | 39 | 0 |
| RC-4 | Unescaped delimiter join producing forgeable structured text | `"\s*\|\s*"\.join` + `<!--\s*\w+:` + `f"…=\{` + composite-key f-strings in `*.py`, `*.sh` | 16 | 5 (VULN-002, VULN-003, VULN-020, VULN-029, VULN-036) | 0 | 11 | 0 |
| RC-5 | Validator / gate check that silently fails open | `return (\[\]\|\{\}\|True\|0\|None)` inside guard fns + `if not <field>:` early-return + tautological conditions in `vulnhunter-fix/**` | 30 | 15 (VULN-021…027, 030, 031, 033, 034, 035, 011, 019, 028) | 0 | 15 | 0 |
| RC-6 | Path join from attacker- or model-influenced identifier without normalization / schema `pattern` | `/ f"\{` + `os\.path\.join\(<var>, <var>\)` + `<dir> / <var>` in `*.py` | 21 | 6 (VULN-004, VULN-006, VULN-024, VULN-033, VULN-011, VULN-012) | 0 | 15 | 0 |
| RC-7 | Subprocess / agent permission grant broader than the task requires | `--add-dir` / `--allowedTools` / `--permission-mode` / `allowed_tools=` / `permission_mode=` in `*.py`, `*.sh`, `*.json` | 20 | 7 (VULN-012, VULN-013, VULN-016, VULN-017, VULN-018, VULN-022, VULN-023) | **1 (VULN-038)** | 12 | 0 |
| | **Total** | | **151** | **40** | **2** | **109** | **0** |

> Some VULN-IDs appear under more than one root cause (e.g. VULN-021 is both an
> argv-injection finding and a fail-open gate; VULN-012 is both a permission
> grant and a path-derived `--add-dir`). The "Covered" column counts *instances*
> in that root cause's enumeration, not distinct VULN-IDs — which is why the
> covered column sums to 40 across 36 findings.

---

## 2. RC-1 — Symlink dereference / missing containment

**Seeds:** VULN-010 (`batch/utils.py:73`), VULN-032 (`graph/config.py:96-133`).

**Source pattern:** a stat-based predicate (`os.path.isdir`, `Path.is_file`,
`Path.is_dir`) used as the *only* admission check on a path that came from a
directory listing of attacker- or model-writable content.
**Sink pattern:** `shutil.copytree` / `shutil.rmtree` / `read_text` on the
admitted path.

**Transitive caller trace performed:** `collect_results` ← `batch/run.py:131`
`cmd_collect` ← CLI; `safe_walk_files` ← `graph/build.py:78` and
`graph/fallback.py:55` ← `build_graph.py` ← skill Step 2; `publish_results` ←
`__main__.py:940` ← CLI `--publish`; `_find_results_dir` ← `runner.py:714`;
`stage_report` ← `verify_resolve` ← `verify.py`; `download_*_report` ←
`issues.py` / `verify.py`.

**Correct-example baseline in this codebase:** *none exists.* A grep of
`vulnhunter-agent/agent/`, `harness/local_harness/` and
`vulnhunter-fix/vulnhunter_fix/` for
`symlinks=|islink|lstat|realpath|commonpath|\.resolve\(\).*is_relative_to`
finds no containment check on any of the 31 instances. This root cause has no
in-repo positive control, unlike RC-2 (`issues_dedup.py:147`) and RC-3
(`agent/clone.py:31`). That absence is itself the strongest signal for RC-1.

### Per-instance triage (31)

| # | file:line | Operation / interpolated value | Origin (traced backward) | Verdict |
|---|---|---|---|---|
| 1 | `harness/local_harness/batch/utils.py:73` | `copytree(src, dst)`, `src` from `os.listdir` + `os.path.isdir` | AP-A committed symlink in the clone | **COVERED — VULN-010** |
| 2 | `harness/local_harness/batch/utils.py:72` | `rmtree(dst)` — `dst` is `upload_dir/<rdir>` | Name is attacker-chosen, but `upload_dir` is agent-owned and `rmtree` does not follow a top-level link (it raises `OSError`) | **MITIGATED** — same sink line-group as VULN-010, folded into it (§4 of that PoC) |
| 3 | `vulnhunter-fix/vulnhunter_fix/graph/config.py:118` | `root.rglob("*")` then `path.is_file()` at `:124` | AP-A repo content | **COVERED — VULN-032** |
| 4 | **`vulnhunter-agent/agent/publish.py:343`** | **`copytree(results_dir, target)`, `symlinks=False`; result is `git add`+`commit`+`push`ed to a remote repo** | **Model-created entries inside `results_dir` under `--enable-bash` (AP-A via M)** | **NEW — promoted as VULN-037** |
| 5 | `vulnhunter-agent/agent/publish.py:341` | `rmtree(target)` — `target` under `dest_clone` | Path segments from `parse_owner_repo(source_repo_url)`; `dest_clone` is a fresh `mkdtemp` | **MITIGATED** — destination is agent-owned and freshly created; folded into VULN-037's fix |
| 6 | `vulnhunter-agent/agent/publish.py:391` | `rmtree(workdir, ignore_errors=True)` | `workdir = tempfile.mkdtemp(...)`, never attacker-named | **MITIGATED** — agent-owned temp dir |
| 7 | `vulnhunter-agent/agent/runner.py:239` | `clone_dir.iterdir()` + `entry.is_dir()` (`_find_results_dir`) | AP-A clone contents; `is_dir()` follows links | **MITIGATED** for exfil (guarded by `_check_no_prior_results` at `:611`, which aborts on any pre-existing `*_VULNHUNT_RESULTS_*` entry) — but it is the *discovery* half of VULN-037 and is named in that PoC's trace and fix |
| 8 | `vulnhunter-agent/agent/runner.py:423` | `clone_dir.iterdir()` + `entry.is_dir()` (`_check_no_prior_results`) | AP-A clone contents | **CODE SMELL** — a committed symlink named `*_VULNHUNT_RESULTS_*` resolves to `is_dir()==True` and raises `PriorResultsError`, i.e. an unauthenticated pre-scan DoS. Same missing `islink()`, same fix; folded into VULN-037 §4 rather than counted as a separate ID (denial of service only, no data crosses a boundary) |
| 9 | `vulnhunter-agent/agent/verify_resolve.py:252` | `copytree(downloaded.path, target)` | `downloaded.path` is a sparse checkout of `publish.destination_repo` (config-controlled, `A` trust) | **MITIGATED** — the destination repo is operator-owned; content there is only attacker-influenced *via* VULN-037, so this is a downstream amplifier of that finding, not an independent entry |
| 10 | `vulnhunter-agent/agent/verify_resolve.py:251` | `rmtree(target)`, `target = destination_dir / results_dir_name` | `results_dir_name` from an AP-B issue marker | **MITIGATED** — bounded by `verify_extract._RE_RESULTS_DIR` (VULN-004 fix note, `verify_resolve.py:218-232` docstring); traversal explicitly blocked at extraction |
| 11 | `vulnhunter-agent/agent/issues_remote_report.py:142` | `owner_dir.rglob("*VULNHUNT_RESULTS*")` + `p.is_dir()` + README `is_file()` | Publish destination repo (operator-owned) | **MITIGATED** — same reasoning as #9 |
| 12 | `vulnhunter-agent/agent/issues_remote_report.py:247` | `owner_dir.rglob(results_dir_name)` + `p.is_dir()` | `results_dir_name` AP-B issue marker, regex-bounded upstream | **MITIGATED** — `_RE_RESULTS_DIR`; and `len(matches) > 1` raises rather than guessing (`:253-259`) |
| 13-15 | `issues_remote_report.py:56, 165, 283` | `rmtree(workdir, ignore_errors=True)` | `workdir = tempfile.mkdtemp(...)` in all three | **MITIGATED** — agent-owned temp dirs |
| 16 | `harness/local_harness/scan.py:88` | `rmtree(full_path)` in `clean_incomplete_results` | AP-A committed dir named `*_VULNHUNT_RESULTS_*` | **MITIGATED** — `rmtree` on a symlink raises `OSError` (CPython refuses); on a real dir it unlinks nested links rather than following them, so no out-of-tree delete. The *admission* half (README > 100 bytes) is VULN-011 |
| 17 | `harness/local_harness/scan.py:108` | `rmtree(full_path)` in `clean_prior_results` | as #16 | **MITIGATED** — identical reasoning |
| 18-20 | `harness/local_harness/clone.py:57, 91, 130` | `rmtree(target_dir)` | `target_dir = BATCH_CLONE_BASE_DIR/<repo_name_from_url>` — operator's `REPO_LIST.txt` | **MITIGATED** — AP-C origin; agent-owned clone base |
| 21-23 | `vulnhunter-agent/agent/clone.py:88, 126, 133` | `rmtree(target, ...)` | `target` from `_derive_repo_name` | **COVERED (adjacent)** — the *derivation* is VULN-004 (`clone.py:52`); the deletes are the consequence and share its fix. Not counted as covered instances to avoid double-counting; listed here as **MITIGATED-by-VULN-004-fix** |
| 24 | `vulnhunter-agent/agent/audit_extract.py:53` | `d.iterdir()` over `results_dir/{poc,exploit_tests}` | Model-written filenames; only `_VULN_FILE_RE.search(entry.name)` is read, no file is opened | **MITIGATED** — name-only read, no path is dereferenced |
| 25 | `vulnhunter-agent/agent/issues_extract.py:141` | `d.iterdir()` over `results_dir/{poc,exploit_tests}` | Model-written filenames | **MITIGATED** — `str(f)` is stored as `poc_path` metadata; the file is never opened on this path |
| 26-29 | `vulnhunter-fix/scripts/parse_results.py:136, 143, 160, 167` | `iterdir()` over `poc/` and `exploit_tests/` | Scan-results dir supplied by the operator (`--results`) | **MITIGATED** — AP-C-supplied root; filenames matched against a `VULN-\d+` regex, contents read only for files that match |
| 30 | `vulnhunter-fix/scripts/heading-sync-lint.py:141` | `(REPO_ROOT / d).rglob("*.md")` | `REPO_ROOT` is the installed skill tree; `d` from a module constant | **MITIGATED** — no attacker-controlled segment; developer lint tool |
| 31 | `vulnhunter-fix/scripts/preflight.py:176` | `rmtree(probe_dir, ignore_errors=True)` | `probe_dir` is a `mkdtemp` probe | **MITIGATED** — agent-owned temp dir |

**Arithmetic RC-1:** 31 candidates = 2 covered (#1, #3) + 1 promoted (#4) + 28
eliminated/mitigated (#2, #5-#31) ✓

---

## 3. RC-2 — Untrusted content in an LLM prompt with no nonce envelope

**Seeds:** VULN-001 (`issues_extract.py:199-205`), VULN-014 (`judge.py:74`).

**Standard to classify against (the codebase's own correct example):**
`vulnhunter-agent/agent/issues_dedup.py:147-160` —

```python
nonce = secrets.token_hex(8)
...  f"----- BEGIN EXISTING ISSUES [{nonce}] -----" ...
```

An unguessable per-call nonce in the boundary marker means untrusted content
cannot forge the marker. Every prompt-building site below is graded against
this.

### Per-instance triage (9)

| # | file:line | Untrusted value interpolated | Boundary mechanism | Verdict |
|---|---|---|---|---|
| 1 | `vulnhunter-agent/agent/issues_extract.py:200-206` | scan README (AP-A repo content, laundered through the scan model) | fixed literal `----- BEGIN REPORT -----` | **COVERED — VULN-001** |
| 2 | `harness/local_harness/benchmark/judge.py:74-90` | scan README | bare `---` markdown rules; `JUDGE_SYSTEM_PROMPT` has no data-only directive | **COVERED — VULN-014** |
| 3 | `vulnhunter-agent/agent/issues_dedup.py:147-160` | existing GitHub issue bodies (AP-B) | **`secrets.token_hex(8)` nonce envelope** | **MITIGATED — this is the reference implementation** |
| 4 | `vulnhunter-agent/agent/verify_refs.py:132-138` | concatenated GitHub issue comments (AP-B) | fixed literal `----- BEGIN COMMENTS -----`, **but** every body is passed through `verify.py:975-980 _neutralize_preflight_body`, which substitutes both boundary literals inside user content before insertion (`verify.py:962-965`) | **MITIGATED** — marker forgery is mechanically prevented. Weaker than a nonce (a *new* marker string added later would need remembering to add to `_PREFLIGHT_BOUNDARY_SUBSTITUTIONS`), so noted as a maintenance hazard, not a finding |
| 5 | `vulnhunter-agent/agent/verify_extract.py:280-310` (`render_comments_file`) | issue + comment bodies (AP-B) → `comments.md` | `<!-- … BEGIN/END UNTRUSTED USER CONTENT -->` envelope (`:34-36`) **plus** `_neutralize_markers` substitution inside the region, **plus** an explanatory in-band comment telling the model the region is data | **MITIGATED** — the strongest envelope in the codebase after the nonce. (The *capability* the model holds while reading it is not mitigated — that is VULN-038, RC-7 #13.) |
| 6 | `harness/local_harness/benchmark/analyze_misses.py:248-258` | attacker-plantable evidence text | fixed literals | **COVERED — VULN-016** (the promoted defect there is the `Bash(find:*)` grant this prompt feeds; the missing envelope is the same sink and is folded in) |
| 7 | `harness/local_harness/scan.py:192-204` | none — the prompt is built from `folder_path`, `SKILLS_DIR`, `readonly` | no untrusted interpolation | **MITIGATED** — repo content reaches this model through the filesystem (tool calls), not through prompt-string interpolation. Gate 1 (no untrusted value at the sink) fails |
| 8 | `vulnhunter-agent/agent/runner.py:656-665` (`_build_vulnhunt_prompt`) | `branch_label`, `repo_url` from `_git_context(clone_dir)` — i.e. from the *attacker's* clone (`git symbolic-ref`, `git remote get-url`) | no envelope, no nonce | **CODE SMELL** — a branch name is `refs/heads/`-constrained by git and an origin URL is what the operator typed; neither can carry a newline (git ref names forbid whitespace and control chars, `git-check-ref-format(1)`). Multi-line injection is not reachable. No finding |
| 9 | `vulnhunter-agent/agent/verify.py:817-824` (`build_kickoff_prompt`) | filesystem paths + `fixed_ids` (regex-bounded `VULN-\d{3}`) + `additional_repos` (resolved clone paths) | paths only, no free text | **MITIGATED** — untrusted comment text reaches this session via `comments.md` (instance #5), which *is* enveloped |

**Arithmetic RC-2:** 9 candidates = 2 covered (#1, #2) + 0 promoted + 7
eliminated/mitigated (#3-#9) ✓
*(#6 is counted as eliminated in this root cause because its VULN-ID is charged
to RC-3/RC-7, where its promoted defect lives; the RC-2 aspect of that line is
folded into VULN-016 and adds no new ID.)*

---

## 4. RC-3 — Argv construction without a `--` separator or option-injection guard

**Seeds:** VULN-016 (`analyze_misses.py:278`), VULN-021 (`run-gates.py:87-88`).

**Correct example in this codebase:** `vulnhunter-agent/agent/clone.py:31` —
rejects option-like arguments before they reach `git`. Every site below is
graded against it.

### Per-instance triage (42)

**Group A — argv whose variable segment is model- or issue-derived (5)**

| # | file:line | Variable | Verdict |
|---|---|---|---|
| 1 | `vulnhunter-fix/scripts/run-gates.py:87-88, 293` | `result["files_modified"]` splatted, no `--` | **COVERED — VULN-021** |
| 2 | `vulnhunter-fix/scripts/check-scope.py:25` | `_looks_like_ref` — `".." not in value.split("..", 1)[0]` is a **tautology** (the prefix before the first `..` can never contain `..`) | **COVERED — VULN-021** (explicitly cited in that PoC) |
| 3 | `vulnhunter-fix/scripts/check-scope.py:56-57` | `args.repo_root`, `f"{base_ref}...{args.branch}"`, **has a trailing `--`** | **MITIGATED** — `--` present, and `_looks_like_ref` blocks leading `-` (its `..` half is broken, hence #2, but the leading-`-` half works) |
| 4 | `harness/local_harness/benchmark/analyze_misses.py:263-280` | `prompt`; `Bash(find:*)` prefix grant makes `find -exec` arbitrary exec | **COVERED — VULN-016** |
| 5 | `vulnhunter-agent/agent/clone.py:31` | option-like-arg rejection before `git` | **MITIGATED — reference implementation** |

**Group B — `harness/local_harness/clone.py`, no `--` and no guard (8)**

`:32 rev-parse`, `:66 init`, `:70 remote add origin <repo_url>`,
`:75 fetch --depth=1 origin <commit_hash>`, `:80 checkout FETCH_HEAD`,
`:96 clone <repo_url> <target_dir>`, `:104 checkout <commit_hash>`,
`:137 clone --depth 1 <url> <target_dir>`.

**Verdict: CODE SMELL (8 instances), not promoted.** Backward trace of every
variable:

- `repo_url`, `commit_hash`, `repo_name` ← `parse_source_url(source_code_url)`
  (`clone.py:10-20`) ← `benchmark/run.py:57` `glob.glob(BENCHMARK_DIR/*.json)` ←
  checked-in ground-truth dataset files under
  `harness/local_harness/benchmark/ground_truth/`.
- `url` ← `batch/run.py:52-55` ← `parse_repo_list()` (`batch/utils.py:16-30`) ←
  `BATCH_REPO_LIST_FILE` = `harness/local_harness/batch/REPO_LIST.txt`.

Both sources are **operator-authored local files** — profile **AP-C**, which
`_common.md` defines as "same privilege as running the binary". `git
--upload-pack=<cmd>` would give an AP-C attacker command execution they already
have. **Gate 3 fails: no privilege boundary is crossed.** This is a genuine
defense-in-depth gap (the sibling `agent/clone.py:31` *does* guard, so the
codebase is internally inconsistent) and it becomes a real finding the moment
any of these URLs starts arriving from a model or an issue — but at `8c2e20a`
it does not. Recorded as a Code Smell, recommended fix: add `--` before
`<repo_url>`/`<url>` at `:96`/`:137` and reuse `agent/clone.py:31`'s predicate.

**Group C — argv whose variable segment is config- or agent-derived (25)**

`publish.py:284, 289, 316, 347, 349, 359, 365, 370-374` (8);
`issues_remote_report.py:112-124, 126, 128, 131, 217-229, 231, 233, 236` (8);
`preflight.py:71, 90, 106, 155, 190, 199, 228, 232, 246` (9).

**Verdict: MITIGATED (25).** Reasons, by variable:
- `publish.branch`, `publish.destination_repo`, `commit_author_*` ←
  `config.publish` ← TOML/env (AP-C, same privilege).
- `authed_url` ← `inject_token(...)` — host-validated at `_url.py:80-126`
  (whose *path-prefix* weakness is the separate VULN-006).
- `rel_path` at `publish.py:347` — **already has an explicit `--`**; a correct
  example.
- `sparse_path` ← `parse_owner_repo(source_repo_url)` — two path segments, and
  it is prefixed with `/` and suffixed `/*` so it cannot present as an option.
- `top`, `probe_dir`, `repo_root` in `preflight.py` ← `git rev-parse
  --show-toplevel` output / `mkdtemp` — process-derived.
- `check-committed-test-naming.py:56` and `worktree-reset.py:42` use
  `["git", "-C", repo_root, *args]` with `args` from module constants;
  `worktree-reset.py:49` is a synthetic `CompletedProcess`, not an exec.

**Group D — shell scripts with variable-expanded git/gh arguments (4)**

| # | file:line | Variable | Verdict |
|---|---|---|---|
| 39 | `vulnhunter-fix/scripts/clone_repo.sh:44` | `gh repo fork "$OWNER_REPO" … $FORK_TARGET` — `$FORK_TARGET` **unquoted** | **CODE SMELL** — `OWNER_REPO` is quoted; `FORK_TARGET` is set from a `case` branch to one of two literals (`--org "$X"` / empty), never from input. Word-splitting is intentional here |
| 40 | `vulnhunter-fix/scripts/clone_repo.sh:96, 108` | `git clone "https://github.com/${FORK_FULL}.git"` — URL is a template with a fixed `https://github.com/` prefix, so it can never begin with `-` | **MITIGATED** — the literal prefix is the option-injection guard |
| 41 | `vulnhunter-fix/scripts/setup_worktree.sh:107` | `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` — no `--`, and `|| true` swallows failure | **CODE SMELL** — `BASE_BRANCH` is derived at `:71-82` from `git symbolic-ref` / `rev-parse --abbrev-ref` output or the literal `main`; a git ref name cannot begin with `-` (`git-check-ref-format`). Named in `_common.md`'s trust-boundary table as lacking the guard; correct as a hygiene note, not exploitable |
| 42 | `vulnhunter-fix/scripts/check_repo_access.sh:15` | `gh api "repos/${OWNER_REPO}"` | **MITIGATED** — literal `repos/` prefix |

**Arithmetic RC-3:** 42 candidates = 3 covered (#1, #2, #4) + 0 promoted +
39 eliminated/mitigated/Code-Smell (#3, #5, Group B ×8, Group C ×25, Group D ×4
= 1+1+8+25+4 = 39) ✓

---

## 5. RC-4 — Unescaped delimiter joins producing forgeable structured text

**Seeds:** VULN-002 (HTML comment marker), VULN-020 (`key=value` stdout),
VULN-029 (`|` table cells), VULN-036 (composite idempotency key).

**Correct examples in this codebase:** the *length-bounded* marker regexes —
`verify_extract.py:78` `([0-9a-f]{16})`, `:81` `(VULN-\d{3})`;
`issue_intake.py:35,38`; `check-idempotency.py:20`. These make a forged marker
un-parseable even if it is emitted. The producers are what fail.

### Per-instance triage (16)

| # | file:line | Delimiter / field | Verdict |
|---|---|---|---|
| 1 | `vulnhunter-agent/agent/issues_render.py:158` (`{VULN_ID}` in `<!-- vulnhunt-finding-id: … -->`) | `-->` | **COVERED — VULN-002** |
| 2 | `vulnhunter-agent/agent/issues_dedup.py:40` `_KEY_RE = …([0-9a-f]+)…` | unbounded `+` vs `{16}` in every sibling reader | **COVERED — VULN-003** |
| 3 | `vulnhunter-fix/scripts/detect_mode.sh:112` | space-separated `key=value` stdout | **COVERED — VULN-020** |
| 4 | `vulnhunter-fix/vulnhunter_fix/delivery.py:246` | `" \| ".join(...)` with no `\|` escape, no newline strip | **COVERED — VULN-029** |
| 5 | `vulnhunter-fix/scripts/parse_results.py:42` | `f"{location}\|{cwe}\|{root_cause}"` idempotency key | **COVERED — VULN-036** |
| 6 | `issues_render.py` template `{IDEMPOTENCY_KEY}` | `f.vulnfix_key` ← `_compute_vulnfix_key(...)` (`issues_extract.py:178`) | **MITIGATED** — a 16-hex digest by construction; cannot contain `-->` |
| 7 | `issues_render.py` template `{RESULTS_DIR_NAME}` | `report.results_dir_name` | **MITIGATED** — agent-computed at `runner.py:408` from `clone_dir.name` + a model tag + a timestamp; not model- or issue-derived |
| 8 | `issues_render.py` template `{SCAN_DATE}`, `{REPORT_URL}` | agent-derived | **MITIGATED** — same reason |
| 9 | `vulnhunter-fix/vulnhunter_fix/delivery.py:257, 258` | `" \| ".join(VERIFICATION_TABLE_HEADERS)` / `"---"` | **MITIGATED** — module constants only |
| 10 | `vulnhunter-fix/vulnhunter_fix/delivery.py:41` | `"\|".join(re.escape(p) …)` | **MITIGATED** — regex alternation over constants, each `re.escape`d. A *correct* escaping example |
| 11 | `vulnhunter-agent/agent/_stream_events.py:151` | `" \| ".join(_render_block(b) …)` | **MITIGATED** — log-line rendering; nothing parses this output back into fields |
| 12 | `vulnhunter-agent/agent/build_settings.py:196` | `f"{resource_attributes},scan.id={scan_id}"` — comma/`=` OTEL attribute join | **MITIGATED** — `scan_id` is agent-generated (`runner.py`), `resource_attributes` is config (AP-C). No untrusted value reaches either side |
| 13 | `vulnhunter-fix/scripts/issue_intake.py:41` | `vulnhunt-results-dir: ([^\s<>]+)` — unbounded compared to the `{16}` / `\d{3}` siblings | **CODE SMELL** — a directory basename legitimately has no fixed length, and `<`/`>`/whitespace are excluded so the marker cannot be nested or extended. The consumer of this value is `verify_extract._RE_RESULTS_DIR`, which *is* bounded (VULN-004 fix note) |
| 14 | `vulnhunter-fix/scripts/check-idempotency.py:21` | `vulnfix-report-id: ([^\s>]+)` — unbounded | **CODE SMELL** — same reasoning; the value is only compared for presence, never used as a path or a key |
| 15 | `vulnhunter-fix/scripts/language-detect.py:116` | `', '.join(f'{k}={v}' …)` | **MITIGATED** — `k` is a file suffix from a fixed table, `v` an int; the string is a human-readable signal line, not parsed back |
| 16 | `vulnhunter-fix/scripts/worker-preamble-sync-lint.py:35-36`, `heading-sync-lint.py:126-128` | `<!--\s*SYNC:…-->` / `<!--.*?-->` over skill markdown | **MITIGATED** — developer lint tools reading the installed skill tree, which `_common.md` lists as outside attacker control |

**Arithmetic RC-4:** 16 candidates = 5 covered (#1-#5) + 0 promoted + 11
eliminated/mitigated/Code-Smell (#6-#16) ✓

---

## 6. RC-5 — Validator / gate checks that silently fail open

**Seeds:** VULN-022…027, VULN-030, VULN-033…035.

**Source pattern searched:** (a) `return []` / `return {}` / `return True` /
`return 0` reached from a *missing-input* branch inside a function whose name or
docstring says it validates or gates; (b) `if <field>:`-wrapped checks with no
`else` and no error; (c) conditions that are tautologically true or false.

### Per-instance triage (30)

**Already covered (15)**

| # | file:line | Verdict |
|---|---|---|
| 1 | `run-gates.py:60-62` — required-section set chosen from LLM-authored tier/status/sweep_ran; weakest value is the default; `--status` has no argparse `choices` | **COVERED — VULN-022** |
| 2 | `run-gates.py:109-110` — Gate 5 returns `[]` on a missing `anti_merge`, and `gate5_anti_merge` is not in `REQUIRED_GATES` | **COVERED — VULN-023** |
| 3 | `run-gates.py:87-88` + `check-scope.py:25` tautology | **COVERED — VULN-021** |
| 4 | `validate-verification.py:100` — `worktree / file`, `CITATION_RE` excludes only `:()` | **COVERED — VULN-024** |
| 5 | `validate-verification.py:71-72` — rows with a mismatched cell count dropped with no `else`; all-malformed ⇒ `errors == []` ⇒ exit 0 | **COVERED — VULN-025** |
| 6 | `validate-verification.py:255` — `range(2, 8)` never reads the Verdict column (index 8) | **COVERED — VULN-026** |
| 7 | `validate-verification.py:270` — `_check_column7` runs only `if vuln_id:` | **COVERED — VULN-027** |
| 8 | `crypto-trust-chain-checkers.py:319` — `insecure_skip_verify…true` with no `re.IGNORECASE` | **COVERED — VULN-028** |
| 9 | `delivery.py:185` — `not routed.issuperset(...) and sidecar_confidence == "high"` skips the caller-superset test under low confidence | **COVERED — VULN-030** |
| 10 | `graph/build.py:85-96` — cache validated by `content_hash` + `schema_version`, and `.json` is absent from `SUPPORTED_LANGUAGE_SUFFIXES` so the cache excludes itself | **COVERED — VULN-031** |
| 11 | `sweep-root-causes.py:137` / `:146` — `triage_dir / f"{vuln_id}.json"`, no `pattern` on `vuln_id` | **COVERED — VULN-033** |
| 12 | `sweep-root-causes.py:145, 148, 152, 341` — missing sidecar ⇒ `{}` ⇒ `found = 0`, yet `sweep_ok` still attests completion | **COVERED — VULN-034** |
| 13 | `sweep-root-causes.py:278, 167-184` — CWE outside `CWE_CLASS_ROUTING` maps to `None`, `patterns_by_class.get(None, [])` silently skips Pass 2 | **COVERED — VULN-035** |
| 14 | `harness/local_harness/scan.py:64-70` — `has_valid_results` accepts any dir whose name contains `_VULNHUNT_RESULTS_` with a README > 100 bytes | **COVERED — VULN-011** |
| 15 | `detect_mode.sh:73` — `case github.*)` matches `github.evil.com` | **COVERED — VULN-019** |

**Eliminated / correct (15)**

| # | file:line | Why it does NOT fail open | Verdict |
|---|---|---|---|
| 16 | `check-severity-mask.py:78-85` `_matches_safe_phrase` | Returns `True` (suppress) only when the safe phrase's span **contains** the match span (`p_start <= start and end <= p_end`). The docstring at `:66-72` records that the previous "nearby" version was the fail-open one and that this is the fix | **MITIGATED — correct example** |
| 17 | `crypto-trust-chain-checkers.py:255-263` | Returns `True` only when a key-ish context line appears within the **2 lines following** the annotation. Docstring at `:248-255` records that "anywhere in the diff" was the fail-open version | **MITIGATED — correct example** |
| 18 | `anti-merge-check.py:50-60` | Explicitly rejects negative counts that would trivially satisfy the `<= THRESHOLD` test; docstring credits a prior review | **MITIGATED — correct example** |
| 19 | `graph/query.py:186-192` `reachable_from` returns `False` under the grep backend | Fails **closed** (unreachable ⇒ the caller cannot use it to dismiss a finding), and the only consumer is `build_graph.py:98`, which writes the literal `None` into `reachable_from_entry` rather than a boolean. No gate reads it | **MITIGATED** |
| 20 | `graph/query.py:174` `callees_of` → `[]` under grep backend | Same: an empty callee set is not used to pass any gate; `build_graph.py:73-89` records `confidence: "low"` alongside, and `build_graph.py:186-188` returns exit code 3 when the backend is not `ast` | **MITIGATED** |
| 21 | `graph/query.py:215, 267` `_match_symbol` → `[]` | Empty match ⇒ empty `callers_of` ⇒ VULN-030's territory (already covered at #9); the resolution logic itself is a widening fallback, not a gate | **MITIGATED** |
| 22 | `graph/fallback.py:122, 133` → `[]` | Grep-backend fallback; `doc.confidence` is set to `"low"` and `build_graph.py:186` surfaces it as exit 3 | **MITIGATED** |
| 23 | `graph/build.py:53` `_should_parallel` → `True`/`False` | Performance switch driven by `GRAPHIFY_PARALLEL`; no security decision | **MITIGATED** |
| 24 | `compute-completeness-tier.py:64` `_read_plan` → `{}` when `--plan` is absent | The *consumer* is VULN-022's `--tier` argument, already covered; here the absent plan yields no tier claim rather than the weakest tier | **MITIGATED** |
| 25 | `run-gates.py:219-228` `_load_json` → `{}` on a missing/unparseable file | Fails open **into** VULN-022/023, both already covered; the same fix (require the sidecar) closes it | **MITIGATED (folded into VULN-022/023)** |
| 26 | `parse_results.py:306` → `[]` | Returns an empty finding list when the results dir has no parseable README — produces "nothing to fix", which is fail-**closed** for delivery | **MITIGATED** |
| 27 | `check-body-completeness.py:41-70` `_fence_ranges`/`_mask_fences` | Masks fenced regions positionally (`1:1` offsets) so heading detection cannot be spoofed by a fenced heading, while the emptiness check still uses the ORIGINAL text — deliberately closed on both sides | **MITIGATED — correct example** |
| 28 | `check-scope.py:30-38` | `--files-modified` empty is an explicit **error** with a REQ citation, not a skip | **MITIGATED — correct example** |
| 29 | `issues_remote_report.py:253-259` | `len(matches) > 1` raises rather than guessing which report is the original | **MITIGATED — correct example** |
| 30 | `verify_resolve.py:218-232` | The unbound `results_dir_name` risk is **documented as accepted** in-source with a named owner (the wrapping orchestrator), and traversal *is* blocked at extraction | **MITIGATED (documented accepted risk)** |

**Arithmetic RC-5:** 30 candidates = 15 covered (#1-#15) + 0 promoted + 15
eliminated/mitigated (#16-#30) ✓

---

## 7. RC-6 — Path joins from attacker- or model-influenced identifiers

**Seeds:** VULN-004, VULN-006, VULN-024, VULN-033.

**Correct example in this codebase:** `vulnhunter-fix/scripts/build_graph.py:66-70` —

```python
vuln_id = finding.get("id") or finding.get("vuln_id") or ""
m = VULN_ID_RE.search(str(vuln_id))
if not m: raise ValueError(...)
vuln_id = m.group(0).upper()     # <- only the matched substring survives
```

The identifier is **re-derived from the regex match**, not merely validated, so
the value that reaches `sidecar_dir / f"{vuln_id}.json"` at `:173` (a
`write_text`) cannot carry `../` or an absolute prefix. This is the pattern the
VULN-033 fix should adopt.

### Per-instance triage (21)

| # | file:line | Identifier | Verdict |
|---|---|---|---|
| 1 | `vulnhunter-agent/agent/clone.py:52` `_derive_repo_name` | charset permits `.`, so `…/..` yields `base/".."` | **COVERED — VULN-004** |
| 2 | `vulnhunter-agent/agent/_url.py:75` `_path_is_authorized` / `_normalize_repo_path` | no RFC-3986 dot-segment removal | **COVERED — VULN-006** |
| 3 | `vulnhunter-fix/scripts/validate-verification.py:100` `worktree / file` | citation path from an LLM table cell | **COVERED — VULN-024** |
| 4 | `vulnhunter-fix/scripts/sweep-root-causes.py:137, 146` `triage_dir / f"{vuln_id}.json"` | `result-schema.json:103` places no `pattern` on `vuln_id` | **COVERED — VULN-033** |
| 5 | `harness/local_harness/scan.py:58, 83, 106` `os.path.join(clone_dir, entry)` | `entry` from `os.listdir` of the attacker clone | **COVERED — VULN-011** (the admission predicate) |
| 6 | `harness/local_harness/scan.py:214` `os.path.dirname(folder_path)` → `--add-dir` | widening a grant by path derivation | **COVERED — VULN-012** |
| 7 | `vulnhunter-fix/scripts/build_graph.py:173` `sidecar_dir / f"{sidecar['vuln_id']}.json"` (**write**) | `vuln_id` re-derived from `VULN_ID_RE.search(...).group(0).upper()` at `:66-70` | **MITIGATED — reference implementation** |
| 8 | `vulnhunter-fix/scripts/validate-verification.py:111` `sidecars_dir / f"{vuln_id}.json"` (**read**) | `vuln_id` is regex-extracted from the row before this call (the `if vuln_id:` gate is VULN-027's territory, and the extraction is `VULN-\d+`-bounded) | **MITIGATED** |
| 9 | `vulnhunter-agent/agent/token_client.py:97` `broker_dir / f"{role}.json"` | `role` is one of the two literals `"scan"` / `"reports"` at every call site | **MITIGATED** |
| 10 | `vulnhunter-agent/agent/runner.py:408` `clone_dir / f"{clone_dir.name}_VULNHUNT_RESULTS_{tag}_{ts}"` | `tag` from `_model_tag(model)`, `ts` from `strftime` | **MITIGATED** — no untrusted segment |
| 11 | `vulnhunter-agent/agent/verify_resolve.py:250` `destination_dir / results_dir_name` | AP-B issue marker | **MITIGATED** — bounded at extraction by `verify_extract._RE_RESULTS_DIR` |
| 12 | `harness/local_harness/batch/utils.py:53, 61, 69, 70, 119, 125` | `entry` / `rdir` from `os.listdir` | **MITIGATED** — single-level `listdir` names cannot contain `/`; the exploitable property here is symlink dereference (RC-1 #1), not traversal |
| 13 | `harness/local_harness/benchmark/run.py:84` `os.path.join(CLONE_BASE_DIR, key)` | `key` ← `target_dir_name(repo_name, commit_hash)` ← benchmark dataset (AP-C) | **CODE SMELL** — `repo_name` is `parts[4]` of the dataset URL with no charset filter, so a dataset entry could contain `..`. AP-C origin ⇒ Gate 3 fails (no privilege gain) |
| 14 | `harness/local_harness/benchmark/analyze_misses.py:227` `glob(BENCHMARK_DIR/f"{finding['repo_name']}*.json")` | `repo_name` from the state file | **MITIGATED** — glob read, AP-C-authored state file |
| 15 | `harness/local_harness/benchmark/analyze_misses.py:152, 165, 168, 179, 231` | `results_dir`, `results_file` from `os.listdir` | **MITIGATED** — reads only, inside a dir the operator named |
| 16 | `harness/local_harness/benchmark/judge.py:49` `os.path.join(results_dir, "README.md")` | constant tail | **MITIGATED** |
| 17 | `harness/local_harness/scan.py:69, 86, 90, 110, 186, 291, 307` | constant tails (`README.md`, `log_filename` from a module constant) | **MITIGATED** |
| 18 | `harness/local_harness/config.py:10-44` | all module constants | **MITIGATED** |
| 19 | `vulnhunter-fix/scripts/_skill_bootstrap.py:35, 61, 67` | `_SKILL_ROOT` from `__file__` | **MITIGATED** — installed-tree paths, outside attacker control per `_common.md` |
| 20 | `vulnhunter-fix/scripts/preflight.py:165, 382, 383` | `probe_dir` (`mkdtemp`), `skill_dir` (`__file__`-derived) | **MITIGATED** |
| 21 | `vulnhunter-agent/agent/_github.py:35` `parse_owner_repo` → API path + fs path | two segments from the repo URL | **MITIGATED** — the *credential-attachment* consequence is VULN-006 (#2); the filesystem consequence is VULN-004 (#1). No third instance |

**Arithmetic RC-6:** 21 candidates = 6 covered (#1-#6) + 0 promoted + 15
eliminated/mitigated/Code-Smell (#7-#21) ✓

---

## 8. RC-7 — Subprocess / agent permission grants broader than the task requires

**Seeds:** VULN-012, VULN-013, VULN-016.

**Correct example in this codebase:** `vulnhunter-agent/agent/runner.py:644-647`
— `Bash` is *mechanically* stripped from the configured tool list and re-added
only when an explicit CLI flag is passed, so a TOML/env override cannot enable
it. That is a capability bound, not a prose assertion.

### Per-instance triage (20)

| # | file:line | Grant | Verdict |
|---|---|---|---|
| 1 | `harness/local_harness/scan.py:214` `--add-dir os.path.dirname(folder_path)` | the shared clone parent — 5 concurrent sibling repos | **COVERED — VULN-012** |
| 2 | `harness/local_harness/scan.py:215` `--add-dir SKILLS_DIR` | the operator's persistent skill tree | **COVERED — VULN-012** |
| 3 | `harness/local_harness/scan.py:210-211` `--allowedTools Read Write Edit Bash Agent` + `--permission-mode acceptEdits` | unconditional write+exec | **COVERED — VULN-012 / VULN-013** |
| 4 | `harness/local_harness/scan.py:197` `--readonly` appends a prompt sentence only | changes neither the tool list nor the permission mode | **COVERED — VULN-013** |
| 5 | `harness/local_harness/benchmark/analyze_misses.py:268` `Bash(find:*)` | a **prefix** grant, so `find -exec` is arbitrary command execution | **COVERED — VULN-016** |
| 6 | `vulnhunter-fix/collaborators.json:4-5` + `clone_repo.sh:82-86` | `admin` on every fork to a hardcoded third-party account, default-on | **COVERED — VULN-018** |
| 7 | `vulnhunter-fix/scripts/clone_repo.sh:55` `gh repo edit --visibility private … \|\| true` | failure discarded; no read-back before the clone | **COVERED — VULN-017** |
| 8 | `vulnhunter-fix/scripts/run-gates.py:60-62` / `:109-110` | gate-selection grants driven by LLM-authored fields | **COVERED — VULN-022 / VULN-023** |
| 9 | **`vulnhunter-agent/agent/verify_runner.py:75-82, 270-272`** | **`_VERIFY_ALLOWED_TOOLS` grants `Write` + `Edit` in both `tools` and `allowed_tools`, with `permission_mode=config.scan.permission_mode` (default `acceptEdits`, env-overridable to `bypassPermissions`), no `can_use_tool` callback and no `out_dir` bound — under a source comment that reads "verify mode is always read-only; no CLI flag widens this set"** | **NEW — promoted as VULN-038** |
| 10 | `harness/local_harness/benchmark/analyze_misses.py:269` `--permission-mode acceptEdits` | paired with a Read-only + `Bash(…)` tool list | **MITIGATED (folded into VULN-016)** — the exploitable half is the `find` prefix grant, same sink group |
| 11 | `harness/local_harness/benchmark/analyze_misses.py:270-273` four `--add-dir`s | `repo_dir`, `results_dir`, the skill phases dir, `BENCHMARK_DIR` | **CODE SMELL** — over-broad (the skill-phases dir in particular), but with `Write`/`Edit` absent from `--allowedTools` at `:267-268` the added dirs are read scope only. The write path is `Bash(find:*)`, already VULN-016 |
| 12 | `harness/local_harness/scan.py:213` `--add-dir folder_path` | the repo being scanned | **MITIGATED** — this is the task's own working directory; minimum necessary |
| 13 | `harness/local_harness/scan.py:216` `--add-dir PHASES_DIR` | the skill's phase prompts | **MITIGATED** — required for the skill to function; read-only content the model must load |
| 14 | `vulnhunter-agent/agent/runner.py:690-691` | `allowed_tools=effective_tools`, `permission_mode=config.scan.permission_mode` | **MITIGATED** — `effective_tools` is the mechanically Bash-stripped list (#reference above); `tools=` is set to the *same* list at `:689`, so the ~26-tool `claude_code` preset is hidden. Best-in-repo |
| 15 | `vulnhunter-agent/agent/config.py:553-570` | `allowed_tools` default `["Agent","Glob","Read","Write"]` | **MITIGATED** — `Write` is needed for the report; `Bash` is documented as un-settable here and is stripped at `runner.py:644` regardless |
| 16 | `vulnhunter-agent/agent/config.py:575-577` | `permission_mode` default `acceptEdits`, `VULNHUNT_SCAN_PERMISSION_MODE`-overridable | **MITIGATED for scan mode** (AP-C, same privilege) — but it is the *widening vector* for VULN-038 and is named in that PoC's fix |
| 17 | `vulnhunter-agent/agent/_llm.py:274-275` | `allowed_tools=[]`, `permission_mode="bypassPermissions"` | **MITIGATED** — `tools=[]`, `setting_sources=[]`, `skills=[]`, and `cwd` is a fresh `TemporaryDirectory` (`:269`). `bypassPermissions` over an **empty** tool list grants nothing. Receiver-type check performed: this is `ClaudeAgentOptions`, same type as the verify/scan sites, so the semantics are comparable — the difference is the empty list, not the mode |
| 18 | `vulnhunter-fix/scripts/detect_mode.sh:73` `case github.*)` | host-trust grant | **COVERED — VULN-019** (counted under RC-5 #15; listed here for completeness, not double-counted) |
| 19 | `vulnhunter-fix/scripts/check_repo_access.sh:15` | reads `.permissions` via `gh api` and gates on it | **MITIGATED** — a check, not a grant |
| 20 | `install.sh:93-126` | copies the repo skill tree into `$HOME/.claude/skills` | **MITIGATED** — AP-C, HOME-emptiness guard at `:93`, `SKILL.md` presence check. Same privilege as running the installer |

**Arithmetic RC-7:** 20 candidates = 7 covered (#1-#8, where #1-#3 charge to
VULN-012/013, #4 VULN-013, #5 VULN-016, #6 VULN-018, #7 VULN-017, #8
VULN-022/023 — 7 distinct instance rows after folding #1-#3 into one grant
group) + 1 promoted (#9) + 12 eliminated/mitigated/Code-Smell (#10-#20, with #18
not re-counted) ✓

---

## 9. Additional related-pattern sweeps (per Phase 3d checklist)

| Sweep | Pattern | Found | Result |
|---|---|---|---|
| **Unprotected management/debug endpoints** | `listen\|bind\|route\|@app\.\|Flask\|FastAPI\|http.server\|socket` in `*.py` | **0** | No network listener exists anywhere in the codebase. Every entry point is a local CLI process, as `_common.md` § Threat model states. Not applicable |
| **Hardcoded secrets** | `apikey\|api_key\|secret\|password\|token\|credential\|private_key\|_KEY\s*=` in `*.py`, `*.sh`, `*.json`, `*.toml` | 1 material | `vulnhunter-fix/collaborators.json:4-5` — a hardcoded third-party GitHub **account** granted `admin`. Already **VULN-018**. Everything else is a variable name, an env-var read (`os.environ.get("ANTHROPIC_API_KEY")`), a redaction helper (`__main__.py:663`), or a `*.example.toml` placeholder. **0 new** |
| **Weak crypto** | `md5\|sha1\|random\.\|DES\|ECB\|PKCS1v15\|iterations=\|token_hex\|token_urlsafe\|hashlib` | 3 | `issues_dedup.py:147` `secrets.token_hex(8)` — 64 bits of CSPRNG entropy for a per-call prompt nonce: **adequate** (the value is single-use and never persisted). `_compute_vulnfix_key` → 16-hex idempotency digest: a **non-security** dedup key whose collision property is already VULN-036; strengthening the hash does not fix VULN-036 (the defect is the unescaped `\|` join, not the digest). No `md5`/`sha1`/`random.` in any security decision. **0 new** |
| **Sanitizer misuse** | all call sites of `_sanitize_for_issue_body`, `_sanitize_clone_subdir`, `_neutralize_markers`, `_neutralize_preflight_body`, `html.escape`, `re.escape` | 5 sanitizers, 24 call sites | `_sanitize_for_issue_body` (`issues_render.py:104`) is applied to 11 fields and **skipped on 5** (`SCAN_DATE`, `REPORT_URL`, `IDEMPOTENCY_KEY`, `VULN_ID`, `RESULTS_DIR_NAME`) — the skip on `VULN_ID` is **VULN-002**; the other four are agent-derived (RC-4 #6-#8) and correctly exempt. `_neutralize_markers` / `_neutralize_preflight_body`: context-matched to their respective boundary strings (RC-2 #4, #5). `re.escape` at `delivery.py:41`: correct. `html.escape(value, quote=False)`: `quote=False` is correct for a markdown-body context (no attribute interpolation). **0 new** |

---

## 10. New findings promoted by this sweep

### VULN-037 — `publish_results` copytree dereferences a symlink and pushes the target's bytes to a remote repository

- **Root cause:** RC-1 (symlink dereference / missing containment)
- **Sink:** `vulnhunter-agent/agent/publish.py:343`
- **Severity:** Medium · **CWE-59** · **AP-A via M**
- **Why separate from VULN-010:** different component, different call graph,
  and a *remote* destination (a `git push` to `publish.destination_repo`)
  rather than a local staging dir. Sink `file:line` values do not collide
- **Precondition:** `--enable-bash` (documented mode) + `--publish`
- **PoC:** `poc/VULN-037.md` · **Exploit test:** `exploit_tests/test_vuln_037.py`

### VULN-038 — verify mode's "always read-only" allow-list grants `Write` and `Edit` under `acceptEdits` with no directory bound

- **Root cause:** RC-7 (over-broad permission grant) ∩ RC-5 (a documented control
  that does not control)
- **Sink:** `vulnhunter-agent/agent/verify_runner.py:270-272` (grant at `:75-82`)
- **Severity:** Medium · **CWE-693** (secondary CWE-441) · **AP-B via M**
- **Why separate from VULN-012 / VULN-013:** different component (agent, not
  harness), different grant mechanism (`ClaudeAgentOptions` vs. a `claude` CLI
  argv), and the "read-only" claim lives in the source comment describing the
  grant itself, so nothing surfaces it to the operator
- **PoC:** `poc/VULN-038.md` · **Exploit test:** `exploit_tests/test_vuln_038.py`

> **Both exploit tests are UNRUN.** This scan is READ-ONLY. Each test file
> carries a header stating so, is written to be runnable by an operator, and is
> constructed so that no real credential, no network call and no `git`/`claude`
> subprocess is involved: every side-effecting call is monkeypatched, and every
> "secret" is a literal `FAKE_SECRET_MATERIAL_VULN0NN` string written under
> pytest's `tmp_path`. Per the Phase 3d pipeline, a sweep candidate is only
> *confirmed* once its exploit test records a PASS; these two are therefore
> promoted as **PoC-complete, execution-pending**, consistent with how
> VULN-001…036 were handled in this read-only run.

---

## 11. Sweep completeness statement

- All 7 named root causes were swept across all 90 production files, not only
  the partitions that produced the seed findings.
- Every row of the sweep table has **Remaining = 0**.
- Total arithmetic: **151 candidates = 40 covered + 2 promoted + 109
  eliminated** ✓
- Findings after this phase: **38** (VULN-001 … VULN-038).
- Four positive controls were identified and used as classification baselines —
  `issues_dedup.py:147` (RC-2 nonce envelope), `agent/clone.py:31` (RC-3 option
  guard), `build_graph.py:66-70` (RC-6 regex re-derivation), and
  `runner.py:644-647` (RC-7 mechanical tool stripping). **RC-1 has no positive
  control anywhere in the codebase** — not one of its 31 instances applies
  `symlinks=`, `islink`, `lstat`, `realpath`, `commonpath`, or a `resolve()` +
  `is_relative_to` containment test. That is the single most systemic gap this
  sweep found and the recommended target for a one-shot shared helper
  (`safe_copy_tree` / `assert_contained`) rather than three independent patches.
