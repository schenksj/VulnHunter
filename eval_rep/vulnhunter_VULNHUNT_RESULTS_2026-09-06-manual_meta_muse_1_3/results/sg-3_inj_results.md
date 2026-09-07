# SG-3 INJ trace results (partition 3: harness batch+benchmark)

Scope: `harness/local_harness/scan.py`, `clone.py`, `batch/run.py`, `batch/utils.py`,
`benchmark/{run,judge,tally,analyze_misses,finding_history}.py`, plus `config.py` infra.
Threat model: operator-local; attacker = local operator or anyone supplying harness input files.

Sink sweep: no `shell=True`, `os.system`, `eval/exec`, SQL, URL-fetch, HTML-render,
redirect, LDAP, XXE, or upload sinks anywhere in scope (grepped). Only INJ-relevant
sinks are S3 (list-form `subprocess` git/`claude`/judge spawns) and S6 (filesystem
`makedirs/rmtree/copytree/open`). All subprocess calls use argv-list form, never a shell.

## Dispositions

- CANDIDATE (#10, `harness/local_harness/clone.py:75,96,104` via `benchmark/run.py:124-126`, CWE-88 argument injection)
- SAFE (#9, reason: allow-list validated + list-form argv, basename-constrained paths)
- SAFE (#28, reason: list-form subprocess argv, no shell interpretation; prompt text goes to LLM, not an INJ sink)
- DESIGN-INTENT (#8, reason: operator-chosen `--upload-dir`/`--state-file` reaching fs sinks is the tool's intended function; operator already holds same fs capability)
- NO-MATCH (#11, reason: numeric/status log fields only reach stdout formatting, no INJ sink)

## Candidates

#### [VULN-001] Git option injection via unvalidated benchmark ground-truth repo/commit
- **Input**: #10: Benchmark ground-truth JSON (`benchmark/run.py:56-59` `json.load`, fields `source_code`)
- **Class**: CWE-88: Argument Injection
- **Severity**: Low (requires ability to supply/modify ground-truth JSON; operator-local prerequisite)
- **Location**: `harness/local_harness/clone.py:75` (`git fetch --depth=1 origin <commit_hash>`), also `:96` (`git clone <repo_url>`), `:104` (`git checkout <commit_hash>`), `:70` (`git remote add origin <repo_url>`)
- **Gate 0 (intended behavior?)**: Proceed. Cloning an operator-specified repo@commit is intended; having that input parsed as git *options* (e.g. `--upload-pack=...`) is not an intentional feature.
- **Gate 1 (reachable?)**: Yes. `benchmark/run.py:124-126` `phase_clone` → `clone_at_commit(target["repo_url"], target["commit_hash"], ...)` for every benchmark target; production path of the harness.
- **Gate 2a (attacker-controlled?)**: Yes. `repo_url`/`commit_hash` derive from `parse_source_url(finding["source_code"])` (`clone.py:10-20`, `benchmark/run.py:61`) with zero validation; ground-truth JSON is an assigned attacker-suppliable input (#10, e.g. third-party benchmark files).
- **Gate 2b (sanitization?)**: None on this path. No scheme/host allow-list, no `--` argv separator, no `_reject_option_like` check (contrast batch path `batch/run.py:29-76`, which enforces scheme/host allow-list plus anchored `_GITHUB_COMPONENT_RE.fullmatch` and therefore blocks `-`-prefixed values — that path is SAFE). A `commit_hash` of `--upload-pack=<cmd>` would be passed as a git option.
- **Gate 3 (new capability?)**: Yes, if input-file supplier and invoking operator are distinct (shared/downloaded benchmark JSONs): arbitrary command execution via `git fetch --upload-pack` / `git clone --upload-pack` / `--config` options, exceeding "clone this repo".
- **Entry Point**: `python -m local_harness.benchmark.run` (phase_clone), driven by ground-truth JSON files.
- **Data Flow**: ground-truth JSON file → `load_all_benchmarks` (`benchmark/run.py:58-59` `json.load`) → `finding["source_code"]` → `parse_source_url` (`benchmark/run.py:61`, `clone.py:10-20`, split-only, no validation) → `deduplicate_targets` → `phase_clone` (`benchmark/run.py:124`) → `clone_at_commit(repo_url, commit_hash, ...)` → `subprocess.run(["git","fetch","--depth=1","origin",commit_hash], ...)` (`clone.py:74-77`), `["git","clone",repo_url,...]` (`:96`), `["git","checkout",commit_hash]` (`:104`), all without `--` separator.
- **Root Cause**: Commit hash and repo URL from ground-truth JSON are interpolated into git argv with no option-like-value rejection and no `--` separator, so a value starting with `-` is interpreted as a git option.
- **Exploitability**: Low practicality (requires control of benchmark JSON contents); mechanism is the well-known git `--upload-pack` RCE pattern. Fix: reject values starting with `-` in `parse_source_url`/`clone_at_commit` and/or insert `--` before `commit_hash`/`repo_url` argv positions.

## Notes on non-candidates

- #8 (`--repos/--findings` substrings → equality/substring filters only; `--max-workers` → `int` → `ThreadPoolExecutor`; `--re-clone/--readonly/--resume` booleans): no INJ sink reached; fs-reaching args (`--upload-dir`, `--state-file`) are operator's own paths = DESIGN-INTENT, no new capability (Gate 3).
- #9 (REPO_LIST.txt lines → `parse_repo_list` → every URL must pass `_repo_parts_from_url` scheme/host allow-list + `fullmatch`, else `ValueError` → skipped; `target_name` built from validated components, so no path traversal; `shallow_clone` argv list-form): SAFE.
- #11 (JSONL tail → `api_error_status` equality check, token/cost arithmetic, f-string stdout): no INJ sink → NO-MATCH.
- #28 (finding descriptions/evidence → `invoke_diagnostic` argv list-form `["claude","-p",prompt,...]` (`analyze_misses.py:262-274`); `--add-dir` paths from state file; report writes to fixed `ANALYSIS_JSON`/`ANALYSIS_REPORT` paths; `extract_identifiers` regex over trusted-format strings): reaches command sink only as inert argv elements, no shell → SAFE.
- Path-traversal spot checks: `collect_results` `dst = join(upload_dir, rdir)` and benchmark `join(CLONE_BASE_DIR, key)` use single path components (`os.listdir` basenames / single URL segments, `/`-free), so `..`-escape is impossible → SAFE.
- Absent-input analysis: no input gates authentication, authorization, session, CSRF, or rate-limiting blocks in this CLI harness (429-retry reads tool-generated log fields, not attacker absence-controlled); no Conditional Validation Bypass.
- Auth-branch enumeration: N/A — local CLI tool, no authentication branches.
- Request-body / resource-ID gates: N/A — no HTTP request bodies or resource IDs in scope.
