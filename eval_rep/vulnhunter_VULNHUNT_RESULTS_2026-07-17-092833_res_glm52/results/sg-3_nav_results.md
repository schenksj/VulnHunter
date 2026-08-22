# NAV Trace Results — Partition SG-3 (harness)

**Agent**: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
**Partition**: SG-3 — local benchmark/batch harness (CLI-only, no HTTP surface)

## Partition Context

This partition is a CLI-only Python harness (`benchmark.run`, `batch.run scan`,
`analyze-misses`). Phase 1 trust model: app-layer auth = NONE, caller-identity
binding = NONE, per-resource authorization = NONE. There are **no HTTP endpoints,
no request bodies/DTOs, no sessions, no CSRF tokens, no auth middleware, no
multi-principal resource ownership, no outbound identity/security-signal headers**.
Grep for auth helpers (`Can*`, `Has*Permission`, `check*Access`, `require*Role`,
`authorize*`, `csrf`, `xsrf`, `session`, `bearer`, `verifyToken`) returned ZERO
matches in production source. The sinks present are subprocess invocations
(`git`, `claude`) and filesystem operations (`os.path.join`, `shutil.rmtree`,
`shutil.copytree`, `open`) — all of which are INJ-class (CWE-78/88/22/94) sinks,
not NAV sinks.

NAV sinks require an authorization boundary to bypass. This codebase has no
authorization boundary to bypass. Accordingly, all inputs reach only INJ-class
sinks or no sink at all.

## Input Dispositions

### Input #23 — benchmark ground-truth `source_code` URL → `_repo_url`,`_repo_name`,`_commit_hash`
**CROSS-CLASS** (#23, `harness/local_harness/clone.py:75,96,104` — `git fetch/clone/checkout` subprocess with unvalidated `commit_hash`/`repo_url`, suspected class: INJ, CWE-78/88)
**CROSS-CLASS** (#23, `harness/local_harness/clone.py:23-25` + `harness/local_harness/benchmark/run.py:77,84` — `repo_name`→`target_dir_name`→`os.path.join(CLONE_BASE_DIR, key)`→`shutil.rmtree`/`git clone target_dir`, suspected class: INJ, CWE-22)
- `parse_source_url` (`clone.py:10-20`) splits the URL into `repo_url`/`repo_name`/`commit_hash`. These flow to `clone_at_commit` (`run.py:124-126`) → `git fetch --depth=1 origin <commit_hash>` (`clone.py:75`), `git clone <repo_url> <target_dir>` (`clone.py:96`), `git checkout <commit_hash>` (`clone.py:104`). No `--` separator, no SHA regex — option/path-injection sinks (INJ).
- `repo_name` → `target_dir_name` (`clone.py:23-25`) → `os.path.join(CLONE_BASE_DIR, key)` (`run.py:84`) → `shutil.rmtree(target_dir)` (`clone.py:57,91`) and as `target_dir` arg to `git clone`. `..`/`/` not rejected — path traversal sink (INJ).
- These are NOT NAV sinks: no resource-ownership check exists because there is no principal/ownership concept. The resource-ID gate does not apply — `commit_hash` selects a git commit, not an authorization-scoped record.

### Input #24 — `REPO_LIST.txt` URLs → `urls`
**CROSS-CLASS** (#24, `harness/local_harness/clone.py:137` — `git clone --depth 1 <url> <target_dir>` subprocess with unvalidated URL; suspected class: INJ, CWE-78/88)
**CROSS-CLASS** (#24, `harness/local_harness/batch/run.py:54` — `repo_name_from_url`→`os.path.join(BATCH_CLONE_BASE_DIR, name)`→`shallow_clone`→`shutil.rmtree`/`git clone target_dir`; suspected class: INJ, CWE-22)
- `parse_repo_list` (`utils.py:16-30`) reads URLs; `repo_name_from_url` (`batch/run.py:27-32`) takes `url.split("/")[-1]` as `name`; `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)` (`batch/run.py:54`) → `shallow_clone(url, target_dir)` (`clone.py:120`) → `shutil.rmtree(target_dir)` (`clone.py:130`) and `git clone --depth 1 url target_dir` (`clone.py:137`).
- `url` reaches `git clone` as a positional arg with no scheme validation (`file://`/`ssh://` accepted) — command/transport injection (INJ). `name` reaches `os.path.join` with no `..`/`/` rejection — path traversal (INJ).
- NOT NAV: no authorization boundary, no resource ownership.

### Input #25 — `state.json` (`results_dir`,`clone_dir`) — internal (tamperable)
**CROSS-CLASS** (#25, `harness/local_harness/benchmark/run.py:158,120` + `harness/local_harness/benchmark/analyze_misses.py:384,416` — `clone_dir`/`results_dir` used in `os.path.isdir`, `os.path.join`, subprocess `cwd=`, and `shutil.rmtree` contexts; suspected class: INJ, CWE-22)
- `load_state` (`run.py:96-104`) reads `state.json`; `clone_dir`/`results_dir` fields consumed as filesystem paths throughout `phase_clone`/`phase_scan`/`phase_judge` (`run.py:120,124,158,162,234,266`) and `analyze_misses` (`:384,405,416`). `clone_dir` is used as `cwd=target_dir` in git subprocesses (`clone.py:65-105`) and `cwd=folder_path` in the `claude` subprocess (`scan.py:223`).
- These are path-consumption / subprocess-`cwd` sinks (INJ-class path traversal), not NAV sinks. No resource-ID ownership check is relevant — `clone_dir` is a filesystem path, not an authorization-scoped resource identifier.

### Input #26 — scan log JSONL `event` — internal (repo-influenced)
**NO-MATCH** (#26) — does not reach any NAV-class sink.
- `json.loads(line)` (`scan.py:128,154`) → event fields (`type`, `api_error_status`, `modelUsage`, `total_cost_usd`, `num_turns`, `duration_ms`, `is_error`, `subtype`) used for: numeric aggregation (`extract_cost_from_log` `scan.py:138-174`), boolean control flow (`is_rate_limit_failure` `scan.py:117-135` checks `event.get("api_error_status") == 429`), and status printing (`batch/utils.py:99-196`). Values exit via stdout/print or are written to state.json as cost metadata.
- No NAV sink (no auth decision, no identity header, no ownership check, no CSRF token). The values are numeric/boolean and used for display/aggregation only. They do not reach subprocess or path sinks.

### Input #27 — cloned repo tree (`entry` from `os.listdir`) — external-repo
**CROSS-CLASS** (#27, `harness/local_harness/scan.py:58,88,108` — `os.path.join(clone_dir, entry)`→`shutil.rmtree(full_path)`; `harness/local_harness/batch/utils.py:72,73` — `shutil.rmtree(dst)`/`shutil.copytree(src, dst)`; suspected class: INJ, CWE-22)
- `find_results_dir` (`scan.py:52-61`), `clean_incomplete_results` (`scan.py:73-93`), `clean_prior_results` (`scan.py:96-114`) iterate `os.listdir(clone_dir)`; entries containing `"_VULNHUNT_RESULTS_"` are joined via `os.path.join(clone_dir, entry)` then passed to `shutil.rmtree(full_path)`. `collect_results` (`utils.py:33-96`) does `shutil.copytree(src, dst)` with default `symlinks=False` over attacker-controllable dir names.
- These are path traversal / symlink-following sinks (INJ, CWE-22/200). NOT NAV: `entry` is a directory name on the local filesystem, not an authorization-scoped resource ID. No ownership check exists or is meaningful here.

### Input #28 — `--state-file` override → `state_file` — local trust
**NO-MATCH** (#28) — does not reach any NAV-class sink.
- `args.state_file` (`analyze_misses.py:358,362`) → `os.path.isfile(args.state_file)` (`:364`) → `open(args.state_file)` (`:369`) → `json.load(f)`. The parsed state dict is consumed as internal data (same as #25).
- Local-trust CLI argument (operator-controlled). The only sink is `open()` for JSON read — a path-consumption sink (INJ/CWE-22) at most, and even that is gated by local-trust classification (operator CLI). No NAV sink reached: no auth decision, no identity, no ownership check, no CSRF. The resource-ID gate does not apply (local-trust CLI flag, not a request-supplied resource identifier crossing a trust boundary).

## Absent-Input / Conditional Validation Bypass Analysis

Performed per shared rules. No security-critical code block in this partition
is gated on the **presence** of an input in a way that fails open:

- No `if (cookie) { validate(); }`-style conditional auth checks exist.
- No CSRF-token-presence gates (no CSRF tokens at all).
- No session-validation blocks gated on companion headers (no sessions).
- The `_VULNHUNT_RESULTS_` substring check (`scan.py:57,82,105`; `utils.py:56,61,122`) gates `shutil.rmtree`/`copytree`, but this is a path-safety guard (INJ-class, CWE-22), not an auth/authz check — its absence/omission does not bypass an authorization boundary.
- `is_at_commit` (`clone.py:36`) uses `startswith(commit_hash[:8])` — an integrity check on the clone's commit, not an auth check. Its weakness affects benchmark validity (C-15, integrity), not authorization. No CVB.

**No CVB candidates.**

## Authentication Helper Coverage Audit

Grep for authorization helpers (`Can*`, `Has*Permission`, `check*Access`,
`require*Role`, `authorize*`, `isAuthoriz`, `hasAccess`, decorators/guards)
returned **zero** matches in production source for this partition. There are no
auth decorators, role guards, or permission annotations on any handler, and no
sibling handlers invoke auth helpers that others omit — because there are no
auth helpers to invoke. All entry points are unauthenticated CLI commands by
design (Phase 1: app auth = NONE). The "Missing Auth Assessment (all-NONE
threat model)" does not apply because these are not multi-principal endpoints
mutating/reading resources scoped to distinct principals — they are local
operator tools operating on local/cloned files.

**No CWE-862/306 structural-absence candidates.**

## Confused Deputy / Outbound Credential Analysis

Outbound calls: `subprocess.run(["git", ...])` (clone.py) and
`subprocess.Popen(["claude", "-p", prompt, ...])` (scan.py:206; analyze_misses.py:262-280).
- `git` subprocess: no credentials attached (relies on ambient git/ssh config). Not a confused-deputy pattern (no service credential used on behalf of a user without forwarding user identity — there is no user identity).
- `claude` subprocess: runs with the operator's ambient API auth (`--model MODEL` hardcoded, `--permission-mode acceptEdits` hardcoded, `--allowedTools Read Write Edit Bash Agent`). The scanned repo content is attacker-controllable and the process executes Bash on the operator's machine — this is an RCE/command-execution vector (C-1, INJ-class CWE-78/94), NOT a NAV confused deputy. The confused-deputy class specifically requires service credentials used on behalf of a user with no user identity forwarded; there is no user/on-behalf-of concept here.
- No outbound identity headers, security-signal headers, or proof-of-possession tokens are set anywhere. `--add-dir` paths are directory-access arguments (INJ/CWE-22), not identity signals.

**No confused-deputy (NAV) candidates.** (C-1 RCE is INJ-class, owned by the INJ agent.)

## Mass Assignment / Parameter Pollution

No request bodies, DTOs, structs, or models are deserialized from HTTP requests
in this partition. `state.json` and benchmark ground-truth JSON are loaded via
`json.load` into plain dicts, not into framework models with role-restricted
fields. No shared DTOs across endpoints. The Request Body Gate (CWE-915) does
not apply — no body inputs exist.

**No mass-assignment / parameter-pollution candidates.**

## Summary

| Input | Disposition |
|-------|-------------|
| #23 | CROSS-CLASS (INJ) — git subprocess option/path injection + path traversal |
| #24 | CROSS-CLASS (INJ) — git clone URL/target_dir path traversal |
| #25 | CROSS-CLASS (INJ) — clone_dir/results_dir path consumption / subprocess cwd |
| #26 | NO-MATCH — numeric/boolean event fields, no NAV sink |
| #27 | CROSS-CLASS (INJ) — listdir entry → rmtree/copytree path traversal |
| #28 | NO-MATCH — local-trust CLI arg, open() for JSON read, no NAV sink |

**NAV candidates found: 0.** All attacker-controllable inputs in this partition
reach INJ-class sinks (subprocess command/option injection, path traversal) or
no sink at all. No NAV-class sink (auth check, ownership query, session
validation, CSRF token, identity/security-signal header, field-level access
control) exists anywhere in the partition's file scope.
