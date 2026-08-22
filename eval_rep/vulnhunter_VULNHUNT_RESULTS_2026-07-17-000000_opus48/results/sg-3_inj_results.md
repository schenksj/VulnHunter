# SG-3 INJ Results — harness/local_harness

Class group: INJ. Scan of assigned inputs #23–#32.

## Disposition Summary

| # | Disposition | Notes |
|---|-------------|-------|
| 23 | SPLIT | `source_code` → #24 (git). `findings`/`type`/`description` reach judge LLM prompt only (no INJ sink) → NO-MATCH (prompt-injection, not INJ class). |
| 24 | **CANDIDATE** | GT `source_code` → `parse_source_url` → `repo_url`/`commit_hash` → git argv (VULN-001/002/003). |
| 25 | **CANDIDATE** | REPO_LIST URL → `shallow_clone` git clone (VULN-001). |
| 26 | **CANDIDATE** | repo name (last URL seg) → `os.path.join` clone dir → path traversal (VULN-003). |
| 27 | DESIGN-INTENT | Cloned working tree scanned + code-executed by `claude -p` subprocess. Executing untrusted repo code is the harness's designed function (readonly optional). `folder_path` is server-derived, passed as argv value. |
| 28 | SAFE | Scan-log JSONL → `json.loads` → numeric/status use only; no eval/SQL/cmd/path sink. |
| 29 | NO-MATCH | Results README → judge LLM prompt verbatim. Prompt-injection, not an INJ sink. |
| 30 | SAFE | LLM stdout → `json.loads`/substring `{..}` parse → dict values to prints/atomic_write_json (data). No INJ sink. |
| 31 | SAFE | state.json / finding_history.json → `json.loads`, local (L) trust, no INJ sink. |
| 32 | DESIGN-INTENT | Operator CLI `--state-file`/`--upload-dir` paths → open/makedirs/copytree. Operator-run tool, operator (O) controls own I/O paths; not a trust boundary. |

---

## [VULN-001] git argument/URL injection in shallow_clone (batch path)
- **Input**: #25 REPO_LIST.txt URL (and #24 GT URL)
- **Class**: CWE-88/CWE-78 (argument injection → OS command execution via git transport)
- **Severity**: High+
- **Location**: harness/local_harness/clone.py:136-139
- **Gate 0**: Cloning a repo is intended; executing arbitrary commands via a malicious transport/option is NOT — no scheme validation, no `--` guard. Not a designed feature.
- **Gate 1**: Reachable — `shallow_clone` called at batch/run.py:55 (`cmd_scan`, production entry `batch/run.py`).
- **Gate 2a**: Attacker-controlled — URL from REPO_LIST.txt (#25 O/A) or GT `source_code` (#24 A-influenced) per threat model.
- **Gate 2b**: None. `["git","clone","--depth","1",url,target_dir]` — `url` placed before `--`, no leading-`-` rejection, no `http(s)` allowlist. A `url` like `-u<payload>` / `--upload-pack=...` is parsed as a git option; `ext::sh -c "..."` transport yields direct RCE.
- **Gate 3**: New capability — arbitrary OS command execution on the operator host at clone time (before any scan/`--readonly` gate).
- **Data Flow**: REPO_LIST.txt → parse_repo_list (batch/utils.py:16-30) → urls → cmd_scan (batch/run.py:52-55) → shallow_clone(url) → subprocess.run git clone (clone.py:136-139).
- **Root Cause**: Untrusted URL passed as a git argument with no `--` separator and no transport/scheme allowlist.

## [VULN-002] git argument injection in clone_at_commit (benchmark path)
- **Input**: #24 GT `source_code` → `repo_url` + `commit_hash`
- **Class**: CWE-88/CWE-78
- **Severity**: High+
- **Location**: harness/local_harness/clone.py:70-72, 74-77, 95-98, 103-106
- **Gate 0**: Same as VULN-001 — not designed behavior.
- **Gate 1**: Reachable — `clone_at_commit` called at benchmark/run.py:124 (`phase_clone`).
- **Gate 2a**: Attacker-controlled — GT JSON `source_code` (#24, A-authored/influenced) → parse_source_url → repo_url/commit_hash (benchmark/run.py:61).
- **Gate 2b**: None. `git clone repo_url target_dir` (:96), `git remote add origin repo_url` (:71), `git fetch --depth=1 origin commit_hash` (:75), `git checkout commit_hash` (:104) — all lack `--`; leading-`-` `repo_url`/`commit_hash` become git options; `ext::` transport → RCE.
- **Gate 3**: New capability — OS command execution on operator host.
- **Data Flow**: GT `*.json` source_code → load_all_benchmarks (benchmark/run.py:61) → parse_source_url (clone.py:10-20) → target dict → phase_clone → clone_at_commit → subprocess git (clone.py).
- **Root Cause**: Untrusted URL/commit passed as git args without `--` guard or scheme allowlist.

## [VULN-003] Path traversal via repo name into clone directory
- **Input**: #26 repo name derived from URL last segment (also #24 `repo_name` = URL parts[4])
- **Class**: CWE-22 (path traversal)
- **Severity**: Medium
- **Location**: batch/run.py:27-32,54; benchmark/run.py:77,84 (target_dir_name, clone.py:23-25)
- **Gate 0**: Deriving a dir name is intended; escaping the clone base is not.
- **Gate 1**: Reachable — `repo_name_from_url` at batch/run.py:53; `target_dir_name` at benchmark deduplicate_targets:77.
- **Gate 2a**: Attacker-controlled — same untrusted URL as VULN-001/002.
- **Gate 2b**: None. `name = url.rstrip("/").split("/")[-1]`; `os.path.join(BATCH_CLONE_BASE_DIR, name)` with no `..`/separator sanitization. A URL ending `/..` (or repo seg with traversal) redirects the clone/rmtree target outside the base dir.
- **Gate 3**: New capability — write/`shutil.rmtree` clone tree at an attacker-chosen path outside the intended base.
- **Root Cause**: URL-derived directory component joined into a filesystem path without traversal sanitization.

## Cross-class notes
- #24 GT `source_code` and #26 repo name additionally reach filesystem-path and git argv sinks handled above; no NAV ownership/CWE-915 gate applies (operator-run, no app auth per threat model).
- #23 `description`/#29 README → judge LLM prompt = LLM prompt-injection, outside INJ scope (route to LOG/other if in scope).
