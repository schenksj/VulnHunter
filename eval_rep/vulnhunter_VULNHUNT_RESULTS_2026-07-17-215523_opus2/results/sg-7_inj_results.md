# Partition SG-7 — INJ Class Results

Class group: SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload.

Subprocess calls throughout use **list-form** `subprocess.run/Popen` (no `shell=True`), so classic shell metacharacter command injection is NOT possible. The injection primitive here is **git argv/transport injection** (leading-dash option injection + `ext::`/`file://` transports) and **path traversal** into filesystem destructive ops — both confirmed against source.

## Disposition Summary

| # | Disposition | Note |
|---|---|---|
| C1 | CANDIDATE | VULN-701 (git argv/transport injection → RCE) |
| C2 | CANDIDATE | Same flow as C1 (VULN-701) |
| C3 | CANDIDATE | VULN-702 (path traversal → rmtree/clone dest, CWE-22) |
| C4 | CANDIDATE | VULN-703 (repo_url + commit_hash → git argv/transport injection) |
| C5 | CANDIDATE | Feeds VULN-703; `parse_source_url` does zero validation |
| C6 | NO-MATCH | JSONL parsed via `json.loads`, values only summed/printed; no INJ sink. (CROSS-CLASS LOG — log injection to console) |
| C7 | NO-MATCH | README → LLM prompt as list arg (no shell). Prompt-injection surface, not an INJ-class sink; Gate 0 judge-by-design |
| C8 | NO-MATCH | finding/evidence → LLM prompt as list arg; `--add-dir` paths are internal. (CROSS-CLASS LOG — `extract_identifiers` regex ReDoS on attacker description) |
| C9 | DESIGN-INTENT | Operator-supplied argparse (`--upload-dir` etc.); operator picks own output dir |
| C10 | SAFE | Local state JSON; values (`clone_dir`,`results_dir`) second-order trace back to C3/C4 origins already flagged; no independent attacker write path |

---

## [VULN-701] Git argv/transport injection via REPO_LIST.txt URL → RCE
- **Input**: C1/C2 — `REPO_LIST.txt` line / `url` in `cmd_scan`
- **Class**: CWE-88 (argument injection) → CWE-77 (command execution)
- **Severity**: High+
- **Location**: `clone.py:137` (`git clone --depth 1 <url> <target_dir>`); also `:96`
- **Gate 0**: Cloning listed repos is intended; executing arbitrary commands via `ext::` transport / injecting git options is NOT — not design-intent.
- **Gate 1**: Reachable — `cmd_scan` (`batch/run.py:55`) → `shallow_clone` production path.
- **Gate 2a**: Attacker = whoever authors `REPO_LIST.txt` / supplies a repo URL the operator feeds in.
- **Gate 2b**: None. `parse_repo_list` only strips whitespace/`#`; no `--` separator, no leading-dash rejection, no transport allowlist before the `url` reaches `git`.
- **Gate 3**: New capability — `url = "ext::sh -c id"` yields code execution; `url = "--upload-pack=<cmd>"` / other leading-dash options give arg injection. Neither achievable by a plain repo clone.
- **Data Flow**: `REPO_LIST.txt` → `parse_repo_list` (`batch/utils.py:25-29`) → `url` (`batch/run.py:52`) → `shallow_clone(url, ...)` → `subprocess.run(["git","clone","--depth","1",url,target_dir])` (`clone.py:136-138`).
- **Root Cause**: Untrusted URL passed positionally to `git` with no `--` end-of-options guard and no `ext::`/`file://` transport restriction.

## [VULN-702] Path traversal in clone dest via URL last segment → arbitrary rmtree
- **Input**: C3 — `repo_name_from_url(url)` = `url.rstrip("/").split("/")[-1]`
- **Class**: CWE-22 (path traversal)
- **Severity**: High
- **Location**: `batch/run.py:53-54`; sink `clone.py:130` (`shutil.rmtree(target_dir)`), `:132/:137` (clone dest)
- **Gate 0**: Not intended — derived dir name is meant to be a repo basename.
- **Gate 1**: Reachable — `cmd_scan` production path.
- **Gate 2a**: Attacker-controlled URL.
- **Gate 2b**: None. Only `.git` suffix trimmed; `..`/empty last segment (`https://h/foo/..`) passes through.
- **Gate 3**: `name = ".."` → `target_dir = BATCH_CLONE_BASE_DIR/..`; with `--re-clone`, `shutil.rmtree` deletes the parent of the clone base (destructive write/delete outside intended dir).
- **Data Flow**: `url` → `repo_name_from_url` (`batch/run.py:27-32`) → `os.path.join(BATCH_CLONE_BASE_DIR, name)` (`:54`) → `shallow_clone` → `shutil.rmtree(target_dir)` (`clone.py:130`).
- **Root Cause**: Last-path-segment used verbatim as a filesystem join component with no `..`/empty rejection.

## [VULN-703] Git argv/transport injection via benchmark source_code (repo_url + commit_hash)
- **Input**: C4/C5 — `finding["source_code"]` → `parse_source_url` → `repo_url`, `commit_hash`
- **Class**: CWE-88 → CWE-77
- **Severity**: High+
- **Location**: `clone.py:70` (`git remote add origin <repo_url>`), `:75` (`git fetch --depth=1 origin <commit_hash>`), `:96` (`git clone <repo_url>`), `:104` (`git checkout <commit_hash>`)
- **Gate 0**: Not intended (same reasoning as VULN-701).
- **Gate 1**: Reachable — `benchmark/run.py:124` `phase_clone` → `clone_at_commit`.
- **Gate 2a**: Attacker = author of benchmark JSON fed to the harness.
- **Gate 2b**: None. `parse_source_url` (`clone.py:10-20`) does zero validation; `repo_url`/`commit_hash` reach `git` with no `--`, no leading-dash check, no transport allowlist.
- **Gate 3**: `ext::` repo_url → RCE; `commit_hash = "--upload-pack=<cmd>"` or other leading-dash → fetch/checkout option injection.
- **Data Flow**: benchmark `*.json` → `load_all_benchmarks` (`benchmark/run.py:57-65`) → `parse_source_url` → `clone_at_commit` (`benchmark/run.py:124`) → git subprocesses (`clone.py:69-106`).
- **Root Cause**: Same missing `--`/transport-allowlist guard as VULN-701, on a second entry point.

---

## Cross-class flags (for other partitions)
- **CROSS-CLASS (C6, `scan.py:243`/`scan_status`, LOG)** — attacker-controlled scan-log lines echoed to console (log injection).
- **CROSS-CLASS (C8, `analyze_misses.py:86-104`, LOG)** — attacker `finding["description"]` fed to unbounded regexes in `extract_identifiers` (ReDoS/DoS).
- **Note (C7/C8, prompt injection)** — untrusted README/finding concatenated into `claude -p` prompts (`judge.py:74-96`, `analyze_misses.py:233-252`). Not an INJ-class code/command sink (list-form argv); flagged as prompt-injection surface only.
