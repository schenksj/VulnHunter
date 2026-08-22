# Partition SG-3 — LOG Trace Agent Results

**Class group**: LOG (Race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow, deserialization,
logic flaws)
**Partition**: SG-3 (harness)
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter`
**File scope**: `harness/local_harness/{config.py,clone.py,scan.py,batch/run.py,
batch/utils.py,benchmark/{run.py,judge.py,analyze_misses.py,tally.py,
finding_history.py}}`

## Summary

No LOG-class candidates were found. Every assigned input either reaches sinks in a
**different** class group (INJ command/option injection, NAV path traversal / symlink
following) or reaches no dangerous sink at all in the LOG class group.

Sink-type audit (grep over all 10 in-scope files):

- **Unsafe deserialization**: NONE. Only `json.load` / `json.loads` is used
  (`run.py:59,101`; `scan.py:128,154,247`; `batch/utils.py:139`;
  `judge.py:142`; `analyze_misses.py:310,370,450`; `finding_history.py:19`).
  Python `json` reconstructs only basic types (dict/list/str/int/float/bool/None);
  it does not instantiate attacker classes. This is **not** a LOG dangerous sink
  (the class sink list names pickle / ObjectInputStream / yaml.load / unserialize).
- **Crypto**: NONE. No `hashlib`, `secrets`, `random` (security), `Cipher`, key
  derivation, hardcoded secrets, weak-hash-for-security, TLS-disabling flags
  (`rejectUnauthorized`, `verify=False`, `GIT_SSL_NO_VERIFY`, etc.). `config.py`
  holds only constants (`MODEL = "claude-opus-4-8"`, paths) — no secrets.
- **Prototype pollution**: N/A (Python, JS-only class).
- **Race conditions**: NONE. This is a CLI harness with no HTTP request handler and
  no concurrent-attacker model. `ThreadPoolExecutor` (`scan.py:339`,
  `analyze_misses.py:429`) runs parallel scans on disjoint clone dirs; shared
  `state` is read/modified/written only by the main thread, sequentially, after
  futures complete (`run.py:199-220`, `286-302`). `atomic_write_json`
  (`config.py:47`) uses tempfile + `os.replace`. No check-then-act /
  read-modify-write window exploitable by a concurrent attacker.
- **Resource exhaustion (CWE-400)**: NONE. No request-body collections (no HTTP).
  No attacker-controlled size/count parameter reaches allocation, `LIMIT`/`OFFSET`,
  or array creation. Regexes in `analyze_misses.extract_identifiers` use disjoint
  char classes (`[a-z]` vs `[A-Z]`) and `re.escape` in
  `search_file_for_identifiers` — no catastrophic backtracking (ReDoS). `json`
  parsing is line-by-line with bounded event-schema depth. `os.listdir` over a
  cloned repo is inherent to the designed purpose of scanning arbitrary repos
  (Gate 0).
- **Integer overflow**: NONE. Python arbitrary-precision ints; no C/`ctypes`;
  no allocation sizes or array indices from user input.
- **Cache / state isolation**: N/A. No authorization model exists in this harness
  (trust model: app-auth=NONE, caller-identity=NONE, per-resource-authz=NONE);
  `state.json` / `finding_history.json` carry no authz decisions or credentials.
- **Credential / policy scope**: N/A. The harness generates no IAM policies, scoped
  tokens, OAuth scopes, or capability grants. The `claude` subprocess
  `--allowedTools`/`--permission-mode` grant is an INJ/RCE surface (lead C-1), not
  a LOG credential-scope artifact.

## Per-input dispositions

### Input #23 — benchmark ground-truth `source_code` URL
(`run.py:61` → `_repo_url`,`_repo_name`,`_commit_hash`; local-data, tamperable)

- `parse_source_url` (`clone.py:10-20`) splits the URL; `commit_hash = parts[-1]`,
  `repo_name = parts[4]`.
- `commit_hash` → `clone_at_commit(...)` (`clone.py:41`): `git fetch --depth=1
  origin <commit_hash>` (`clone.py:75`) and `git checkout <commit_hash>`
  (`clone.py:104`); `git clone <repo_url> <target_dir>` (`clone.py:96`). No `--`
  separator, no SHA regex → **option/command injection**.
- `repo_name` → `target_dir_name` (`clone.py:23-25`) → `os.path.join(CLONE_BASE_DIR,
  key)` (`run.py:84`); `..`/`/` in repo_name → **path traversal**; reaches
  `shutil.rmtree(target_dir)` (`clone.py:57,91`) and `git clone … target_dir`.
- `commit_hash` → `is_at_commit` (`clone.py:36`): `stdout.startswith(
  commit_hash[:8])` — a weak 8-hex-prefix comparison. This is a logic-flaw /
  integrity-check weakness, but (a) it is not one of the enumerated LOG dangerous
  sinks (crypto / deser / race / resource / integer-overflow), and (b) Gate 3
  eliminates: an attacker who can tamper ground-truth already controls the
  `commit_hash` field directly and can point the clone wherever they wish; the
  prefix weakness grants no new capability. Benchmark-validity impact only, no
  security boundary crossed.

**Disposition**:
- CROSS-CLASS (#23, `clone.py:75` & `clone.py:104` & `clone.py:96`, suspected class: INJ — CWE-88 option injection / CWE-78)
- CROSS-CLASS (#23, `run.py:84` → `clone.py:57,91,130`, suspected class: NAV — CWE-22 path traversal)
- NO-MATCH (#23) for LOG-class dangerous sinks (the `startswith` prefix check is a weak logic comparison, not a crypto/deser/race/resource sink; fails Gate 3 regardless — no new capability beyond ground-truth tampering)

---

### Input #24 — `REPO_LIST.txt` URLs
(`batch/run.py:37` → `urls`; local-data)

- `parse_repo_list` (`batch/utils.py:16-30`) reads URLs.
- `cmd_scan` (`batch/run.py:52-55`): `name = repo_name_from_url(url)` (URL
  basename), `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)`,
  `shallow_clone(url, target_dir, ...)`.
- `shallow_clone` (`clone.py:120-149`): `git clone --depth 1 <url> <target_dir>`
  (`clone.py:137`). URL unvalidated, no `--` → **option/command injection**.
- `name` → `os.path.join(BATCH_CLONE_BASE_DIR, name)`; `..`/`/` in name →
  **path traversal**; reaches `shutil.rmtree(target_dir)` (`clone.py:130`) and
  `git clone … target_dir` (`clone.py:137`).

**Disposition**:
- CROSS-CLASS (#24, `clone.py:137`, suspected class: INJ — CWE-88/CWE-78)
- CROSS-CLASS (#24, `batch/run.py:54` → `clone.py:130,137`, suspected class: NAV — CWE-22)
- NO-MATCH (#24) for LOG-class dangerous sinks

---

### Input #25 — `state.json` (`results_dir`,`clone_dir`, etc.)
(`run.py:100`; `analyze_misses.py:369`; internal, tamperable)

- `load_state` (`run.py:96-104`) and `analyze_misses.py:369` use `json.load(f)`.
  `json.load` is **safe deserialization** (basic types only) — not a LOG deser
  sink. Local-tamperable file; a deeply-nested JSON crash (CWE-400) is local-trust
  and Gate-3-eliminated (a local attacker who can write `state.json` already has
  full local control — no new capability).
- `results_dir` (from state) → `read_results_report(results_dir)` (`run.py:266` →
  `judge.py:47-53`): `open(os.path.join(results_dir, "README.md"))`, content fed
  to LLM judge. Tampered `results_dir` → arbitrary-file read → **path traversal /
  info disclosure**.
- `results_dir`/`repo_dir` (from state) → `analyze_misses.invoke_diagnostic`
  (`analyze_misses.py:262-274`): `--add-dir repo_dir`, `--add-dir results_dir` on
  the `claude` subprocess → arbitrary dir added to scanner scope; the subprocess
  itself is an RCE-class surface (lead C-1 shape).

**Disposition**:
- CROSS-CLASS (#25, `judge.py:50` via `run.py:266`, suspected class: NAV — CWE-22/CWE-200 arbitrary file read)
- CROSS-CLASS (#25, `analyze_misses.py:271-272` (`--add-dir`), suspected class: INJ/NAV — CWE-22/CWE-78 scope widening / RCE-adjacent)
- NO-MATCH (#25) for LOG-class dangerous sinks (`json.load` is safe deser; no crypto/race/resource/integer-overflow sink)

---

### Input #26 — scan log JSONL `event`
(`scan.py:128,154,247`; internal, repo-influenced)

- `scan.py` writes stream-json lines from the `claude` subprocess to
  `benchmark_scan.log`, then parses each line with `json.loads` in
  `is_rate_limit_failure` / `extract_cost_from_log` / the streaming loop.
  `json.loads` is **safe deserialization** (basic types). The event schema
  (tool_use / tool_result / result) is fixed by the `claude` CLI; repo content
  appears only as string **values**, not as attacker-controlled nesting depth →
  no recursive-parsing / billion-laughs DoS.
- Parsed `event` is only field-accessed (`.get("type")`, `.get("api_error_status")`,
  `.get("modelUsage")`, `.get("total_cost_usd")`, …) for metrics/status. No
  crypto, no path, no code-exec, no allocation sink consumes event fields.

**Disposition**:
- NO-MATCH (#26) for LOG-class dangerous sinks

---

### Input #27 — cloned repo tree (scan target) `entry` (listdir)
(`scan.py:56,81,104`; external-repo)

- `find_results_dir` / `clean_prior_results` / `clean_incomplete_results`
  (`scan.py:52-114`) iterate `os.listdir(clone_dir)`; for any `entry` containing
  `_VULNHUNT_RESULTS_`, they `os.path.join(clone_dir, entry)` then
  `shutil.rmtree(full_path)` (`scan.py:88,108`) with default `symlinks=False`.
  `os.listdir` returns only in-dir basenames (no `/`, no `..`), so direct
  traversal is not possible, but a planted **symlink** named
  `*_VULNHUNT_RESULTS_*` is followed by `rmtree` (delete) and by
  `shutil.copytree(src, dst)` (`batch/utils.py:68-73`, default `symlinks=False`)
  → **symlink-following** read/delete of attacker-chosen targets (lead C-7).
- These are path/symlink-resolution issues (CWE-59/CWE-22/CWE-200). No
  check-then-act race exploitable by a concurrent attacker (single-threaded,
  static cloned tree); the `os.path.isdir` → `rmtree` sequence is a filesystem
  TOCTOU only in the presence of an active local attacker swapping inodes during
  the call — not a LOG race-condition candidate per the class (no concurrent
  attacker request model, no invariant violation).

**Disposition**:
- CROSS-CLASS (#27, `scan.py:88,108` & `batch/utils.py:73`, suspected class: NAV — CWE-59/CWE-22 symlink following → delete / info disclosure)
- NO-MATCH (#27) for LOG-class dangerous sinks

---

### Input #28 — `--state-file` override
(`analyze_misses.py:362` → `state_file`; local / operator CLI)

- `state_file` → `os.path.isfile` check (`analyze_misses.py:364`) then
  `json.load(f)` (`analyze_misses.py:369`). `json.load` is safe deser.
- Path is an operator CLI flag (local-trust per partition: "Operator CLI/flags
  are local-trust"). Gate 0: choosing which state file to load is the tool's
  designed purpose. No security boundary crossed.

**Disposition**:
- NO-MATCH (#28) for LOG-class dangerous sinks (operator-local trust; `json.load` is safe deserialization)

---

## Mandatory post-checks

### Absent-input analysis
N/A for LOG. This is a CLI harness with no HTTP request handler, no authentication,
no CSRF check, no rate limit on inbound requests, and no session validation. No
input in the inventory gates a security-critical code block whose omission would
fail open. `--state-file` omitted → falls back to the default `STATE_FILE`
(`config.py:13`); no security check is skipped. No Conditional Validation Bypass
candidate in the LOG class group.

### Authentication branch enumeration
N/A. The harness performs no authentication (trust model: app-auth = NONE).
There are no auth-method branches to enumerate.

### Completeness check
All 6 inputs (#23–#28) have a recorded disposition. Every row is either NO-MATCH
(for LOG sinks) or CROSS-CLASS (INJ / NAV). No LOG CANDIDATE was produced because
no input reaches a LOG-class dangerous sink (the only "deserialization" present is
`json.load`/`json.loads`, which is safe; no crypto/RNG/TLS, no concurrent-attacker
race surface, no attacker-controlled allocation/size sink, no integer-overflow
sink, no prototype-pollution merge function, and no authz cache/credential-scope
artifact).
