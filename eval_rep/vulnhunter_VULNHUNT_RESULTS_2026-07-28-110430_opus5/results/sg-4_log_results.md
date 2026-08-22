# SG-4 — LOG class trace results

**Partition:** harness benchmark + miss analysis (EP-4 `local_harness.benchmark.run`, EP-5 `local_harness.benchmark.analyze_misses`)
**Class group:** LOG (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow)
**Mode:** read-only static analysis (Grep/Glob/Read only). No project code executed.

---

## Disposition table

| # | Input | Disposition |
|---|---|---|
| 44 | ground-truth JSON `findings` (`benchmark/run.py:56-65`) | **CANDIDATE** → VULN-403 (state/clone-dir key collision); CROSS-CLASS (INJ) for argv/path |
| 45 | `repo_url` / `repo_name` / `commit_hash` (`clone.py:10-20`) | **CANDIDATE** → VULN-402 (commit-pin bypass); CROSS-CLASS (INJ) CWE-88/CWE-22 |
| 46 | CLI flags `--repos --findings --max-workers --skip-stable --force-*` | **DESIGN-INTENT** (AP-C operator, same privilege as running the binary; `--max-workers` bounds only the operator's own thread pool) |
| 47 | `state.json` (`run.py:96-104`) | **SAFE** — read via `json.load` (no deserialization gadget); consumers only `.get()` scalars into report text. Poisoning of this file is the *effect* of VULN-401, tracked there |
| 48 | `finding_history.json` (`finding_history.py:14-22`) | **CANDIDATE** → VULN-401 (second-order consumer: `get_stable_findings` → `--skip-stable`) |
| 49 | child-process JSONL `event` / `cost_data` (`scan.py:117-174`) | **SAFE (Low residual)** — `_tail_lines` caps the read at 64 KB (`scan.py:38`), Python ints don't overflow, and values land only in report text. A non-dict `modelUsage` raises `AttributeError` outside the `except json.JSONDecodeError` (`scan.py:156`), aborting one tally — self-inflicted crash, no capability gain |
| 51 | judge stdout `judgments[i]["finding_id"]` → state keys | **CANDIDATE** → VULN-401 |
| 52 | LLM diagnostic stdout (`analyze_misses.py:303-316`) | **SAFE** — brace-slice + `json.loads` only; fields reach `MISS_ANALYSIS.md`/`miss_analysis.json` as text, never a key, path, or argv element |
| 53 | `--state-file`, `miss["results_dir"]` (`analyze_misses.py:369-386`) | **CROSS-CLASS** (input #53, `analyze_misses.py:262-274`, suspected class: INJ) — `results_dir`/`repo_dir` derive from an untrusted directory name inside the clone and are interpolated into the diagnostic prompt and `--add-dir` argv. No LOG-class sink |
| 54 | finding-description regexes (`analyze_misses.py:78-106`) | **CANDIDATE** → VULN-404 (polynomial ReDoS) |
| 55 | `*_VULNHUNT_RESULTS_*` directory names in clone (`scan.py:52-114`) | **CANDIDATE** → VULN-405 (rmtree-on-symlink abort); traversal/deletion outside the clone is **SAFE** (see analysis) |
| 57 | scan README → judge prompt (`judge.py:47-53`) | **CANDIDATE** (contributing vector) → VULN-401. No nonce envelope; this is what makes #51 attacker-steered rather than merely model-noise |

**Absent-input analysis:** no security check in this partition is gated on the presence of an input. `load_state` (`run.py:96-104`) fails *open* to `{"scan_targets":{},"judgments":{},"model":MODEL}` when `state.json` is missing or corrupt, but that only forces a re-scan (more work, not less validation). `get_stable_findings` returns `set()` when history is absent → nothing skipped → fail-closed. No CVB candidates.

---

## Candidates

### [VULN-401] Judge-supplied `finding_id` becomes an unvalidated state/history key, letting a scanned repo forge its own benchmark verdict and permanently suppress future scanning
- **Input**: #51 (judge stdout `judgments[i]["finding_id"]`), steered by #57 (scan README embedded in the judge prompt with no nonce envelope); #48 is the second-order consumer
- **Class**: CWE-807 (reliance on untrusted input in a security decision) / CWE-345 (insufficient verification of data authenticity); state-key isolation failure
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/run.py:286-299` (`fid = judgment["finding_id"]` → `state["judgments"][fid] = {...}`); source `harness/local_harness/benchmark/judge.py:131-151`; prompt construction `harness/local_harness/benchmark/judge.py:74-86`
- **Gate 0 (intended behavior?)**: No. The judge is designed to *report* a verdict per finding the harness asked about; it is not designed to invent finding IDs or overwrite unrelated ones. `phase_judge` builds `findings_to_judge` itself (`run.py:255-259`) and then discards that authority by keying on the model's echo. `next((f for f in findings_to_judge if f["finding_id"] == fid), {})` (`run.py:288`) already anticipates a mismatch and silently degrades to `{}` instead of rejecting.
- **Gate 1 (reachable?)**: Reachable. `judge_findings_batch` — 1 production call site (`run.py:284`), on the default path (`main` → `phase_judge`, `run.py:444`); no dev-only guard. `update_history` — 1 production call site (`run.py:448`). `get_stable_findings` — 1 production call site (`run.py:407`).
- **Gate 2a (attacker-controlled?)**: Yes, two hops. AP-A controls the scanned repository's contents → the scan writes `<repo>/*_VULNHUNT_RESULTS_*/README.md` → `read_results_report` (`judge.py:47-53`) → interpolated raw into the judge prompt at `judge.py:76` with **no nonce/delimiter envelope** (contrast the envelope pattern the threat model records for SK-61/63). The judge runs with `--output-format text` and its output is the only thing determining `fid`. Even absent injection, `fid` is model output — trust tier **M**, which the threat model defines as attacker-derived, not independent.
- **Gate 2b (sanitization?)**: None. `_parse_judge_output` (`judge.py:131-151`) brace-slices `[`…`]` and `json.loads`, then checks only `isinstance(judgments, list)` — no schema, no per-element type check, no membership check that `fid ∈ {f["finding_id"] for f in findings_to_judge}`, no cardinality check that `len(judgments) == len(findings_to_judge)`. `run.py:287` then does a bare `judgment["finding_id"]` subscript on a dict the model authored.
- **Gate 3 (new capability?)**: Concrete and beyond the AP-A baseline ("can publish repository content the operator chooses to scan"):
  1. **Verdict forgery** — emit `{"finding_id": "VULN-007", "detected": true, ...}` for a finding the scanner actually missed; `run.py:289` overwrites `state["judgments"]["VULN-007"]`, `generate_tally` (`tally.py:36-64`) counts it as a true positive, and `BENCHMARK_REPORT.md` reports an inflated detection rate. The operator's own repo's vulnerabilities are recorded as caught.
  2. **Cross-target overwrite** — `fid` is not scoped to `key`, so a judgment emitted while judging repo A can overwrite the stored judgment for a finding belonging to repo B (`scan_target` is rewritten to A at `run.py:290`). The dict key provides none of the (target, finding) isolation the data model assumes.
  3. **Persistent suppression** — the forged `detected: true` flows to `update_history` (`finding_history.py:54-55`), appending a timestamp to `history[fid]["detected"]` in `finding_history.json`. After three such runs `get_stable_findings(threshold=3)` (`finding_history.py:64-85`) returns that ID and `--skip-stable` (`run.py:406-416`) **removes the finding from the target set entirely**, so the harness stops ever testing for it. Nothing in `update_history` re-validates that `fid` was in scope beyond `in_scope` membership (`finding_history.py:37-45`) — and forging an in-scope ID is exactly the easy case.
  4. **Run abort** — omitting `finding_id` from one array element raises `KeyError` at `run.py:287`, unhandled through `phase_judge`/`main`, discarding the un-`save_state`d judgments for that target.
  No existing path gives AP-A the ability to write `benchmark_results/state.json` or `finding_history.json` directly.
- **Entry Point**: `python -m local_harness.benchmark.run` (phase 3, `run.py:444`)
- **Data Flow**: attacker repo content → scanned by `scan_folder` (`scan.py:206-224`) → `<clone>/*_VULNHUNT_RESULTS_*/README.md` → `find_results_dir` (`scan.py:52-61`) → `read_results_report` (`judge.py:47-53`) → f-string prompt, no envelope (`judge.py:74-86`) → `subprocess.run(["claude", "-p", prompt, ...])` (`judge.py:92-98`) → `_parse_judge_output` brace-slice + `json.loads` (`judge.py:135-146`) → `fid = judgment["finding_id"]` (`run.py:287`) → `state["judgments"][fid]` (`run.py:289`) → `atomic_write_json(STATE_FILE, state)` (`run.py:109`, `config.py:47-67`) → `generate_tally` (`tally.py:36`) **and** `update_history` (`finding_history.py:46-58`) → `finding_history.json` → `get_stable_findings` (`finding_history.py:64-85`) → `--skip-stable` drops the finding (`run.py:409-415`)
- **Root Cause**: The harness treats the LLM judge's echoed identifier as authoritative instead of correlating the verdict back to the finding it asked about, and the prompt that carries attacker-controlled README text into that judge has no nonce envelope separating data from instructions.
- **Exploitability**: Practical for AP-A. Requires only that the operator scan the attacker's repo and that the README the scanner emits carry the injected text; the judge prompt places the full report *above* the benchmark findings and the trailing instruction (`judge.py:74-86`), a favourable position for injection. Persistence (item 3) needs three runs, but items 1, 2 and 4 land on the first. Mitigations are cheap: index judgments positionally or reject any `fid` not in `findings_to_judge`, and wrap `results_report` in a random nonce envelope.

### [VULN-402] Clone is never verified to be at the requested commit — 8-char prefix reuse check and unverified `FETCH_HEAD` let a repo serve arbitrary content for a pinned SHA
- **Input**: #45 (`commit_hash` from `parse_source_url`, `clone.py:10-20`), derived from #44
- **Class**: CWE-345 (insufficient verification of data authenticity); TOCTOU across API boundaries
- **Severity**: Medium
- **Location**: `harness/local_harness/clone.py:28-38` (`is_at_commit`), `clone.py:74-85` (fetch/checkout fast path)
- **Gate 0 (intended behavior?)**: No — the module's own docstring is "Clone repositories at specific commit hashes for benchmarking" and `clone_at_commit`'s contract is to pin. A pin that does not verify what it pinned is a defect in the pin, not a feature.
- **Gate 1 (reachable?)**: Reachable. `clone_at_commit` — 1 production call site in this partition (`run.py:124`, on the default `phase_clone` path, `run.py:436`), no dev-only guard. (`vulnhunter-agent/agent/clone.py` defines a *separate* `clone_at_commit`; not this one.)
- **Gate 2a (attacker-controlled?)**: Two-sided. `commit_hash` is `source_code_url.rstrip("/").split("/")[-1]` (`clone.py:15-18`) with zero validation — never checked against `^[0-9a-f]{7,40}$` — so it may be a branch name, tag, or `HEAD`. The *remote* is `repo_url`, i.e. the attacker's repository (AP-A), and it decides what a non-SHA ref resolves to.
- **Gate 2b (sanitization?)**: None. Three independent gaps: (a) `is_at_commit` returns True on `result.stdout.strip().startswith(commit_hash[:8])` (`clone.py:36`) — an 8-hex-char prefix, ~2^32 space, and a truncated/short `commit_hash` (e.g. `"a"`) matches almost anything; (b) the fast path fetches `commit_hash` as a ref and checks out `FETCH_HEAD` (`clone.py:79-82`) with **no** `git rev-parse HEAD == commit_hash` afterwards, so a non-SHA ref silently resolves server-side; (c) the fallback `git checkout commit_hash` (`clone.py:103-106`) checks only `returncode`, which succeeds for any resolvable ref. Contrast `vulnhunter-agent/agent/clone.py:31`, which does validate its refs.
- **Gate 3 (new capability?)**: The benchmark's entire premise is that a given SHA contains a given known vulnerability. Breaking the pin means the harness scans content the operator never reviewed, then feeds that content to `scan_folder`, which launches `claude` with `--allowedTools Read Write Edit Bash Agent` and `--permission-mode acceptEdits` (`scan.py:206-224`). "Content at a reviewed SHA" and "whatever the remote serves for this ref today" are materially different trust positions, and the code claims the former. Additionally, prefix reuse (`clone.py:51-54`) causes a *stale* clone at a colliding commit to be silently accepted and never re-fetched. No existing path grants AP-A this substitution.
- **Entry Point**: `python -m local_harness.benchmark.run` (phase 1, `run.py:436`)
- **Data Flow**: `ground_truth/*.json` `source_code` (`run.py:56-61`) → `parse_source_url` (`clone.py:15-20`) → `finding["_commit_hash"]` (`run.py:63`) → `deduplicate_targets` (`run.py:77-85`) → `clone_at_commit(repo_url, commit_hash, clone_dir)` (`run.py:124`) → `is_at_commit` prefix check (`clone.py:36`) **or** `git fetch --depth=1 origin <ref>` + `git checkout FETCH_HEAD` (`clone.py:74-82`) → clone dir → `scan_folder` (`scan.py:206-224`, `--permission-mode acceptEdits` over that tree)
- **Root Cause**: `commit_hash` is never shape-validated as a full SHA, and no post-checkout `git rev-parse HEAD` equality assertion exists on any of the three code paths that claim to pin.
- **Exploitability**: Requires the operator to add the attacker's URL to ground truth (or the attacker to control a repo already listed). Given that, the fast path is the default and silently accepts whatever the remote resolves. Fix is two lines: validate `^[0-9a-f]{40}$` and assert `rev-parse HEAD == commit_hash` after checkout.

### [VULN-403] `target_dir_name` builds the clone-dir and state key by ambiguous concatenation of an 8-char-truncated hash, allowing distinct benchmark targets to collide
- **Input**: #44 (`_repo_name`, `_commit_hash` from ground-truth JSON)
- **Class**: CWE-1023 / cache-key collision (cache & state isolation failure)
- **Severity**: Low
- **Location**: `harness/local_harness/clone.py:23-25`; consumed at `harness/local_harness/benchmark/run.py:77-86`
- **Gate 0 (intended behavior?)**: The docstring claims "a **unique** directory name for a repo at a specific commit" — uniqueness is the stated contract, so a collision is a defect, not a feature.
- **Gate 1 (reachable?)**: Reachable. `target_dir_name` — 1 production call site (`run.py:77`), on the unconditional `deduplicate_targets` path (`run.py:379`).
- **Gate 2a (attacker-controlled?)**: Both components come from the attacker-influenced `source_code` URL (`clone.py:17-19`); `repo_name` is a raw path segment and may itself contain `_`.
- **Gate 2b (sanitization?)**: None. `f"{repo_name}_{commit_hash[:8]}"` — the `_` separator is not escaped out of `repo_name`, so `("app_v2", "deadbeef…")` and `("app", "v2_deadb…")` produce the same key; independently, truncating to 8 hex chars collides for any two commits sharing a prefix.
- **Gate 3 (new capability?)**: The key is simultaneously the `clone_dir` basename (`run.py:84`), the `state["scan_targets"]` key (`run.py:130-143`), and the dedupe identity (`run.py:78`). A collision merges two targets: only one repo is cloned, findings from both are judged against that single scan (`run.py:87-92`, `phase_judge` `run.py:232-284`), and `clean_prior_results` (`run.py:179`) deletes the other's results. Compared to VULN-401 this is a weaker, less steerable path to the same corrupted-scorecard outcome, hence Low.
- **Entry Point**: `python -m local_harness.benchmark.run`
- **Data Flow**: `source_code` → `parse_source_url` (`clone.py:15-19`) → `target_dir_name` (`clone.py:25`) → `key` → `targets[key]` (`run.py:78-92`) → `clone_dir` (`run.py:84`) → `state["scan_targets"][key]` (`run.py:130`)
- **Root Cause**: A composite identity is flattened into a delimiter-ambiguous string over a truncated hash instead of being kept as a tuple or hashed in full.
- **Exploitability**: Needs two ground-truth entries whose components collide. Low likelihood in an operator-curated corpus, but the failure is silent — no duplicate-key warning anywhere in `deduplicate_targets`.

### [VULN-404] Polynomial ReDoS in `extract_identifiers` file-path regex
- **Input**: #54 (finding `description` text)
- **Class**: CWE-1333 / CWE-400 (inefficient regular expression complexity)
- **Severity**: Low
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:86`
- **Gate 0 (intended behavior?)**: No — extracting identifiers is intended; degrading superlinearly on adversarial input is not.
- **Gate 1 (reachable?)**: Reachable. `extract_identifiers` — 1 production call site (`analyze_misses.py:147`, inside `locate_loss_phase`), invoked per miss from `_analyze_one` (`analyze_misses.py:410`) on the default path.
- **Gate 2a (attacker-controlled?)**: `description` is read verbatim from `ground_truth/*.json` (`analyze_misses.py:446-454`, `run.py:58-59`) with no length cap.
- **Gate 2b (sanitization?)**: None — no `re.match` timeout (Python's `re` has none), no input truncation, no size guard before the five `findall` calls (`analyze_misses.py:86-104`).
- **Gate 3 (new capability?)**: `r'[\w/.-]+\.\w{1,4}'` places `.` and `-` *inside* the `[\w/.-]+` class that immediately precedes the literal `\.`, so every position in a run like `"a.a.a.a…"` is an ambiguous split point. `re.findall` restarts at each offset, giving quadratic-to-cubic behaviour: a few hundred KB of such text stalls the worker. Because `_analyze_one` runs under `ThreadPoolExecutor(max_workers=3)` (`analyze_misses.py:429`) and Python's `re` engine holds the GIL, three such descriptions hang the whole EP-5 process with no timeout wrapping `locate_loss_phase`. Impact is a local hang of an operator-run analysis tool, not a service — hence Low, not a DoS of a shared resource. The other four patterns are safe: `(?:[A-Z][a-z]+){1,}` (line 103) is unambiguous because `[A-Z]` anchors each repetition, and lines 91/97/100 are alternations over disjoint literals.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**: `ground_truth/*.json` `description` → `_get_finding_description` (`analyze_misses.py:446-454`) → `miss["description"]` (`analyze_misses.py:381`) → `locate_loss_phase` (`analyze_misses.py:410`) → `extract_identifiers` (`analyze_misses.py:147`) → `re.findall(r'[\w/.-]+\.\w{1,4}', description)` (`analyze_misses.py:86`)
- **Exploitability**: Requires a crafted ground-truth description. Straightforward fix: cap `description` length before matching, or make the class non-overlapping (`[\w/-]+(?:\.[\w/-]+)*\.\w{1,4}`).

### [VULN-405] Symlink named `*_VULNHUNT_RESULTS_*` inside a scanned clone aborts the benchmark run via unhandled `rmtree` error
- **Input**: #55 (directory entry names inside the untrusted clone)
- **Class**: CWE-400 / CWE-59 (link following in a cleanup path); missing error handling on a security-relevant cleanup
- **Severity**: Low
- **Location**: `harness/local_harness/scan.py:104-108` (`clean_prior_results`); same pattern at `scan.py:81-89` (`clean_incomplete_results`)
- **Gate 0 (intended behavior?)**: Deleting stale results is intended; crashing the run because the target repo contains a symlink is not.
- **Gate 1 (reachable?)**: Reachable. `clean_prior_results` — 2 production call sites (`run.py:179` in `phase_scan`, `scan.py:300` in the retry loop). `clean_incomplete_results` — 1 production call site (`batch/run.py:75`).
- **Gate 2a (attacker-controlled?)**: Yes — AP-A controls every filename in the cloned repository, including creating a symlink whose name contains `_VULNHUNT_RESULTS_`.
- **Gate 2b (sanitization?)**: The entry filter is `"_VULNHUNT_RESULTS_" in entry` plus `os.path.isdir(full_path)` (`scan.py:105-107`). `os.path.isdir` **follows** symlinks, so a symlink→directory passes the guard; there is no `os.path.islink` check and no `os.path.realpath` containment assertion against `clone_dir`.
- **Gate 2b (arbitrary deletion — explicitly NOT reachable)**: I checked whether this yields deletion outside the clone and it does not. `shutil.rmtree` raises `OSError("Cannot call rmtree on a symbolic link")` when its own top-level `path` is a link, and for entries *inside* a real directory it uses `os.lstat`/`os.unlink` rather than descending through links. So the symlink target's contents are not removed. The `os.remove(log_file)` at `scan.py:111-112` likewise unlinks the symlink itself, not its target. Recording this as SAFE-for-deletion rather than leaving it implied.
- **Gate 3 (new capability?)**: The residual is availability: the `OSError` is unhandled in `clean_prior_results`, propagates through `phase_scan` (`run.py:179`) and `main`, and terminates the benchmark run — one hostile repo in the corpus blocks scanning of every other target. In the retry path (`scan.py:300`) it also propagates out of `scan_folder_with_retry` into the executor, where `scan_targets` catches it (`scan.py:350-354`) and records the target as failed. Beyond the AP-A baseline, but availability-only against a local operator tool.
- **Entry Point**: `python -m local_harness.benchmark.run` (phase 2, `run.py:179`); `python -m local_harness.batch.run` (`batch/run.py:75`)
- **Data Flow**: attacker repo tree → `git clone`/`fetch` (`clone.py:74-106`) → `clone_dir` → `os.listdir` (`scan.py:104`) → `"_VULNHUNT_RESULTS_" in entry` (`scan.py:105`) → `os.path.isdir` follows link (`scan.py:107`) → `shutil.rmtree(full_path)` (`scan.py:108`) → unhandled `OSError`
- **Root Cause**: The cleanup loop classifies entries with a symlink-following predicate and performs an unguarded destructive call, with no `islink`/`realpath`-containment check and no exception handling.
- **Exploitability**: Trivial to trigger (`ln -s /tmp x_VULNHUNT_RESULTS_y` committed to the repo); impact bounded to aborting the operator's own run.

---

## Cross-class referrals

- **CROSS-CLASS (input #45, `harness/local_harness/clone.py:70` and `clone.py:96`, suspected class: INJ)** — `repo_url` reaches `git remote add origin <repo_url>` and `git clone <repo_url> <target_dir>` as a bare argv element with no option-like-argument rejection. `vulnhunter-agent/agent/clone.py:31` implements exactly that guard; this module does not, and there is no `--` separator. CWE-88.
- **CROSS-CLASS (input #45, `harness/local_harness/clone.py:75` and `clone.py:104`, suspected class: INJ)** — `commit_hash` reaches `git fetch --depth=1 origin <commit_hash>` and `git checkout <commit_hash>` unvalidated; a leading `-` is parsed as an option. CWE-88.
- **CROSS-CLASS (input #44/#45, `harness/local_harness/benchmark/run.py:84`, suspected class: INJ)** — `repo_name` (URL path segment, unvalidated) is `os.path.join`-ed into `CLONE_BASE_DIR` to form `clone_dir`, which later becomes an `rmtree` target (`clone.py:57`, `clone.py:91`). Traversal into the clone root. CWE-22.
- **CROSS-CLASS (input #53, `harness/local_harness/benchmark/analyze_misses.py:262-274`, suspected class: INJ)** — `results_dir` / `repo_dir` derive from an attacker-chosen directory name inside the clone and flow into the diagnostic prompt and `--add-dir` argv for a `claude` invocation carrying `--permission-mode acceptEdits` and `Bash(grep|cat|find|head|tail|ls|wc)` tool grants, with no schema validation and no `--` separator.
- **CROSS-CLASS (input #57, `harness/local_harness/scan.py:206-224`, suspected class: INJ)** — `scan_folder` launches `claude` over the untrusted clone with `--allowedTools Read Write Edit Bash Agent` and `--permission-mode acceptEdits`. Noted for completeness; this appears to be the harness's deliberate design (Gate 0) and is not claimed as a LOG finding.

## Classes checked with no match in this partition

Prototype pollution (CWE-1321) — Python only, no recursive merge/`__proto__` sink. Cryptographic operations — no cipher, hash, KDF, RNG, or TLS-verification call anywhere in the file scope; no `verify=False`, no hardcoded secret. Integer overflow — Python integers are arbitrary-precision and no arithmetic on untrusted values feeds an allocation size, index, or loop bound. Deserialization — `json.load`/`json.loads` only; no `pickle`, `yaml.load`, or `eval`. Credential/policy scope over-permissioning — no IAM policy, scoped token, or capability grant is generated here. Race conditions — both `ThreadPoolExecutor` uses confine mutation to the main thread (`run.py:199-220` iterates `results` serially; `analyze_misses.py:428-432` appends from the `as_completed` loop), each worker owns a distinct `clone_dir`, `save_state` is main-thread-only, and `atomic_write_json` (`config.py:47-67`) uses `mkstemp` + `os.replace` for a genuinely atomic swap. `update_history`'s read-modify-write (`finding_history.py:36-60`) is single-process and not concurrent with any other writer.
