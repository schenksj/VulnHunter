# Partition SG-6 — LOG class trace results

Target: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY static analysis)
Class group: Race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow.
Entry point group: **G6** (`python -m local_harness.benchmark.run`) — threat model row G6 is all-`NONE`, so the Gate 3 baseline is exactly *"can cause this entry point to run against content they control"*.

---

## Disposition table (all 17 assigned inputs)

| Input | Disposition | Note |
|---|---|---|
| H-10 `--scan-only` | SAFE | operator-supplied boolean; only selects which phases run (`run.py:439-442`). No LOG sink. |
| H-11 `--judge-only` | SAFE | operator boolean; branch selector (`run.py:435`). |
| H-12 `--tally-only` | SAFE | operator boolean; branch selector (`run.py:431`). |
| H-13 `--force-rescan` / `--force-rejudge` | SAFE | operator booleans. Note: default `False` is what *enables* VULN-101 (skip-on-planted-results); the flag itself is not the defect. |
| H-14 `--repos` / `--findings` / `--skip-stable` | SAFE | operator strings; `--repos` is a `.lower()` substring filter (`run.py:383`), `--findings` a comma split into a set (`run.py:390`). Both only *narrow* the target dict. Per threat model, CLI flags are explicitly **not** attacker-controlled. |
| H-15 `--max-workers` | DESIGN-INTENT | `int` type-constrained (`run.py:363`), fed to `ThreadPoolExecutor(max_workers=...)` (`scan.py:339`). Unbounded worker count is a real allocation knob (CWE-770) but the value is operator-supplied and the feature exists for the operator's own tuning — Gate 0 eliminates. Negative/zero raises `ValueError` at pool construction, fail-closed. |
| H-16 ground-truth `repo_url` | **CROSS-CLASS** | see CROSS-1 (argv/URL scheme → INJ). LOG-side: contributes to VULN-100. |
| H-17 ground-truth `commit_hash` | **CANDIDATE** VULN-100 | 8-hex truncation used as identity/cache key. |
| H-18 ground-truth `finding_id`/`type`/`description` | **CROSS-CLASS** | see CROSS-2 (judge prompt injection → INJ). LOG-side: `finding_id` is the unbounded key for `finding_history.json` — see VULN-104. |
| H-19 state JSON (`results_dir`,`clone_dir` reused as paths) | **CANDIDATE** VULN-101, VULN-103 | `results_dir` is a repo-controlled directory *name* chosen by `find_results_dir`; `clone_dir` is re-derived into `benchmark_scan.log` at `run.py:321`. |
| H-20 history JSON | **CANDIDATE** VULN-104 | model-influenced `detected` flags gate `--skip-stable`. |
| H-21 cloned repo dirs matching `_VULNHUNT_RESULTS_` | **CANDIDATE** VULN-101 | planted results directory defeats the scan-needed check. |
| H-22 `README.md` size gate | **CANDIDATE** VULN-102 | gate is a *lower* bound only (`> 100`); no upper bound anywhere on the path to memory + argv. |
| H-23 `benchmark_scan.log` `total_cost_usd` / `modelUsage` | **CANDIDATE** VULN-103 | log file lives inside a directory the scanned agent can write. |
| H-24 `api_error_status` / last log line | **CANDIDATE** VULN-103 | same file; forged `429` drives the retry loop. |
| H-25 scanner `README.md` → judge prompt | **CROSS-CLASS** + **CANDIDATE** VULN-102 | prompt injection is INJ (CROSS-2); the unbounded read/argv is the LOG finding. |
| H-26 judge JSON → state → tally markdown | **CANDIDATE** VULN-105 | LLM output consumed without shape or membership validation. |
| — (scan.py timeout path, reached by H-21) | **CANDIDATE** VULN-106 | `SCAN_TIMEOUT` is not enforceable; `proc.kill()` leaves grandchildren holding stdout. |

Absent-input analysis and cross-class referrals follow the candidates.

---

## Candidates

### [VULN-100] Scan-target cache key omits the repo owner and truncates the commit to 8 hex chars
- **Input**: H-16/H-17: ground-truth JSON `finding["source_code"]` → `repo_url`, `repo_name`, `commit_hash`
- **Class**: CWE-706 / CWE-1023 (incorrect resource-identifier resolution via truncated + incomplete key); cache-key-completeness failure per the LOG class file
- **Severity**: Medium
- **Location**: `harness/local_harness/clone.py:23-25`, `:36`; consumed at `harness/local_harness/benchmark/run.py:77-86`
- **Gate 0 (intended behavior?)**: No. The dict is explicitly a *de-duplication* key (`deduplicate_targets` docstring, `run.py:69-73`); de-duplicating two genuinely different repos is not the designed behavior, it is the key being under-specified.
- **Gate 1 (reachable?)**: `target_dir_name` — production call sites: `run.py:77`, and `batch/run.py` sibling usage. `is_at_commit` — `clone.py:52` on the production clone path. Reachable.
- **Gate 2a (attacker-controlled?)**: `source_code` comes from the ground-truth JSON glob (`run.py:56-61`), classified **untrusted data file** in the partition, and `repo_name`/`commit_hash` are raw URL segments with, per the partition header, *no scheme/host/charset validation*. Origin is not trusted.
- **Gate 2b (sanitization?)**: None. `parse_source_url` (`clone.py:15-20`) does `rstrip("/").split("/")` and index-picks; it never validates the host, never checks `commit_hash` is hex, and never records the owner segment (`parts[3]`) anywhere.
- **Gate 3 (new capability?)**: Two distinct benchmark entries — `github.com/orgA/foo/tree/abc12345…` and `github.com/orgB/foo/tree/abc12345…` — produce the identical key `foo_abc12345`. `run.py:78` (`if key not in targets`) keeps the **first** `repo_url` and silently attaches the second entry's findings to it, so `orgB`'s findings are judged against `orgA`'s scan and vice-versa. Because the owner is dropped entirely, the collision needs only a same-named repo (trivially attacker-arranged: fork/create `foo` under any org) plus an 8-hex-prefix match — and the attacker chooses their own commit, so the prefix is *brute-forceable at will*, not a birthday accident. The result is a scan target whose contents the attacker fully substitutes for another entry's. Not obtainable from the baseline ("publish a repo and get it scanned"), which does not include *displacing another benchmark entry's scan*.
- **Compounding**: `is_at_commit` (`clone.py:36`) validates a reused clone with `stdout.strip().startswith(commit_hash[:8])` — an 8-character prefix, not the full 40-hex SHA. A clone left at a different commit sharing the prefix is accepted as "at the correct commit" and re-used without re-fetching (`clone.py:52-54`). The `git fetch` itself uses the full `commit_hash` (`clone.py:75`), so this weak check only governs the *reuse* path — which is the path that skips verification.
- **Entry Point**: G6, `python -m local_harness.benchmark.run`
- **Data Flow**: ground-truth JSON `source_code` → `parse_source_url` `clone.py:15-20` → `repo_name`=`parts[4]`, `commit_hash`=`parts[-1]` → `run.py:61-64` → `target_dir_name` `clone.py:25` → `key` → `targets[key]` `run.py:77-86` → `clone_dir` `run.py:84` → `clone_at_commit` `run.py:124` → `is_at_commit` `clone.py:36`
- **Root Cause**: The identity of a scan target is (host, owner, repo, full commit SHA); the code encodes only (repo, first 8 chars of commit).
- **Exploitability**: Practical. Requires authoring a benchmark entry or a repo whose name collides; commit prefix is chosen by the attacker via commit-message grinding.

### [VULN-101] Repo-planted `*_VULNHUNT_RESULTS_*` directory suppresses the scan and substitutes attacker-authored findings
- **Input**: H-21 (cloned repo content: directory names) → H-19 (`state["scan_targets"][key]["results_dir"]`)
- **Class**: CWE-345 (insufficient verification of data authenticity) with CWE-346 (origin validation error); LOG "incorrect access-control / missing check on a security-critical path" + audit-trail manipulation
- **Severity**: High — benchmark/audit-trail manipulation, and the substituted content is then fed to an LLM with the operator's credentials
- **Location**: `harness/local_harness/scan.py:52-70`; gate at `harness/local_harness/benchmark/run.py:162-169`
- **Gate 0 (intended behavior?)**: No. Gate 0's carve-out is for features serving the caller. Here the "feature" is a *resume-detection check* — `has_valid_results` exists to avoid re-scanning work the harness itself already did. A check that cannot distinguish the harness's own output from the audited repo's planted output is a defect in the check, and the shared file states Gate 0 does not apply when the designed behavior is a security check being conditionally skipped.
- **Gate 1 (reachable?)**: `has_valid_results` production call sites: `run.py:162`, `scan.py:262`. `find_results_dir`: `scan.py:66`, `scan.py:279`, `run.py:163`. All production, none test-only.
- **Gate 2a (attacker-controlled?)**: Directly. The partition's trust key defines **repo-controlled** as "content of the repository under scan (files, filenames, planted directories) — adversarial by definition". The check runs on `target["clone_dir"]` (`run.py:162`) *after* `phase_clone` has checked the repo out (`run.py:436-437`), so every listed entry is the attacker's.
- **Gate 2b (sanitization?)**: None that discriminates origin. The entire validation is: substring `"_VULNHUNT_RESULTS_" in entry` (`scan.py:57`), `os.path.isdir` (`scan.py:59`), and `README.md` exists with `os.path.getsize(readme) > 100` (`scan.py:70`). No manifest signature, no cross-check against `state`, no timestamp/ownership check, no verification that the directory postdates the clone. `local_harness/config.py` ships `atomic_write_json` but nothing that authenticates a results directory. The agent side has `agent/manifest.py` + `scan_manifest.schema.json` (Draft-2020-12 validation), but the harness never invokes it on the discovered directory — verified: no import of `manifest` anywhere under `harness/`.
- **Gate 2b (empirical)**: Read the defense source directly (`scan.py:64-70`). It is a size floor, not an authenticity check. Treated as ineffective on the evidence of its own source, not on assumption.
- **Gate 3 (new capability?)**: Concretely, the attacker gets: (1) **their repo is never actually scanned** — `run.py:162-169` marks `status="scanned"` and `continue`s before `to_scan.append` at `:171`, so `phase_scan` never launches `claude` against them; (2) **`state["scan_targets"][key]["results_dir"]` points at their directory**; (3) `phase_judge` reads *their* `README.md` (`run.py:266` → `judge.py:47-53`) and sends it as the "Scanner Results Report" to the judge model (`judge.py:74-86`); (4) the resulting judgments flow into `tally.json`, `BENCHMARK_REPORT.md` (`tally.py:218`) and `finding_history.json` (`run.py:448`). The attacker thereby dictates the recorded detection rate for their repo and hides that no scan occurred. None of this is in the documented G6 baseline, which grants only "publish a repository and get it scanned."
- **Note — `clean_prior_results` does not mitigate**: it is invoked only for targets already in `to_scan` (`run.py:178-181`), i.e. *after* the planted directory has caused the `continue` at `run.py:169`. It never runs on a suppressed target.
- **Note — non-determinism even when a real scan happens**: `find_results_dir` returns the **first** matching `os.listdir` entry (`scan.py:56-61`); `os.listdir` order is arbitrary. With both a planted and a genuine results directory present, which one is reported is unspecified. Same root cause, same fix.
- **Note — blast radius beyond the attacker's own target**: `scan_folder` launches the scanner with `--add-dir os.path.dirname(folder_path)` (`scan.py:214`), i.e. **`CLONE_BASE_DIR`**, plus `--permission-mode acceptEdits` and `Bash`/`Write` in `--allowedTools` (`scan.py:210-211`). A scanned repo that induces tool use therefore has write access to *sibling* targets' clone directories, so it can plant `_VULNHUNT_RESULTS_` directories into other benchmark entries. This is a state-isolation failure across scan targets, not merely a self-affecting one — it defeats the "self-only impact" objection outright.
- **Entry Point**: G6
- **Data Flow**: attacker repo contains `X_VULNHUNT_RESULTS_Y/README.md` (>100 B) → `git clone`/`checkout` `clone.py:79-83`/`:103-106` → `run.py:162` `has_valid_results` → `scan.py:66` `find_results_dir` → `scan.py:56-60` substring match → `scan.py:69-70` size floor → `run.py:163-169` status set to `scanned`, `results_dir` recorded, scan skipped → `run.py:266` `read_results_report` → `judge.py:49-53` → `judge.py:76` judge prompt → `run.py:289-299` judgments → `tally.py:218` / `finding_history.py:55-57`
- **Root Cause**: The harness treats any directory inside the untrusted clone whose name contains a fixed substring, holding a >100-byte `README.md`, as its own prior scan output. Provenance is inferred from a filename pattern in attacker-controlled space.
- **Exploitability**: Trivial — commit a directory and a 101-byte README. No timing, no race, no privileged position. Default flags (`--force-rescan` absent) are the vulnerable configuration.

### [VULN-102] Unbounded read of a repo-controlled `README.md` into memory and then into an argv-passed prompt
- **Input**: H-22 (`README.md` size gate) / H-25 (scanner README → judge prompt)
- **Class**: CWE-400 (uncontrolled resource consumption) / CWE-789 (memory allocation with excessive size value)
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/judge.py:47-53`, `:74-86`, `:92-98`; size gate at `harness/local_harness/scan.py:69-70`
- **Gate 0 (intended behavior?)**: No. Reading the scanner's own report is intended; reading an arbitrarily large attacker-authored file with no cap is not a feature the operator would lose.
- **Gate 1 (reachable?)**: `read_results_report` — production call site `run.py:266`. `judge_findings_batch` — `run.py:284`. Both on the default (no-flag) path.
- **Gate 2a (attacker-controlled?)**: Yes, via VULN-101 the `README.md` at `results_dir` is a file the scanned repo committed. Even absent VULN-101 it is **model**-authored output, which the partition's trust key classifies as second-order untrusted.
- **Gate 2b (sanitization?)**: The only size check in the codebase is `os.path.getsize(readme) > 100` (`scan.py:70`) — a *minimum*. Grepped the harness for any truncation of the report: none. `read_results_report` does an unbounded `f.read()` (`judge.py:52-53`). Contrast with `_tail_lines` (`scan.py:38-49`), which *does* bound its read at 65536 bytes — proving the codebase knows the pattern and simply omits it here.
- **Gate 3 (new capability?)**: Two concrete outcomes. (a) **Memory**: a multi-gigabyte `README.md` is slurped whole at `judge.py:53` and then f-string-concatenated into `prompt` at `judge.py:74-86`, roughly tripling peak residency; the harness dies with `MemoryError` after having already spent hours of scanning. (b) **Hard crash well below that**: `prompt` is passed as a single `argv` element to `subprocess.run(["claude", "-p", prompt, ...])` (`judge.py:92-96`). Exceeding `ARG_MAX` raises `OSError: [Errno 7] Argument list too long`. The `try` at `judge.py:91-102` catches **only `subprocess.TimeoutExpired`** — `OSError` propagates out of `judge_findings_batch` → `run.py:284` → `main()` uncaught, terminating the run. Nothing above it catches: `phase_judge` has no handler, and `main` (`run.py:347-449`) has none. So a ~256 KB README (macOS `ARG_MAX`) — six orders of magnitude below any memory limit — reliably aborts the entire benchmark *after* the expensive scan phase completed, and `update_history` (`run.py:448`) never runs, so the run's results are lost.
- **Entry Point**: G6
- **Data Flow**: repo-controlled `README.md` → `judge.py:49` path join → `judge.py:52-53` unbounded `f.read()` → `run.py:266` `report` → `run.py:284` → `judge.py:76` f-string interpolation → `judge.py:93` argv element → `execve` E2BIG
- **Root Cause**: A minimum-size gate is mistaken for a size gate; no maximum bound exists between an untrusted file and both a full-file read and an `execve` argument.
- **Exploitability**: Very practical — commit a 300 KB file. Deterministic, single-shot, no race.

### [VULN-103] `benchmark_scan.log` is inside the scanned repo's writable tree; forged fields corrupt cost accounting and crash the tally
- **Input**: H-23 (`total_cost_usd`, `modelUsage`), H-24 (`api_error_status`, last log line), reaching H-19 (state)
- **Class**: CWE-754 (improper check for unusual conditions) + CWE-345; secondary CWE-400 (retry amplification)
- **Severity**: Medium
- **Location**: `harness/local_harness/scan.py:138-174`, `:117-135`, `:186`, `:238`; consumed at `harness/local_harness/benchmark/run.py:315-329`
- **Gate 0 (intended behavior?)**: No. The log is the harness's own telemetry sink; that the audited repo can write to it is incidental to the `--add-dir` grant, not a feature.
- **Gate 1 (reachable?)**: `extract_cost_from_log` production call sites: `scan.py:269`, `run.py:322`. `is_rate_limit_failure`: `scan.py:308`. All production.
- **Gate 2a (attacker-controlled?)**: Yes. `log_file` defaults to `os.path.join(folder_path, "benchmark_scan.log")` (`scan.py:186`) — *inside the clone directory*, which is exactly the tree the scanner child is granted via `--add-dir folder_path` (`scan.py:213`) with `--allowedTools ... Bash` and `--permission-mode acceptEdits` (`scan.py:210-211`), `cwd=folder_path` (`scan.py:223`). The scanned repo's content steers that agent. Additionally `--add-dir os.path.dirname(folder_path)` (`scan.py:214`) extends the same write reach to every sibling target's log. The `phase_tally` backfill re-reads the file from disk long after the harness closed its handle (`run.py:321-322`), so a write landing at any point after the scan is honoured.
- **Gate 2b (sanitization?)**: None. `json.loads` per line, then `event.get("type") == "result"` and direct `.get()` of attacker-chosen fields (`scan.py:154-169`). No schema validation, no type checks. Only `json.JSONDecodeError` (`scan.py:170`) and `IOError/OSError` (`scan.py:172`) are caught.
- **Gate 3 (new capability?)**: (a) **Uncaught type confusion → run abort.** `model_usage = event.get("modelUsage", {})` then `model_usage.values()` (`scan.py:157`): if the forged value is a list or string, `AttributeError` is raised — *not* in the caught set. At `run.py:322` (`phase_tally`) this propagates through `phase_tally` → `main` with no handler, killing the run after all scanning and judging completed. Likewise a string `inputTokens` makes `sum()` raise `TypeError`. (b) **Forged metrics.** `total_cost_usd`, token counts and `num_turns` are copied verbatim into state (`run.py:324-325`, `scan.py:161-169`) and then into `tally.json` / `BENCHMARK_REPORT.md` (`tally.py:78-98`, `:187-216`) — the audited repo dictates the reported cost of auditing it, and `run.py:317` (`if target_data.get("scan_total_cost_usd")`) means a forged non-zero value permanently suppresses the backfill that would correct it. (c) **Retry amplification.** A forged `{"type":"result","api_error_status":429}` on a non-zero-exit scan makes `is_rate_limit_failure` (`scan.py:130`) true, driving `scan_folder_with_retry` through `SCAN_MAX_RETRIES=3` full re-scans with 60/120/240 s sleeps (`scan.py:293-317`, `config.py:24-27`) — up to 4× the API spend and 4× `SCAN_TIMEOUT` (6 h each, `config.py:18`) per target. Bounded, but a 4× cost multiplier chosen by the audited repo. None of (a)–(c) is in the G6 baseline.
- **Entry Point**: G6
- **Data Flow**: scanned repo steers agent → agent writes `<clone_dir>/benchmark_scan.log` (path from `scan.py:186`) → `run.py:321` re-derives the same path from `state[...]["clone_dir"]` → `scan.py:145-174` `extract_cost_from_log` → `run.py:324-325` state → `tally.py:78-98` → `tally.py:218` markdown; and → `scan.py:308` `is_rate_limit_failure` → retry loop `scan.py:293-317`
- **Root Cause**: Harness telemetry is stored inside the untrusted workspace it describes, and is later re-read and consumed as trusted, schema-free JSON.
- **Exploitability**: Requires the scan to invoke a tool the repo can steer — the harness enables `Bash`/`Write` with `acceptEdits`, so the prerequisite is met by design. Deterministic once achieved.

### [VULN-104] `finding_history.json` is written from unvalidated judge output and gates `--skip-stable`
- **Input**: H-20 (history JSON) fed by H-26 (judge `detected`), keyed by H-18 (`finding_id`)
- **Class**: CWE-349 (acceptance of extraneous untrusted data with trusted data) / stored-state poisoning
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/finding_history.py:45-61`, `:64-85`; consumed at `harness/local_harness/benchmark/run.py:406-419`
- **Gate 0 (intended behavior?)**: No — `--skip-stable` is an optimisation, but "a finding the audited repo can mark stable is thereafter never checked" is the security-relevant check being skipped, which the shared file excludes from Gate 0.
- **Gate 1 (reachable?)**: `update_history` — `run.py:448` (unconditional on the default path). `get_stable_findings` — `run.py:407`. Both production.
- **Gate 2a (attacker-controlled?)**: Second-order but complete. `judgment["detected"]` (`finding_history.py:54`) originates from `state["judgments"]` (`run.py:290`), written from `judge.get("detected")` — raw parsed model output (`judge.py:141-146`). The model's input is the results README, which is repo-controlled via VULN-101 or model-authored per the trust key. This is the store-boundary rule: the store is `finding_history.json`, and its only reader, `get_stable_findings`, is traced here.
- **Gate 2b (sanitization?)**: None. `update_history` checks only `judgment.get("detected") is None` (`finding_history.py:47`) and then branches on truthiness (`:54`). No verification that the judgment is well-formed or that the scan it summarises actually ran.
- **Gate 3 (new capability?)**: A repo that gets `detected: true` recorded for its findings on three consecutive runs (`threshold=3`, `run.py:407`) causes `get_stable_findings` to return those IDs, and `run.py:409-415` then deletes them from `targets` — the finding is **never evaluated again** while the operator passes `--skip-stable`, and if all of a target's findings are stable the whole target is dropped (`run.py:414-415`). Combined with VULN-101 (which lets the repo author the report the judge reads), the audited repo achieves permanent, self-perpetuating exclusion from the benchmark. That is a durable suppression capability, not merely a mis-scored run, and is absent from the baseline.
- **Secondary (unbounded growth)**: `history[finding_id]` is keyed by the ground-truth `finding_id` with no cardinality or key-length bound (`finding_history.py:51-52`), and each run appends a timestamp forever with no pruning (`:55-57`); the whole file is `json.load`ed into memory each run (`:18-19`). Monotonic growth, no compaction. Low severity, same file.
- **Entry Point**: G6
- **Data Flow**: repo/model-controlled README → `judge.py:76` prompt → `judge.py:122` `_parse_judge_output` → `judge.py:141-146` `json.loads` → `run.py:290-292` `state["judgments"][fid]["detected"]` → `run.py:448` `update_history` → `finding_history.py:54-57` append → `save_history` `:26` → next run `finding_history.py:18-19` `load_history` → `:78-83` `get_stable_findings` → `run.py:409-415` targets pruned
- **Root Cause**: A model-authored boolean is persisted as ground truth about the scanner's own performance, and is then allowed to suppress future evaluation of that same item.
- **Exploitability**: Requires three runs and `--skip-stable`; the persistence makes it worth the wait.

### [VULN-105] Judge output consumed without shape or membership validation
- **Input**: H-26 (judge JSON → state → tally markdown)
- **Class**: CWE-20 (improper input validation) / CWE-754
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/judge.py:131-151`; consumed at `harness/local_harness/benchmark/run.py:286-300`
- **Gate 0 (intended behavior?)**: No. Parsing the judge's answer is intended; accepting arbitrary shapes and arbitrary keys is not.
- **Gate 1 (reachable?)**: `_parse_judge_output` — `judge.py:122`, itself reached from `run.py:284`. Production, default path.
- **Gate 2a (attacker-controlled?)**: The judge is an LLM whose prompt embeds the repo-controlled report (`judge.py:76`) and the ground-truth descriptions (`judge.py:70`). Trust key: **model** output is second-order untrusted. See CROSS-2 for the injection vector that steers it.
- **Gate 2b (sanitization?)**: `_parse_judge_output` does `text.find("[")` / `text.rfind("]")` and slices (`judge.py:136-139`) — a bracket-scrape, not a parse — then accepts **any** `list` (`judge.py:143-144`). No per-element `isinstance(dict)`, no schema, no check that returned `finding_id`s are a subset of the requested `findings`, no length check. The repo *does* ship Draft-2020-12 validation (`vulnhunter-agent/agent/manifest.py`, `verify_disposition.schema.json`) — it is simply not applied here; grepped `harness/` for `jsonschema`/`manifest` imports: none.
- **Gate 3 (new capability?)**: (a) **Uncaught crash**: `run.py:287` does `judgment["finding_id"]` on each element. A judge returning `[1, 2]` or `["a"]` — trivially induced by injected text since the bracket-scrape will happily lift any array — raises `TypeError: string indices must be integers` / `KeyError`, uncaught through `phase_judge` and `main`, aborting the run before `phase_tally` and `update_history`. (b) **Arbitrary state keys**: `state["judgments"][fid] = {...}` (`run.py:289`) uses the *model's* `fid`, never checked against `findings_to_judge` — the model can invent finding IDs, and `generate_tally` iterates `judgments.items()` wholesale (`tally.py:36`), so fabricated rows land in `tally.json`, in the per-type detection-rate arithmetic (`tally.py:40-46`, `:60-64`), and in `BENCHMARK_REPORT.md` (`tally.py:174-177`). It can equally *omit* a real finding's ID, leaving it silently unjudged. (c) **Report-body injection**: `judgment.get("reasoning", "")` is written raw into the Markdown table and the Missed-Findings section (`tally.py:56`, `tally.py:177`, `tally.py:185`) with no escaping of `|` or newlines — attacker-authored text controls the rendered table structure. The combination lets the audited repo shape the published scorecard; not in the baseline.
- **Entry Point**: G6
- **Data Flow**: judge stdout → `judge.py:122` → `judge.py:136-144` bracket-scrape + bare `list` check → `run.py:286-299` `state["judgments"][model_supplied_fid]` → `tally.py:36-58` → `tally.py:174-185` → `tally.py:218` file write
- **Root Cause**: LLM output is treated as a trusted, well-typed API response; the array is validated for being an array and nothing else.
- **Exploitability**: Straightforward given any influence over the judge's prompt (CROSS-2), and the crash variant needs only a malformed response, which also occurs naturally.

### [VULN-106] `SCAN_TIMEOUT` is unenforceable: `proc.kill()` leaves grandchildren holding the stdout pipe
- **Input**: reached via H-21 (scanned repo content steering the scanner agent)
- **Class**: CWE-400 (uncontrolled resource consumption) / CWE-404 (improper resource shutdown) — timeout-enforcement bypass
- **Severity**: Medium
- **Location**: `harness/local_harness/scan.py:206-257`
- **Gate 0 (intended behavior?)**: No. `SCAN_TIMEOUT` exists precisely to bound a runaway scan; a bound that a scanned repo can void is a defect in the bound.
- **Gate 1 (reachable?)**: `scan_folder` — `scan.py:304` via `scan_folder_with_retry` ← `scan.py:341` `scan_targets` ← `run.py:197`. Production, default path.
- **Gate 2a (attacker-controlled?)**: The scanner runs with `Bash` allowed and `acceptEdits` (`scan.py:210-211`) inside the attacker's repo (`cwd=folder_path`, `scan.py:223`), and the repo's own content is the prompt material. Whether a long-lived background process is spawned is therefore repo-influenced.
- **Gate 2b (sanitization?)**: None. `subprocess.Popen` is called **without `start_new_session=True`** and without `process_group=` (`scan.py:206-224`), so the child is not in its own process group; `proc.kill()` (`scan.py:233`) sends `SIGKILL` to the direct `claude` process only. Descendants inherit the same `stdout` write end (`stdout=subprocess.PIPE`, `stderr=subprocess.STDOUT`, `scan.py:217-221`).
- **Gate 3 (new capability?)**: The reader loop `for line in proc.stdout:` (`scan.py:239`) terminates only at EOF, and EOF arrives only when **every** holder of the pipe's write end closes it. Any surviving grandchild keeps it open, so after the timer fires and kills `claude`, the loop blocks indefinitely: `timer.cancel()` (`scan.py:255`) and `proc.wait()` (`scan.py:257`) are never reached, and the worker thread never returns. Since this runs inside `ThreadPoolExecutor` (`scan.py:339-343`), the hung thread consumes one of `MAX_SCAN_WORKERS` (default 5, `config.py:17`) permanently, and `with ThreadPoolExecutor(...)` blocks on shutdown — the *entire* benchmark hangs forever rather than exceeding a 6-hour budget. Concretely the attacker converts a bounded 6-hour scan into an unbounded hang plus orphaned processes that continue spending the operator's API budget outside any accounting. Not in the G6 baseline.
- **Secondary (same function)**: `if timed_out and has_valid_results(folder_path)` (`scan.py:262`) clears the timeout flag when a results directory is present — and per VULN-101 that directory can be planted, so a genuinely timed-out (or killed) scan can be laundered into a "successful" one, with `cost_data` then read from the attacker-writable log (`scan.py:269`, see VULN-103).
- **Entry Point**: G6
- **Data Flow**: repo content → scanner agent (`scan.py:206-224`) spawns descendant inheriting stdout → `SCAN_TIMEOUT` timer `scan.py:235` → `_kill_on_timeout` `scan.py:229-233` kills only `proc` → `scan.py:239` loop never sees EOF → `scan.py:255-257` unreachable → worker thread pinned → `scan.py:339` pool never drains
- **Root Cause**: Timeout enforcement targets a single PID while the resource being bounded is a process *tree*, and loop termination depends on that tree closing a shared pipe.
- **Exploitability**: Any backgrounded process that outlives the agent triggers it, including accidentally (a dev server, a watch task) — so it is both an attack and a latent reliability bug.

---

## Absent-input analysis (mandatory pass)

Re-examined every assigned input for fail-open behaviour when omitted:

- **Ground-truth `source_code` key absent** → `finding["source_code"]` raises `KeyError` at `run.py:61`, uncaught. Fails closed (crash), not a bypass. Same for `finding_id`/`type`/`description` at `run.py:88-91`. **Not a CVB.**
- **`STATE_FILE` absent or corrupt** → `load_state` returns a fresh empty state (`run.py:98-104`) and *prints a warning* rather than aborting. Corrupt state silently discards all prior judgments; on a `--tally-only` run this yields a report of zero findings rather than an error. Fail-open in the availability/integrity sense but grants no attacker capability the candidates above do not already cover (state lives in `RESULTS_DIR`, outside the clone). Recorded as a robustness note, not a CVB.
- **`HISTORY_FILE` absent or corrupt** → `load_history` returns `{}` (`finding_history.py:17-22`), so `get_stable_findings` returns an empty set and nothing is skipped. **Fails closed** — correct direction.
- **`results_dir` absent from state** → `run.py:236` `if target_state.get("status") != "scanned" or not results_dir` marks every finding as unjudged with `detected: None`, and `finding_history.py:47` skips `None`. **Fails closed** — correct.
- **`README.md` absent from results dir** → `read_results_report` returns `None` (`judge.py:50-51`), `run.py:267-281` records `detected: None`. **Fails closed** — correct.
- **`modelUsage` / `total_cost_usd` absent from the log result event** → `.get(..., {})` / `.get(..., 0)` defaults (`scan.py:156-168`); `extract_cost_from_log` returns `{}` when no result event exists, and `run.py:317` then attempts the backfill. Fails closed. (The *forged-wrong-type* case, not the absent case, is VULN-103.)
- **`detected` key absent from a judge element** → `judgment.get("detected")` → `None` → excluded from history (`finding_history.py:47`) and counted as an error in the tally (`tally.py:46`). Fails closed. (`finding_id` absent is the crash covered in VULN-105.)
- **All CLI flags absent** → this *is* the default and it is the most permissive configuration for VULN-101: `--force-rescan` defaults `False` (`run.py:355`), which is exactly the condition under which `run.py:162` honours a planted results directory. Recorded as the vulnerable-by-default configuration within VULN-101 rather than as a separate finding.

No standalone Conditional Validation Bypass identified: the security-relevant checks in this partition fail closed on *absence*; the defects are in what they accept when *present*.

---

## Cross-class referrals

- **CROSS-CLASS (input H-16, `harness/local_harness/clone.py:70` and `:96`, suspected class: INJ)** — `repo_url` is `"/".join(parts[:5])` from the ground-truth `source_code` with **no scheme or host validation** (`clone.py:15-20`), then passed as an argv element to `git remote add origin <url>` (`clone.py:70`) and `git clone <url> <dir>` (`clone.py:96`). Git treats `ext::`, `file://`, and `--upload-pack=`-bearing URLs as transports; `ext::` in particular executes its argument via the shell. Because `"/".join(parts[:5])` reconstructs the first five slash-separated segments verbatim, path separators survive intact, so a `source_code` value of the form `ext::sh% -c% <cmd>/a/b/c` (five segments, satisfying the `parts[4]` index at `clone.py:19`) reaches `git clone` unmodified. Compare `vulnhunter-agent/agent/_url.py:114-119`, which *does* pin the host — the harness clone path has no equivalent. Argv/transport injection is INJ's sink class; routing rather than adjudicating.
- **CROSS-CLASS (input H-18 and H-25, `harness/local_harness/benchmark/judge.py:76` and `:82`, suspected class: INJ)** — the scanner report and the ground-truth `description`/`finding_id`/`type` are f-string-interpolated into the judge prompt with no delimiting, escaping, or instruction/data separation, and the result is sent to an LLM whose structured output drives `state["judgments"]`. The `JUDGE_SYSTEM_PROMPT` (`judge.py:17-44`) contains no injection defence. This is the upstream cause of the model-controlled data that VULN-104 and VULN-105 adjudicate on the LOG side; the injection itself belongs to INJ.
- **CROSS-CLASS (input H-16/H-17, `harness/local_harness/benchmark/run.py:84` and `harness/local_harness/scan.py:214`, suspected class: NAV)** — `clone_dir` is `os.path.join(CLONE_BASE_DIR, key)` where `key` derives from unvalidated URL segments (`clone.py:25`), and `scan_folder` grants the scanner `--add-dir os.path.dirname(folder_path)` = `CLONE_BASE_DIR`, i.e. write access to **every** target's clone directory rather than its own. Traversal via `repo_name`/`commit_hash` is blocked incidentally (each is a single `split("/")` segment and so cannot contain `/`), but the deliberate parent-directory grant is a scope question for NAV. I record it here because it materially widens VULN-101 and VULN-103, both of which I adjudicate above.

---

## Explicitly checked, not present

- **Prototype pollution (CWE-1321)** — N/A; partition is pure Python, no JS in the assigned scope.
- **Cryptographic operations** — no cipher, hash, KDF, TLS-verification, or RNG call in any assigned file. Nearest analogue is the 8-hex-prefix commit identity (`clone.py:25`, `:36`), adjudicated as VULN-100. `atomic_write_json` (`config.py:47-67`) uses `tempfile.mkstemp` (0600) + `os.replace`, which is correct.
- **Deserialization** — only `json.load`/`json.loads`; no `pickle`, `yaml.load`, or `marshal` anywhere in the assigned scope (grepped). Python's `json` enforces a recursion limit and raises `RecursionError` rather than corrupting memory, so a deeply nested ground-truth or history file yields a clean abort; noted, below candidate threshold.
- **Integer overflow (CWE-190)** — Python ints are arbitrary precision. The arithmetic on model-supplied values (`tally.py:81-87`, `scan.py:157-160`) cannot overflow; the reachable defect there is type confusion, adjudicated as VULN-103.
- **ReDoS** — no `re` usage in any assigned file.
- **Read-modify-write / check-then-act races on state** — `save_state` (`run.py:109`) is called only from the main thread; `scan_targets` returns results to the main thread via `as_completed` (`scan.py:344-354`) before any state mutation, and `atomic_write_json` makes the swap atomic. No lost-update window found. The concurrency defect that *is* present is VULN-106 (thread never returns), not a data race.
- **Credential/policy scope over-permissioning** — no IAM policy, token, or scope generation in the assigned scope. The nearest analogue is the `--allowedTools` / `--add-dir` / `--permission-mode acceptEdits` grant at `scan.py:210-216`, whose over-broad parent-directory reach I routed to NAV above and folded into VULN-101/103 as an amplifier.
- **CWE-532 (sensitive data in logs)** — grepped the assigned files for logging adjacent to `password`/`token`/`secret`/`key`/`credential`: no credential material is printed. `scan.py` and `run.py` log only paths, counts, costs, and durations.

---

## Summary

| ID | Title | Class | Severity |
|---|---|---|---|
| VULN-100 | Scan-target key omits repo owner, truncates commit to 8 hex | CWE-706/1023 | Medium |
| VULN-101 | Planted `*_VULNHUNT_RESULTS_*` dir suppresses scan, substitutes findings | CWE-345/346 | High |
| VULN-102 | Unbounded repo-controlled README read → memory + `execve` E2BIG abort | CWE-400/789 | Medium |
| VULN-103 | Attacker-writable `benchmark_scan.log` → forged cost, uncaught `AttributeError`, retry amplification | CWE-754/345 | Medium |
| VULN-104 | Model-authored `finding_history.json` gates `--skip-stable` suppression | CWE-349 | Medium |
| VULN-105 | Judge output accepted as any `list`; arbitrary state keys, uncaught crash, unescaped Markdown | CWE-20/754 | Medium |
| VULN-106 | `SCAN_TIMEOUT` unenforceable — `proc.kill()` misses grandchildren, reader loop hangs | CWE-400/404 | Medium |

7 candidates, 3 cross-class referrals, 6 SAFE, 1 DESIGN-INTENT. All 17 assigned inputs have a recorded disposition.
