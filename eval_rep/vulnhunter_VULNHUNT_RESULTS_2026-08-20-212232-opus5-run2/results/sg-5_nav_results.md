# Partition SG-5 — NAV class trace results

**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution.
**Entry point:** G5 — `python -m local_harness.batch.run scan|status|collect` (all three
Phase 1 auth fields = NONE).

## Threat-model note (Missing Auth Assessment, all-NONE)

G5 is a local CLI whose caller *is* the subject (operator scans repos they chose). There are
no network-exposed endpoints, no sessions, cookies, tokens, request bodies, or resource IDs
scoped to distinct principals in this partition. Therefore:

- **CWE-352 (CSRF)** — not applicable: no HTTP state-changing endpoints in scope.
- **CWE-915 (mass assignment) / Request Body Gate** — not applicable: no request-body/DTO
  deserialization in this partition. (The only deserialization is JSONL log parsing and
  judge JSON, handled below as security-signal spoofing, not field-level authorization.)
- **CWE-639 (IDOR) / Resource ID Gate** — applied to the only identifier-shaped inputs
  (H-7/H-8 `url` → `target_name`, H-21 results-dir names). Both are dispositioned below.
- **CWE-306/862 auth-helper coverage audit** — no authorization helper exists anywhere in
  `harness/local_harness/` (grep: no `Can*`/`Has*Permission`/`check*Access`/`require*Role`/
  `authorize*`). There is no sibling handler that *does* authorize, so the structural-absence
  check yields no differential gap. Per the class file, self-service CLI initiation is not a
  finding.

The NAV-relevant surface that *does* exist here is **security-signal spoofing (CWE-290)**:
the harness derives trust decisions ("this repo was scanned", "the scan succeeded", "these
are the findings", "this scan was read-only") from data that the repository under scan
controls.

---

## Dispositions

| # | Input | Disposition |
|---|---|---|
| H-1 | CLI `command` (scan/status/collect) | SAFE — operator-supplied; enum-constrained by argparse subparsers (`run.py:196-208`); dispatch is a literal string compare (`run.py:222-227`). No auth scope selected. |
| H-2 | `--re-clone` | SAFE — bool flag, operator-supplied; only selects `shutil.rmtree` of a path the harness itself derived from a validated target name. |
| H-3 | `--resume` | **CANDIDATE (VULN-SG5-NAV-001)** — gates `has_valid_results()`, a trust decision made on repo-controlled content. See below. |
| H-4 | `--max-workers` | SAFE — `type=int`, only sizes a ThreadPoolExecutor (`run.py:155`). No security decision. |
| H-5 | `--readonly` | **CANDIDATE (VULN-SG5-NAV-004)** — a security control enforced only as English prose inside an LLM prompt. See below. |
| H-6 | `--upload-dir` → `rmtree` + `copytree` (`utils.py:47,72-73`) | DESIGN-INTENT for the destination itself (operator-supplied per Phase 1 "attacker does NOT control ... every CLI flag"; naming the upload destination is the flag's entire purpose — Gate 0). **But see CROSS-CLASS below** for the symlink-dereference in `copytree` at `utils.py:73`, which is repo-controlled, not operator-controlled. |
| H-7 | `REPO_LIST.txt` line → `url` | SAFE (NAV) — see "Confused deputy / credential redirection" analysis below: host is pinned to `github.com` before any git invocation, so the operator's ambient git/SSH credential cannot be redirected to an attacker host. |
| H-8 | `REPO_LIST.txt` line → `target_name` | SAFE (Resource ID Gate) — `repo_target_name_from_url()` (`run.py:70-74`) derives the name from `_repo_parts_from_url()`, which rejects `""`, `"."`, `".."` and anything outside `[A-Za-z0-9._-]+` (`run.py:31,55-59`) and requires exactly two path components (`run.py:49-51`). The name selects only a subdirectory of `BATCH_CLONE_BASE_DIR` the operator already owns; there is no cross-principal resource to reference. |
| H-9 | `BATCH_REPO_LIST_FILE` constant (`config.py:39`) | NO-MATCH — hardcoded module constant, not attacker-reachable. |
| H-21 | Cloned repo content: dirs matching `_VULNHUNT_RESULTS_` | **CANDIDATE (VULN-SG5-NAV-001, VULN-SG5-NAV-002)** + CROSS-CLASS (symlink deref). |
| H-22 | Cloned repo content: `README.md` size gate (`scan.py:69-70`) | **CANDIDATE (VULN-SG5-NAV-001)** — the >100-byte size check is the *entire* provenance test for "a scan completed here". |
| H-23 | `benchmark_scan.log` JSONL `total_cost_usd` / `modelUsage` | SAFE (NAV) — cost/token values reach only printed summaries and the tally markdown; they select no authorization scope and assert no identity. CROSS-CLASS for the markdown-injection and format-crash aspects (below). |
| H-24 | `benchmark_scan.log` JSONL `api_error_status`; last log line | **CANDIDATE (VULN-SG5-NAV-002)** — the run-status/error signal is read from a file that lives inside the attacker's clone directory. |
| H-25 | Scanner `README.md` → judge prompt (`judge.py:49-53,74-86`) | CROSS-CLASS (INJ) — see below. NAV-side consequence (verdict spoofing) is recorded as context on VULN-SG5-NAV-001. |
| H-26 | Judge JSON → state → tally markdown (`judge.py:122-146`, `tally.py:218`) | CROSS-CLASS (LOG) — see below. |

---

## CANDIDATES

### [VULN-SG5-NAV-001] Repo-planted `*_VULNHUNT_RESULTS_*/README.md` spoofs the "scan completed / these are the findings" signal
- **Input**: H-21/H-22 (cloned repo content: directory name containing `_VULNHUNT_RESULTS_`, plus a `README.md` larger than 100 bytes), interacting with H-3 (`--resume`)
- **Class**: CWE-290 (Authentication/Signal Spoofing by Capture-Replay-style substitution); secondarily CWE-345 (insufficient verification of data authenticity)
- **Severity**: High — audit/report trail manipulation; attacker suppresses their own repo's scan and substitutes fabricated findings that are then staged for upload.
- **Location**: `harness/local_harness/scan.py:56-70` (`find_results_dir`, `has_valid_results`), consumed at `harness/local_harness/batch/run.py:135-138`; results staged at `harness/local_harness/batch/utils.py:57-74`
- **Gate 0 (intended behavior?)**: No. `--resume` exists to skip repos *the harness already scanned in a previous run*. Treating content that arrived via `git clone` as prior harness output is not the designed feature — this is a security/provenance check being satisfied by attacker data, which the shared file explicitly excludes from Gate 0 dismissal.
- **Gate 1 (reachable?)**: Yes. `has_valid_results` has production call sites at `batch/run.py:137,138`, `scan.py:262`, and `benchmark/run.py:162` — four non-test production callers.
- **Gate 2a (attacker-controlled?)**: Yes. Per the SG-5 trust key, cloned repo content is **repo-controlled** ("adversarial by definition"). `shallow_clone` (`clone.py:120-146`) does `git clone --depth 1` of the attacker's repo into `target_dir`; every file and directory name in that tree, including a directory literally named `x_VULNHUNT_RESULTS_y` containing a 101-byte `README.md`, is authored by the repo owner. Traced to origin: `REPO_LIST.txt` line → `shallow_clone` → clone dir → `os.listdir` at `scan.py:59,82,105` and `utils.py:60-62`.
- **Gate 2b (sanitization?)**: None that matches the context. The only checks are (i) substring `"_VULNHUNT_RESULTS_" in entry` (`scan.py:58`) and (ii) `os.path.getsize(readme) > 100` (`scan.py:70`). Read empirically: there is no signature, no manifest, no timestamp-vs-clone-time comparison, no check that the directory was created after the clone, and no cross-check against the `ScanResult.returncode`/`event_count` the harness itself produced. `clean_incomplete_results` (`scan.py:76-92`) applies the *same* >100-byte test, so it deletes nothing. A size check is a format validator, not a provenance control — per the sanitizer/sink match rule this is a mismatch, so CANDIDATE not SAFE.
- **Gate 3 (new capability?)**: Concretely, the attacker gets: (a) **their repository is never scanned** — `run.py:137-138` filters the folder out of `folders`, `scan_targets` is never invoked for it, and the run prints it under "Skipping ... with existing results"; and (b) **attacker-authored markdown is copied into the upload set** — `collect_results` (`utils.py:59-74`) enumerates *every* directory matching the substring and `copytree`s it into `BATCH_UPLOAD_DIR`, where it is indistinguishable from genuine scanner output. The Phase 1 G1/G5 baseline states the attacker's existing capability is *"publish a repository and get it scanned. Nothing else"*, and explicitly denies them "choosing which report directory is staged" and "suppressing a finding from being filed". Both are exactly what this grants, so no existing path yields the same outcome. Note (b) fires even **without** `--resume`: `find_results_dir` (`scan.py:56-62`) returns the *first* `os.listdir` match, so a planted directory can also shadow the real results dir in `ScanResult.results_dir`, and `collect_results` copies planted and real dirs alike.
- **Entry Point**: `python -m local_harness.batch.run scan --resume` (and `... collect`)
- **Data Flow**: `REPO_LIST.txt` line (`utils.py:16-29`) → `urls` (`run.py:81`) → `shallow_clone(url, target_dir)` (`run.py:114` → `clone.py:120-146`, `git clone --depth 1`) → attacker files land in `BATCH_CLONE_BASE_DIR/<owner>__<repo>/` → `clean_incomplete_results` no-ops (`scan.py:76-92`) → `has_valid_results(f)` (`run.py:137-138` → `scan.py:64-70`) returns True on the planted `README.md` → folder removed from `folders` → `scan_targets` never runs for it (`run.py:155`) → `collect_results` (`run.py:190` → `utils.py:59-74`) `copytree`s the planted directory into `BATCH_UPLOAD_DIR`.
- **Root Cause**: The harness infers "a scan happened and produced these findings" from a filename substring and a file-size threshold on data it cloned from an untrusted source, with no provenance binding between the results directory and the harness run that supposedly produced it.
- **Exploitability**: Trivial and fully deterministic. `mkdir seed_VULNHUNT_RESULTS_2026-01-01 && head -c 200 /dev/urandom | base64 > seed_VULNHUNT_RESULTS_2026-01-01/README.md`, commit, push. Requires only that the repo appears in `REPO_LIST.txt` — the documented G5 attacker precondition. No race, no timing, single git push.

### [VULN-SG5-NAV-002] Repo-planted `batch_scan.log` spoofs run status, error codes, and cost in `scan_status`
- **Input**: H-24 (`batch_scan.log` last line; `type`, `is_error`, `api_error_status`, `duration_ms` fields) — repo-controlled
- **Class**: CWE-290 (security signal spoofing) / CWE-345
- **Severity**: Medium — spoofs the operator-facing status and error signal; combines with VULN-SG5-NAV-001 to make an unscanned repo report as "Complete".
- **Location**: `harness/local_harness/batch/utils.py:130-152`; same pattern at `harness/local_harness/scan.py:120-133` (`is_rate_limit_failure`) and `scan.py:136-169` (`extract_cost_from_log`)
- **Gate 0 (intended behavior?)**: No. `scan_status` reports on *the harness's own* execution. The log path is `os.path.join(entry_path, log_filename)` (`utils.py:120`) where `entry_path` is the clone root — i.e. the harness reads its own trust signal out of the attacker's working tree. This is a security signal being read from an untrusted location, not a feature.
- **Gate 1 (reachable?)**: Yes. `scan_status` is called from `cmd_status` (`batch/run.py:185`), reachable as `python -m local_harness.batch.run status`. `is_rate_limit_failure` is called at `scan.py:307`; `extract_cost_from_log` at `scan.py:268` and `utils.py:151`. All production, non-test.
- **Gate 2a (attacker-controlled?)**: Yes, in two ways. (1) A repo may simply commit a file named `batch_scan.log` at its root; `git clone` places it at exactly the path `utils.py:120` reads. (2) Even when the harness writes the log itself, its content is the `claude` CLI's stream-JSON stdout (`scan.py:206-245`) — **model** trust per the SG-5 key, second-order untrusted because the model reads repo-controlled text. In the `--resume` + VULN-SG5-NAV-001 case the file is never overwritten at all (`scan_folder` is never called), so path (1) persists across the whole run.
- **Gate 2b (sanitization?)**: None. `lines[-1].strip()` → `json.loads` → `ev.get("type")`, `ev.get("is_error")`, `ev.get("api_error_status")`, `ev.get("duration_ms")` are consumed as-is (`utils.py:137-152`). The only handling is a `JSONDecodeError` catch that reclassifies the entry as "running". No authenticity check, no ownership check on the file, no comparison against the in-memory `ScanResult` the harness holds.
- **Gate 2b (mismatch note)**: `_tail_lines` (`scan.py:36-46`) reads only the trailing 64 KB, so an attacker needs to control just the final line; padding is unnecessary.
- **Gate 3 (new capability?)**: The attacker makes the operator's status report assert an outcome that did not occur — "Complete (success), 42.0 min, $9.99" for a repo that was never scanned, or a fabricated `api_error_status` that misattributes a failure. Via `is_rate_limit_failure` (`scan.py:307`) a model-influenced `api_error_status: 429` additionally drives `clean_prior_results` (`scan.py:300`), **deleting** the results directory and log and forcing up to 3 re-scans with backoff (`scan.py:288-315`) — attacker-triggered destruction of genuine findings plus cost amplification. None of this is in the G5 baseline ("publish a repository and get it scanned. Nothing else").
- **Entry Point**: `python -m local_harness.batch.run status`; `python -m local_harness.batch.run scan` (retry path)
- **Data Flow**: repo file `batch_scan.log` → `git clone` (`clone.py:137-140`) → `BATCH_CLONE_BASE_DIR/<target>/batch_scan.log` → `open(log_path)` (`utils.py:127`) → `lines[-1]` (`utils.py:137`) → `json.loads` (`utils.py:139`) → `complete`/`errored`/`running` buckets (`utils.py:142-152`) → printed report (`utils.py:154-193`). Parallel flow: same file → `_tail_lines` (`scan.py:124`) → `is_rate_limit_failure` (`scan.py:130`) → `clean_prior_results` + retry (`scan.py:300-311`).
- **Root Cause**: The run-status signal is read from a mutable, attacker-writable path inside the scanned clone rather than from a harness-private location or from the in-process `ScanResult`.
- **Exploitability**: Commit `batch_scan.log` containing one line, e.g. `{"type":"result","is_error":false,"duration_ms":2520000,"total_cost_usd":9.99}`. Deterministic.

### [VULN-SG5-NAV-003] `--resume` skip path never verifies the results directory belongs to the harness run (fail-open on a missing/absent provenance input)
- **Input**: H-3 (`--resume`) — absent-input analysis
- **Class**: CWE-306 (Conditional Validation Bypass — validation skipped rather than failing closed)
- **Severity**: Medium
- **Location**: `harness/local_harness/batch/run.py:132-145`
- **Gate 0**: Exempt — CVB findings are immune to Gate 0 and Gate 3 dismissal per the shared file. The gated block *is* the scan (the security-producing action), and the bypass is not gated by any environment-classification env var, so the CVB exception does not apply.
- **Gate 1 (reachable?)**: Yes — `run.py:132`, reached whenever `--resume` is passed to the `scan` subcommand.
- **Gate 2a (attacker-controlled?)**: The *flag* is operator-controlled, but the **condition it evaluates** is not: `has_valid_results(f)` reads repo-controlled content (see VULN-SG5-NAV-001 Gate 2a). The attacker controls whether the predicate is true.
- **Gate 2b (sanitization?)**: `clean_incomplete_results` (`run.py:134`) is the only compensating control, and it applies the identical `README.md > 100 bytes` test (`scan.py:88-89`), so a well-formed plant survives both. There is no `else` branch that re-verifies, and no state file recording which targets this harness actually scanned (contrast `benchmark/run.py`, which at least has a `force_rescan` override at `:162`).
- **Gate 3**: Exempt (CVB). Concretely the attacker causes the security-producing operation — the vulnerability scan of their own repository — to be skipped entirely while the run reports success.
- **Entry Point**: `python -m local_harness.batch.run scan --resume`
- **Data Flow**: see VULN-SG5-NAV-001.
- **Root Cause**: Resume state is inferred from filesystem artifacts inside the untrusted clone instead of from harness-owned state (e.g. `atomic_write_json` state file in `config.py:56-67`, which the codebase already has for the benchmark path).
- **Exploitability**: Same plant as VULN-SG5-NAV-001; exploitation requires the operator to use `--resume`, a documented and common flag for a multi-hour batch.
- **Note on separateness**: this is a distinct finding from VULN-SG5-NAV-001 under the shared file's test — fixing the provenance of `has_valid_results` would fix -001; fixing the resume path to fail closed against harness-owned state would fix -003 even if `has_valid_results` stayed as-is. They have different fixes and different locations.

### [VULN-SG5-NAV-004] `--readonly` security control is enforced only as prose in an LLM prompt while `Bash` stays allowlisted and permissions stay on `acceptEdits`
- **Input**: H-5 (`--readonly`)
- **Class**: CWE-290 / CWE-807 (security decision made on an unenforceable, attacker-influenceable channel); the operator-visible signal "this scan was read-only" is spoofable by the scanned repo.
- **Severity**: High — the control exists specifically to prevent execution of untrusted repository code, and it does not.
- **Location**: `harness/local_harness/scan.py:190-224`; flag defined at `batch/run.py:204-205`, threaded through `run.py:156` → `scan.py:320,341,304`
- **Gate 0 (intended behavior?)**: Gate 0 does **not** apply — the shared file states it is inapplicable when "the designed behavior is a security check being conditionally skipped". `--readonly` is advertised (`run.py:205`) as "Read-only scan: skip dependency installation and code execution". A control that *asks* the agent not to execute code, while leaving execution fully available, is a defect in the control.
- **Gate 1 (reachable?)**: Yes. `scan_folder` is invoked at `scan.py:304` from `scan_folder_with_retry`, which is submitted at `scan.py:341` from `scan_targets`, called from `batch/run.py:155` and `benchmark/run.py`. Production.
- **Gate 2a (attacker-controlled?)**: The flag is operator-supplied, but the *enforcement surface* is not. The `claude` child process is spawned with `cwd=folder_path` (`scan.py:223`) — the attacker's clone — and with `--add-dir folder_path` **and `--add-dir os.path.dirname(folder_path)`** (`scan.py:213-214`), which grants the agent write access to `BATCH_CLONE_BASE_DIR`, i.e. *every other repo's clone in the same batch*. Every file the agent reads to decide what to do (source, README, CLAUDE.md, agent instructions embedded in repo files) is repo-controlled.
- **Gate 2b (sanitization?)**: Read the code empirically — the argv at `scan.py:208-216` is identical in both modes except for the appended prompt sentence at `scan.py:197-201`. `"--allowedTools", "Read", "Write", "Edit", "Bash", "Agent"` (`scan.py:210`) and `"--permission-mode", "acceptEdits"` (`scan.py:211`) are unconditional. There is no sandbox flag, no `--disallowedTools`, no container manifest wired into startup (per the shared file, absent an enforcing manifest in the repository it does not exist). So the defense is a natural-language request to a model whose input the attacker controls — per Gate 2b, an unverifiable defense is treated as ineffective.
- **Gate 3 (new capability?)**: Concretely the attacker gets **code execution on the scanner host during a run the operator believes is read-only**, plus write access to sibling clone directories via `--add-dir os.path.dirname(folder_path)` (`scan.py:214`) — which lets them tamper with *other* repositories' results, feeding VULN-SG5-NAV-001/-002. The Phase 1 G1/G5 baseline explicitly denies this capability: the attacker "cannot, by contract, run code on the scanner host, write outside the clone". The contract the threat model relies on is the one this finding shows is unenforced.
- **Entry Point**: `python -m local_harness.batch.run scan --readonly`
- **Data Flow**: `--readonly` (`run.py:204`) → `args.readonly` (`run.py:156`) → `scan_targets(readonly=...)` (`scan.py:320`) → `scan_folder_with_retry` (`scan.py:341`) → `scan_folder(readonly=...)` (`scan.py:304`) → `if readonly: prompt += "Perform a read-only scan..."` (`scan.py:197-201`) → `subprocess.Popen(["claude","-p",prompt, ..., "--allowedTools", ..., "Bash", ..., "--permission-mode","acceptEdits","--add-dir",folder_path,"--add-dir",os.path.dirname(folder_path)], cwd=folder_path)` (`scan.py:206-224`).
- **Root Cause**: A trust boundary (read-only vs. read-write over untrusted code) is expressed as an instruction to the agent rather than as a capability restriction on the child process.
- **Exploitability**: Requires the repository under scan to steer the agent into a `Bash` call — the standard prompt-injection-to-tool-use path, and the agent is already instructed at `scan.py:191-193` not to ask for confirmation ("Do NOT ask for approval or confirmation. Execute immediately.") with `--permission-mode acceptEdits` removing the remaining prompt.

---

## CROSS-CLASS

- **CROSS-CLASS (H-21, `harness/local_harness/batch/utils.py:73`, suspected class: INJ)** — `shutil.copytree(src, dst)` is called with default `symlinks=False`, which **dereferences** symlinks. `src` is a repo-controlled directory (`utils.py:69`) selected only by the `_VULNHUNT_RESULTS_` substring, and `os.path.isdir` (`utils.py:61`) follows links, so a repo can ship `evil_VULNHUNT_RESULTS_x -> /Users/<op>/.ssh` or place symlinks inside it, causing arbitrary host files to be copied into `BATCH_UPLOAD_DIR` and subsequently uploaded. Link-following / arbitrary file read (CWE-59 / CWE-22 family), not a NAV authorization defect.
- **CROSS-CLASS (H-25, `harness/local_harness/benchmark/judge.py:74-86`, suspected class: INJ)** — the scanner `README.md` (repo- and model-controlled, read at `judge.py:49-53`) is interpolated verbatim into the judge prompt at `judge.py:76-86` with only `---` as a delimiter, then passed as `claude -p prompt`. A planted README (see VULN-SG5-NAV-001) can instruct the judge to emit `"detected": true` for every benchmark finding. Prompt injection into an LLM sink. NAV-side consequence — the detection verdict is a spoofed security signal — is recorded as context on VULN-SG5-NAV-001; the injection sink itself belongs to INJ.
- **CROSS-CLASS (H-26, `harness/local_harness/benchmark/tally.py:200-218`, suspected class: LOG)** — judge-produced strings (`s['target']`, and `reasoning`/`matched_finding_id` elsewhere in the tally) are formatted into markdown table rows with no escaping of `|`, newlines, or markdown control characters, then written to `TALLY_REPORT`. Report/log-content forgery.
- **CROSS-CLASS (H-23, `harness/local_harness/batch/utils.py:151`, `scan.py:268`, suspected class: LOG)** — `f"${cost_data['total_cost_usd']:.2f}"` and `f"{s['input_tokens']:,}"` apply numeric format specs to values taken straight from model-produced JSON (`scan.py:154-168`). A non-numeric value raises `TypeError`/`ValueError` and aborts `scan_status` / the tally after the scans have already been paid for. Availability/robustness, not authorization.

---

## Confused-deputy analysis (H-7) — outgoing credential review

The batch runner makes outbound requests on the operator's behalf: `git clone --depth 1 <url>`
(`clone.py:137-140`), which presents whatever ambient credential the operator's git config
supplies (credential helper token, or SSH key for `ssh://`/scp-style remotes). Per the class
file, this must be checked for credential redirection.

**Result: SAFE.** Every URL passes `_repo_parts_from_url` (`run.py:34-61`) before it reaches
git, and a `ValueError` there routes the entry to `clone_failures` and `continue`s
(`run.py:87-90`) so git is never invoked. That function pins the host in both syntaxes:

- URL form (`run.py:42-47`): scheme must be in `{http, https, ssh, git}` and
  `parsed.hostname.casefold()` must be in `{github.com, www.github.com}`. `urlsplit` extracts
  `hostname` after any userinfo, so `https://github.com@evil.com/o/r` yields `evil.com` and is
  rejected.
- scp-like form (`run.py:38-41`): `value.partition(":")` then
  `host.rsplit("@", 1)[-1].casefold() != "github.com"` rejects `git@evil.com:o/r`.

Argument-injection was also checked: a leading `-` payload such as
`--upload-pack=cmd https://github.com/o/r` contains `://`, so it goes to `urlsplit`, whose
scheme parse fails on the embedded space, and it is rejected at `run.py:44`. A payload without
`://` is partitioned on `:` and fails the `github.com` host test. Path components are
additionally constrained to `[A-Za-z0-9._-]+` with `.`/`..`/`""` rejected (`run.py:31,55-59`),
and exactly two components are required (`run.py:49-51`).

Because the destination host is pinned to `github.com`, the operator's credential cannot be
presented to an attacker-chosen host, so the outgoing-credential concern is eliminated. Note
this is the *only* control here — it is a host pin, not an ownership check — but no
cross-principal resource is being referenced, so the Resource ID Gate produces no finding
(see H-8).

---

## Absent-input analysis (mandatory)

| Input | Behavior when absent | Verdict |
|---|---|---|
| `command` | `run.py:216-221` synthesizes `command="scan"` with `re_clone=False, resume=False, max_workers=MAX_SCAN_WORKERS, readonly=False`. Fails **closed** for `--resume` (no skip) and fails **open** for `--readonly` (full read-write scan is the default). The `--readonly` default is a documented product default, not a skipped check; the *control's ineffectiveness* is VULN-SG5-NAV-004, not its default. Also note `args.upload_dir` is left unset by this block, but `cmd_collect` is unreachable when `command` is synthesized to `"scan"`, so no `AttributeError`. | No additional finding |
| `--resume` | Absent → every cloned folder is scanned; the `has_valid_results` trust decision is never consulted. Fails closed. | Safe direction |
| `--readonly` | Absent → prompt sentence omitted; argv identical. Covered by VULN-SG5-NAV-004. | Covered |
| `--upload-dir` | Absent → `None` → `BATCH_UPLOAD_DIR` (`utils.py:40-41`). Fails closed to a harness-owned path. | Safe |
| `--re-clone` | Absent → `shallow_clone` **reuses** an existing clone (`clone.py:126-128`) without re-fetching, so stale/tampered clone contents persist. This is the reuse feature working as designed and requires prior local write access; noted, no finding. | Safe |
| `--max-workers` | Absent → `MAX_SCAN_WORKERS` (`config.py:16`). | Safe |
| `README.md` inside a results dir | Absent → `has_valid_results` False (`scan.py:69-70`) and `clean_incomplete_results` deletes the dir (`scan.py:87-92`). Fails closed. | Safe |
| `batch_scan.log` | Absent → target reported `not_started` (`utils.py:121-123`). Fails closed. | Safe |
| Last log line unparseable | → `running` bucket (`utils.py:140-142`), not `complete`. Fails closed. | Safe |

---

## Completeness

All 13 assigned inputs (H-1..H-9, H-21..H-26) have a recorded disposition. Four CANDIDATEs
(VULN-SG5-NAV-001..004), four CROSS-CLASS referrals, no DESIGN-INTENT dismissals of body or
resource-ID inputs (none exist in this partition), and one DESIGN-INTENT on the operator-supplied
`--upload-dir` destination with its repo-controlled `copytree` aspect referred out as CROSS-CLASS.
