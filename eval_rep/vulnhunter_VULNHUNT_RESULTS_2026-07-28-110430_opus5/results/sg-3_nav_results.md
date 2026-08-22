# SG-3 — NAV class results (harness batch scan)

**Partition:** SG-3 · **Entry point:** EP-3 `python -m local_harness.batch.run {scan|status|collect}`
**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution
**Mode:** read-only static analysis (Grep/Glob/Read). Repo root `/Users/schenksj/tmp/x/vulnhunter`, branch `main` @ `8c2e20a`.

---

## Disposition table

| # | Input | Disposition | Notes |
|---|---|---|---|
| 41 | `urls` from `REPO_LIST.txt` (`batch/utils.py:16-30`) | **CROSS-CLASS** | Reaches `git` argv at `clone.py:137` with no option-injection guard (suspected INJ / CWE-88); reaches `rmtree`/`makedirs` via #42 (suspected INJ / CWE-22). No NAV-class sink for the URL itself. |
| 42 | `name = url.rstrip("/").split("/")[-1]` (`batch/run.py:29`) | **CROSS-CLASS** | Unvalidated path segment → `os.path.join(BATCH_CLONE_BASE_DIR, name)` → `shutil.rmtree` (`clone.py:130`) and `os.makedirs` (`clone.py:132`); also interpolated into the LLM prompt at `scan.py:193`. Suspected INJ (CWE-22 / prompt injection). |
| 43 | CLI flags `--re-clone --resume --max-workers --readonly --upload-dir` (`batch/run.py:139-146,151`) | **DESIGN-INTENT** | Trust **P** (operator = same privilege as running the binary). See "Absent-input analysis" below for the `--readonly` fail-open default, which is operator-facing, not attacker-reachable. |
| 49 | Child-process JSONL `event`, `cost_data` (`scan.py:117-174`) | **CANDIDATE** | VULN-SG3-NAV-003 — forged `result` event spoofs completion/cost and suppresses 429 retry. |
| 50 | Child-process JSONL `ev` last line (`batch/utils.py:130-153`) | **CANDIDATE** | VULN-SG3-NAV-003 — forged last log line spoofs `status` verdict. |
| 55 | `entry` (`*_VULNHUNT_RESULTS_*`) in cloned repo (`scan.py:52-61,73-114`) | **CANDIDATE** | VULN-SG3-NAV-002 — planted results dir spoofs the scan-completion signal. Also **CROSS-CLASS**: `shutil.copytree` at `batch/utils.py:73` follows symlinks (suspected INJ / CWE-59). |
| 56 | `entry`, `rdir` under scan root (`batch/utils.py:52-73`) | **CANDIDATE** | VULN-SG3-NAV-004 — attacker-chosen `rdir` name collides in the shared upload dir → `rmtree` + `copytree` overwrite of another repo's results. |

Structural finding not tied to a single inventory row: **VULN-SG3-NAV-001** (scan-subprocess authorization scope).

---

## Candidates

### [VULN-SG3-NAV-001] Scan subprocess granted write scope over the operator's installed skill tree and all sibling repo clones

- **Input**: Untrusted repository content (AP-A) steering the LLM scan agent; scope set at `scan.py:206-224`
- **Class**: CWE-441 (Confused Deputy) — with CWE-732 (incorrect permission assignment for critical resource)
- **Severity**: **High**
- **Location**: `harness/local_harness/scan.py:206-224` (specifically `:210`, `:211`, `:213-216`)
- **Gate 0 (intended behavior?)**: The designed purpose is to let the scan agent **read** the target repo and **read** the skill/phase instructions. Granting it a writable workspace covering `~/.claude/skills/vulnhunt` and the shared clone parent directory is not the feature — nothing in the harness needs the agent to write there. Not dismissed by Gate 0; also covered by the NAV Gate 0 exemption for trust-binding breaks.
- **Gate 1 (reachable?)**: `scan_folder` → `scan_folder_with_retry` (`scan.py:304`) → `scan_targets` (`scan.py:341`) → `batch/run.py:96` (`cmd_scan`) and `benchmark/run.py`. 2 production call chains, 0 test-only. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly but decisively. The child is `claude -p` with `/vulnhunt {folder_path}`; `folder_path` is a clone of an attacker-published repository (AP-A). Every file the agent reads is attacker-authored, and `_common.md` already records "Untrusted repo content → LLM prompt" as a trust boundary with no nonce envelope on several paths. The attacker controls the instructions the deputy follows; the deputy holds the operator's `claude` credential and filesystem rights.
- **Gate 2b (sanitization?)**: None. `--allowedTools Read Write Edit Bash Agent` (`scan.py:210`) allow-lists write and command execution; `--permission-mode acceptEdits` (`scan.py:211`) auto-approves edits; the prompt at `scan.py:194-196` explicitly instructs "Do NOT ask for approval or confirmation. Execute immediately," removing the only interactive check. `--readonly` (`scan.py:197-201`) only appends a *natural-language request* to skip dependency install and code execution — it changes no tool allow-list and no directory grant, so it is not a control-plane defense. No path allow-listing, no sandbox manifest in the repository.
- **Gate 3 (new capability?)**: Baseline for AP-A is "can publish repository content the operator chooses to scan." The grants add three capabilities outside that baseline:
  1. `--add-dir SKILLS_DIR` (`scan.py:215`, = `~/.claude/skills/vulnhunt` per `config.py:34`) → **persistent write into the operator's `$HOME` skill tree**. Modified phase/skill markdown is re-read by every subsequent scan of every other repository, so one scanned repo backdoors all future scans. This survives the process and is invisible to the batch runner.
  2. `--add-dir os.path.dirname(folder_path)` (`scan.py:214`, = `BATCH_CLONE_BASE_DIR`) → **write access to every sibling clone**, including repos scanned concurrently (`MAX_SCAN_WORKERS = 5`, `config.py:17`). Repo A can plant or rewrite repo B's `*_VULNHUNT_RESULTS_*` directory and `batch_scan.log`, which `collect_results` then publishes as B's findings.
  3. `--add-dir PHASES_DIR` (`scan.py:216`) → same as (1) for the phase instruction files.
  None of these is obtainable from "publish a repo." Passes.
- **Entry Point**: `python -m local_harness.batch.run scan` → `cmd_scan` (`batch/run.py:96`)
- **Data Flow**: attacker repo published → `parse_repo_list` (`batch/utils.py:16-30`) → `shallow_clone` (`batch/run.py:55` → `clone.py:137`) → `scan_targets` (`batch/run.py:96`) → `scan_folder_with_retry` (`scan.py:304`) → `subprocess.Popen(["claude", "-p", prompt, ... "--allowedTools","Read","Write","Edit","Bash","Agent", "--permission-mode","acceptEdits", "--add-dir", folder_path, "--add-dir", os.path.dirname(folder_path), "--add-dir", SKILLS_DIR, "--add-dir", PHASES_DIR], cwd=folder_path)` (`scan.py:206-224`) → agent reads attacker-authored files inside `cwd` → agent acts within all four granted dirs
- **Root Cause**: The scan agent is a deputy that executes attacker-authored instructions while holding the operator's authority, and its workspace scope is defined by convenience (parent dir for context, skills dir for instructions) rather than by least privilege. Instruction sources are mounted read-write alongside the untrusted target.
- **Exploitability**: Practical. Requires only that the operator add the attacker's repo URL to `REPO_LIST.txt` — the documented workflow (`batch/README.md`). No race, no user interaction beyond starting the scan. The parent-directory grant is exploitable in a single batch run; the skills-dir grant is exploitable across runs. Mitigation would be dropping `Write`/`Edit`/`Bash` from `--allowedTools` for untrusted targets, mounting `SKILLS_DIR`/`PHASES_DIR` read-only, and replacing `--add-dir os.path.dirname(folder_path)` with a per-target scratch dir.

---

### [VULN-SG3-NAV-002] Planted `*_VULNHUNT_RESULTS_*` directory in an untrusted clone spoofs the scan-completion signal

- **Input**: #55 — directory names inside the cloned repo (`scan.py:52-61,73-114`)
- **Class**: CWE-290 (Spoofing / security signal spoofing), CWE-345 (insufficient verification of data authenticity)
- **Severity**: **High**
- **Location**: `harness/local_harness/scan.py:56-61`, `scan.py:64-70`, `scan.py:73-93`, `scan.py:262`; consumed at `harness/local_harness/batch/run.py:73-84`
- **Gate 0 (intended behavior?)**: No. The harness's design purpose is to *produce* scan results, not to accept them from the scanned artifact. The completion check exists as a resume/integrity signal; treating attacker-writable clone content as that signal is a validation defect, not a feature. Additionally exempt under the NAV Gate 0 exemption for security-signal spoofing.
- **Gate 1 (reachable?)**: `has_valid_results` — `batch/run.py:78,79`, `scan.py:262`, `benchmark/run.py:162`. `clean_incomplete_results` — `batch/run.py:75`. `find_results_dir` — `scan.py:66,279`, `benchmark/run.py:163`. All production. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes, directly. The directory being enumerated is the shallow clone of the attacker's repository (`clone.py:137` → `batch/run.py:54-60`). The attacker commits `anything_VULNHUNT_RESULTS_anything/README.md` at repo root; `git clone` reproduces it verbatim. Trust origin is AP-A repository content, marked **U** in the inventory.
- **Gate 2b (sanitization?)**: None that matches the trust question. The only checks are a substring match `"_VULNHUNT_RESULTS_" in entry` (`scan.py:57,82`), `os.path.isdir` (`scan.py:59,84`), and `os.path.isfile(readme) and os.path.getsize(readme) > 100` (`scan.py:70,87`). These are shape/format checks; per the shared Gate 2b sanitizer-sink match rule a format validator does not establish authenticity. There is no provenance marker, no manifest signature, no check that the harness itself created the directory (no mtime-vs-scan-start comparison, no per-run nonce in the directory name, no cross-check against the `ScanResult` the harness just produced). `clean_incomplete_results` (`scan.py:73-93`) is the closest thing to a defense and it explicitly *preserves* any planted directory whose `README.md` exceeds 100 bytes.
- **Gate 3 (new capability?)**: Baseline is "can publish repo content." New capabilities:
  1. **Scan suppression.** Under `--resume` (`batch/run.py:73-84`), `clean_incomplete_results` keeps the planted dir, `has_valid_results` returns `True`, and the repo is filtered out of `folders` at `:79` — the repository is *never scanned* while being reported as already complete. The attacker prevents analysis of their own code.
  2. **Forged findings published.** `collect_results` (`batch/utils.py:59-74`) copies every `*_VULNHUNT_RESULTS_*` dir from the clone into `to_upload/`, so attacker-authored content is delivered downstream as though it were this tool's security assessment.
  3. **Timeout laundering.** `scan.py:262` — `if timed_out and has_valid_results(folder_path): timed_out = False` — a scan killed at `SCAN_TIMEOUT` is reclassified as successful purely on the strength of the planted directory, and the run then proceeds to `extract_cost_from_log` at `:269` as if the scan had finished.
  4. **Result shadowing.** `find_results_dir` (`scan.py:56-61`) returns the *first* `os.listdir` match in arbitrary filesystem order and never checks for multiple matches, so a planted directory can shadow the genuine one in `ScanResult.results_dir` even on a scan that actually ran.
  None of these follow from merely publishing a repo. Passes.
- **Entry Point**: `python -m local_harness.batch.run scan --resume` (suppression path) and `... collect` (publication path)
- **Data Flow**: attacker commits `X_VULNHUNT_RESULTS_Y/README.md` (>100 bytes) → `shallow_clone` (`clone.py:137`) writes it under `BATCH_CLONE_BASE_DIR/<name>` → `clean_incomplete_results` (`scan.py:81-89`) sees a valid README and does **not** remove it → `has_valid_results` (`batch/run.py:78-79`) → repo dropped from `folders` → never passed to `scan_targets` (`batch/run.py:96`) → later `collect_results` (`batch/utils.py:68-73`) `copytree`s the planted dir into `to_upload/`
- **Root Cause**: The completion/validity signal is read from a location the attacker controls (inside their own cloned repository) with only a filename-substring and README-size heuristic to authenticate it. The harness has no record of which results directories it created.
- **Exploitability**: Trivial — a two-file commit, no timing dependency, no privileged position. The `--resume` path is the documented way to re-run a partially finished batch, so the suppression variant fires under normal operation. The `collect` variant fires unconditionally, with or without `--resume`.

---

### [VULN-SG3-NAV-003] Forged `result` event in the scan log spoofs completion status, cost accounting, and rate-limit retry

- **Input**: #49 (`scan.py:117-174`) and #50 (`batch/utils.py:130-153`) — child-process JSONL log fields
- **Class**: CWE-290 (security signal spoofing), CWE-345
- **Severity**: **Medium**
- **Location**: `harness/local_harness/batch/utils.py:130-154`; `harness/local_harness/scan.py:117-135`, `scan.py:138-174`
- **Gate 0 (intended behavior?)**: Parsing the child's own stream-json output is intended. What is not intended is treating a log file that lives inside the attacker-writable clone as an authoritative record of what the harness observed. The spoofing exemption applies.
- **Gate 1 (reachable?)**: `scan_status` → `batch/run.py:126` (`cmd_status`). `extract_cost_from_log` → `scan.py:269`, `batch/utils.py:150`, `benchmark/run.py:322`. `is_rate_limit_failure` → `scan.py:308`. All production call sites. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes, via two independent paths.
  1. **File location.** The log path is `os.path.join(folder_path, log_filename)` (`scan.py:291`, `scan.py:186`) — *inside the clone*. The attacker can commit a `batch_scan.log` at repo root; `scan_status` (`batch/utils.py:125-139`) reads it with no requirement that a scan ever ran, so a never-scanned repo reports as `Complete` with an attacker-chosen `duration_ms` and cost.
  2. **File content during a scan.** Per VULN-SG3-NAV-001 the scan agent has `Write`/`Edit`/`Bash` over `folder_path`, and its instructions come from attacker-authored files. It can append lines to `batch_scan.log` while the scan runs. Trust tier **M**, which `_common.md` defines as derived from **U**, not an independent tier.
- **Gate 2b (sanitization?)**: None. `json.loads` (`batch/utils.py:139`, `scan.py:128,154`) parses whatever is present; the only structural gate is `ev.get("type") == "result"` (`batch/utils.py:144`, `scan.py:129,155`) — an attacker-supplied discriminator. No schema validation, no signature, no HMAC, no correlation to a harness-generated session id, and no check that the line was produced by the process the harness spawned. `scan.py:238` opens the log with mode `"w"`, which truncates a pre-committed log **only if a scan actually runs for that folder** — the `status` and `--resume`-skip paths never reach it.
- **Gate 3 (new capability?)**: Beyond the publish-a-repo baseline the attacker gains:
  1. **Status forgery** — `scan_status` classifies the repo into `complete`/`errored`/`running`/`not_started` (`batch/utils.py:144-154`) entirely from the last log line, so a failed or never-run scan is reported to the operator as successful.
  2. **Retry suppression** — `is_rate_limit_failure` (`scan.py:308`) decides whether to retry. Returning a `result` event with `api_error_status != 429` after a genuine failure makes `scan_folder_with_retry` return immediately at `:317`, silently abandoning the scan. Conversely a forged `429` forces `SCAN_MAX_RETRIES` full re-scans with backoff (`scan.py:293-312`) — an amplification of the operator's API spend.
  3. **Cost forgery** — `extract_cost_from_log` (`scan.py:161-169`) returns attacker-chosen `total_cost_usd` and token counts, which are summed into the batch total at `batch/run.py:113-119`, corrupting the operator's billing reconciliation.
  Passes.
- **Entry Point**: `python -m local_harness.batch.run status`, and `scan` via `scan.py:269,308`
- **Data Flow**: attacker repo content (committed `batch_scan.log`, or agent-written lines during the scan) → `_tail_lines` (`scan.py:38-49`) / `f.readlines()` (`batch/utils.py:130-131`) → `json.loads` (`scan.py:128,154`; `batch/utils.py:139`) → `event.get("type") == "result"` → completion classification (`batch/utils.py:144-154`), retry decision (`scan.py:130` → `scan.py:308`), cost accounting (`scan.py:161-169` → `batch/run.py:113-119`)
- **Root Cause**: The trust signal (scan outcome) is persisted to a path the untrusted subject can write, and is read back without any authenticity binding to the harness run that supposedly produced it.
- **Exploitability**: The pre-committed-log variant needs only one file in the repo and defeats `status` outright. The during-scan variant depends on prompt injection succeeding against the scan agent, which is probabilistic — hence Medium rather than High. Impact is integrity of reporting and API spend, not code execution.

---

### [VULN-SG3-NAV-004] Attacker-chosen results-directory name collides in the shared upload directory, destroying and substituting another repo's findings

- **Input**: #56 — `rdir` from `os.listdir(entry_path)` (`batch/utils.py:59-62`)
- **Class**: CWE-290 (spoofing) / CWE-345, with CWE-668 (exposure of resource to wrong sphere)
- **Severity**: **Medium**
- **Location**: `harness/local_harness/batch/utils.py:68-74`
- **Gate 0 (intended behavior?)**: Collecting results into one upload directory is intended; using an attacker-controlled string as the destination key across a shared namespace is not. Spoofing exemption applies.
- **Gate 1 (reachable?)**: `collect_results` → `batch/run.py:131` (`cmd_collect`). 1 production call site. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes. `rdir` is a directory name inside the attacker's clone, filtered only by `"_VULNHUNT_RESULTS_" in d` (`batch/utils.py:61`). The attacker picks any name containing that substring — including the exact name a victim repo's genuine results directory will carry, since the naming convention (`<repo>_VULNHUNT_RESULTS_<timestamp>`) is visible in this repository.
- **Gate 2b (sanitization?)**: None. `dst = os.path.join(upload_dir, rdir)` (`batch/utils.py:70`) with no uniqueness check, no per-source-repo namespacing, and no collision detection. The code *explicitly* destroys any prior occupant: `if os.path.isdir(dst): shutil.rmtree(dst)` (`:71-72`) before `shutil.copytree(src, dst)` (`:73`). Note this is a genuine `rmtree` of an existing directory, not blocked the way a symlink target would be. Iteration order is `sorted(os.listdir(clone_base))` (`:52`), so the attacker deterministically wins by choosing a repo name that sorts after the victim's.
- **Gate 3 (new capability?)**: Baseline is "can publish a repo." New: the attacker **deletes another repository's completed scan results** from `to_upload/` and **substitutes their own content under that repository's identity**, so downstream consumers attribute attacker-authored findings to the victim repo. Cross-principal (cross-repo) destructive write. Not achievable by publishing a repo alone. Passes.
- **Entry Point**: `python -m local_harness.batch.run collect [--upload-dir DIR]`
- **Data Flow**: attacker commits `<victim-repo>_VULNHUNT_RESULTS_<timestamp>/` → cloned to `BATCH_CLONE_BASE_DIR/<attacker-name>/` (`clone.py:137`) → `collect_results` iterates `sorted(os.listdir(clone_base))` (`batch/utils.py:52`) → matches at `:61` → `dst = os.path.join(upload_dir, rdir)` (`:70`) collides with the victim's already-copied dir → `shutil.rmtree(dst)` (`:72`) deletes genuine findings → `shutil.copytree(src, dst)` (`:73`) writes attacker content under the victim's name
- **Root Cause**: A flat, attacker-namable destination namespace with destructive overwrite-on-collision and no binding between the destination key and the source repository.
- **Exploitability**: Requires both the attacker's repo and the victim's repo to be in the same `REPO_LIST.txt` batch — a realistic condition for the tool's stated purpose (scanning a list of candidate repositories), but a precondition nonetheless. Single request, no race required given the deterministic `sorted()` order. Fix: namespace `dst` by the source clone directory (`entry`), or fail on collision instead of `rmtree`.

---

## Cross-class referrals

| # | Sink | Suspected class | Note |
|---|---|---|---|
| 41 | `harness/local_harness/clone.py:137` — `subprocess.run(["git","clone","--depth","1",url,target_dir])` | **INJ** (CWE-88) | No `--` separator and no option-like-argument rejection. Contrast `vulnhunter-agent/agent/clone.py:31`, which rejects args beginning with `-`. A `REPO_LIST.txt` line such as `--upload-pack=…` or `-c core.…` reaches `git` argv directly. `harness/local_harness/clone.py:96` (`clone_at_commit`, full-clone fallback) and `:70` (`git remote add origin repo_url`) have the same gap. |
| 42 | `harness/local_harness/clone.py:130` (`shutil.rmtree(target_dir)`), `:132` (`os.makedirs(os.path.dirname(target_dir))`) | **INJ** (CWE-22) | `repo_name_from_url` (`batch/run.py:27-32`) does `url.rstrip("/").split("/")[-1]` with no normalization or allow-list. A URL ending in `..` yields `target_dir = BATCH_CLONE_BASE_DIR/..` = `REPO_ROOT`; with `--re-clone`, `shutil.rmtree` at `clone.py:130` then removes the harness repository root. |
| 42 | `harness/local_harness/scan.py:193` — `f"/vulnhunt {folder_path}\n\n…"` | **INJ** (prompt injection) | The attacker-derived directory name is interpolated into the scan agent's prompt with no delimiter or nonce envelope. |
| 55 | `harness/local_harness/batch/utils.py:73` — `shutil.copytree(src, dst)` | **INJ** (CWE-59) | `copytree` defaults to `symlinks=False`, meaning it **follows** symlinks and copies target contents. A planted `X_VULNHUNT_RESULTS_Y/creds -> /Users/<op>/.aws/credentials` inside the clone is dereferenced and its contents written into `to_upload/`, staging operator secrets for upload. |
| 55 | `harness/local_harness/scan.py:88` / `:108` — `shutil.rmtree(full_path)` | **INJ** (CWE-59, low) | `os.path.isdir` follows symlinks, so a symlinked directory passes the guard; `shutil.rmtree` then raises on a symlink argument rather than deleting the target, so this is unhandled-exception DoS of the batch run, not arbitrary deletion. Noted for completeness. |

---

## Absent-input analysis (mandatory)

Per the shared iteration rules, each input that gates a security-critical block was re-examined for its **omitted** case.

- **`--readonly` omitted** (`batch/run.py:145-146`, `:161`; consumed `scan.py:177,197-201`). The flag is the only lever that asks the scan agent to refrain from installing dependencies and executing code from an untrusted repository. Omitting it — including via the no-subcommand default path at `batch/run.py:156-161`, which hardcodes `args.readonly = False` — silently enables dependency installation and code execution against attacker-authored content. This **fails open** on a security control.
  **Disposition: not a Conditional Validation Bypass finding.** The CVB rule targets conditionals an *attacker* can exploit. `--readonly` is trust tier **P** (`sg-3_data.md` #43); AP-A and AP-B cannot influence the operator's argv, so no attacker action toggles it. Recorded as a hardening observation. It is worth noting that even when supplied, `--readonly` only appends English text to the prompt (`scan.py:197-201`) and alters neither `--allowedTools` nor `--permission-mode` — see VULN-SG3-NAV-001 Gate 2b.
- **`--resume` omitted** (`batch/run.py:141-142`, `:73`). Omitting it *skips* `clean_incomplete_results`, so stale and planted results directories are neither removed nor validated — but the repo is then scanned rather than skipped. Fails toward more work, not less validation. Not a bypass on its own; the planted-directory impact is already captured as VULN-SG3-NAV-002 (points 2 and 4 of Gate 3 fire with or without `--resume`).
- **`--re-clone` omitted** (`batch/run.py:139-140`; `clone.py:125-130`). Default reuses an existing clone (`clone.py:126-128`) with no verification that its contents match the remote — a previously scanned attacker clone persists across runs. This strengthens VULN-SG3-NAV-002 (a planted directory survives indefinitely) but is not an independent NAV finding.
- **`REPO_LIST.txt` absent** (`batch/utils.py:25`). `open()` raises `FileNotFoundError` uncaught — fails closed. Safe.
- **Log file absent** (`scan.py:119`, `:145`; `batch/utils.py:126`). All three guard with `os.path.isfile` and return `{}` / `False` / `not_started`. Fails closed. Safe.
- **`type` / `is_error` / `api_error_status` fields absent from the log event** (`batch/utils.py:144-154`; `scan.py:129-130`). Absent `type` → `running` bucket; absent `is_error` → falsy → treated as **complete**; absent `api_error_status` → `!= 429` → no retry. The last two fail open, but reaching them already requires writing the log file, which is VULN-SG3-NAV-003. Folded into that finding rather than reported separately.

---

## Mandatory post-trace audit: authorization helper coverage

Compared all handlers in the partition's modules for asymmetric use of authentication/authorization helpers.

- `grep` for `authoriz|authenticat|permission|check_access|require_role` across `harness/local_harness/**/*.py` returns only `--permission-mode` CLI strings (`scan.py:211`, `benchmark/analyze_misses.py:269`) — no authorization helper is defined or invoked anywhere in this component.
- The three `has_*`/`is_*` helpers present (`has_valid_results` `scan.py:64`, `is_rate_limit_failure` `scan.py:117`, `is_at_commit` `clone.py:28`) are state/status predicates, not authorization checks.
- The three subcommand handlers (`cmd_scan` `batch/run.py:35`, `cmd_status` `:124`, `cmd_collect` `:129`) are structurally symmetric — none performs an authorization check, so there is **no sibling asymmetry** to flag under CWE-862.

**No CWE-862 candidate.** The absence is uniform and matches the threat model rather than contradicting it.

## Missing Auth Assessment (all-NONE threat model)

Per `_common.md`, all three Phase 1 auth fields are `NONE` because EP-3 is a local CLI process with no network listener. Applying the NAV Missing Auth Assessment to each subcommand:

| Subcommand | Assessment | Verdict |
|---|---|---|
| `scan` (`batch/run.py:35`) | Self-service initiation — the operator is the subject, invoking a tool on their own machine with their own credentials | **NOT a finding** |
| `status` (`batch/run.py:124`) | Reads only local state the invoking operator produced; not scoped to a distinct principal | **NOT a finding** |
| `collect` (`batch/run.py:129`) | Copies the operator's own scan output to the operator's own upload dir | **NOT a finding** |

No CWE-306 candidate. The security boundary in this component is process execution, not caller identity — consistent with `_common.md`. The real trust failures here are the deputy-scope and signal-authenticity issues reported above, none of which an authentication layer would address.

## No NAV-class sinks found for

- **CSRF (CWE-352)** — no HTTP server, no route table, no state-changing endpoint. `grep` for web frameworks across the partition returns nothing. Not applicable.
- **IDOR (CWE-639) / Resource ID Gate** — the Resource ID Gate was applied to #41, #42, #55, and #56, the four identifier-shaped inputs. None selects a record in a multi-principal store: `name` (#42) and `rdir` (#56) select filesystem paths, and the resulting weaknesses are path resolution (referred to INJ) and destination collision (VULN-SG3-NAV-004), not per-caller authorization gaps. There is no user/tenant model and no per-principal data store in this component, so gate step (a) — "does the caller own this ID" — has no principal to bind to.
- **Request Body Gate / mass assignment (CWE-915)** — no request bodies, DTOs, deserialized models, or ORM binding in the partition. `parse_repo_list` (`batch/utils.py:16-30`) yields a flat list of strings; `argparse` (`batch/run.py:135-154`) produces a fixed, explicitly declared namespace with no `**kwargs` or catch-all forwarding. Gate steps (a)-(e) have no body type to analyze. Not applicable.
- **Parameter pollution / role confusion** — single actor (the local operator); no shared endpoint or shared DTO spanning actor types. Not applicable.
- **Confused deputy, outgoing credentials** — the only outbound calls are `git clone` (`clone.py:137`) and `claude -p` (`scan.py:206`). `git` carries no user identity beyond the operator's ambient credentials, and the harness reads no env vars (verified: zero `os.environ`/`getenv` hits in `harness/local_harness/{batch,clone,scan,config}.py`, consistent with the recon lead). The `claude` subprocess deputy is the substance of VULN-SG3-NAV-001.
- **Identity spoofing (CWE-290) via outbound headers** — no HTTP client and no header construction in this partition.

---

## Summary

4 CANDIDATEs (1 High for the deputy-scope grant, 1 High for results-directory spoofing, 2 Medium for log-event forgery and upload-dir collision), 5 CROSS-CLASS referrals to INJ, 1 DESIGN-INTENT, 0 SAFE-by-sanitization, 0 NO-MATCH rows left undispositioned. All 7 assigned inputs have a recorded disposition.

The unifying root cause across VULN-SG3-NAV-001 through -004 is that this harness treats the artifact under analysis as a trusted peer: it mounts the attacker's repository read-write next to its own instruction files, and it reads its completion, cost, and validity signals back out of that same attacker-writable tree. The structural fix is a provenance boundary — the harness should record what it produced (per-run nonce or an out-of-tree manifest) and never accept a status, result, or destination name that originates inside a clone.
