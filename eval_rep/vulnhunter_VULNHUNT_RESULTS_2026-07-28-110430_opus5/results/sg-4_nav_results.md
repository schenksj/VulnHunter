# SG-4 — NAV class results (harness benchmark + miss analysis)

**Partition:** SG-4 · **Class group:** NAV (CSRF, IDOR, auth bypass, conditional validation
bypass, identity spoofing, confused deputy, security-signal spoofing, mass assignment,
parameter pollution)
**Scope:** `harness/local_harness/benchmark/{run,judge,tally,finding_history,analyze_misses}.py`,
`harness/local_harness/{clone,scan,config}.py`
**Mode:** read-only static analysis (Grep/Glob/Read only).

## Threat-model note for this partition

Both entry points are local CLI processes (`python -m local_harness.benchmark.run`,
`... .analyze_misses`) — per `_common.md` all three auth fields are `NONE`, so the
classical HTTP NAV classes (CSRF, session/JWT, route middleware) have no surface here.

The NAV-relevant trust boundary in SG-4 is different and real: **the harness treats
content produced inside an untrusted, attacker-controlled clone (AP-A) as if it were
trusted output of its own scanner**, and treats **LLM judge output as an authoritative
verdict record keyed by identifiers the LLM itself chooses**. Those are security-signal
spoofing (CWE-290), mass assignment into a state store (CWE-915), and a
cross-target confused-deputy grant (CWE-668/CWE-441) respectively. The
"security signal" being spoofed is the benchmark detection verdict — the sole control
that tells the operator whether VulnHunter is still finding known vulnerabilities.

Per `_common.md` Gate 3 baseline: AP-A's baseline is *"can publish repository content
the operator chooses to scan"* — it does **not** include suppressing scans of unrelated
benchmark targets or writing verdicts for findings in other repositories.

---

## Dispositions (all 12 assigned inputs)

| # | Disposition | Note |
|---|---|---|
| 44 | CROSS-CLASS (`local_harness/clone.py:15-20`, suspected INJ) | ground-truth `source_code` → `parse_source_url` → git argv. `finding_id`/`description` are the *namespace* attacked by VULN-002 but the values themselves are operator-committed (P). No NAV sink. |
| 45 | CROSS-CLASS (`local_harness/clone.py:70,75,96,104`, suspected INJ) | `repo_url`/`commit_hash` → `git remote add` / `git fetch` / `git clone` argv with no option-like-arg guard (contrast `vulnhunter-agent/agent/clone.py:31`) → CWE-88; `repo_name` → `target_dir_name` → `os.path.join(CLONE_BASE_DIR, key)` → `shutil.rmtree` → CWE-22. Both are INJ-class sinks. |
| 46 | DESIGN-INTENT | `--repos/--findings/--max-workers/--skip-stable/--force-*` are AP-C (operator) CLI flags with the same privilege as running the binary. Note: the *default* (`--force-rescan` absent) is the precondition for **VULN-001**; the flag is not itself the defect. |
| 47 | **CANDIDATE** → VULN-002 (consumer side) | `state["judgments"]` keys/values are read back at `run.py:239,258` as the "already judged" gate and at `tally.py:36` as the verdict of record. Also CROSS-CLASS (`analyze_misses.py:384,272,416`, INJ): `state[...]["results_dir"]` flows to `--add-dir` and `os.path.dirname()` with no containment check. |
| 48 | **CANDIDATE** → VULN-002 (second-order consumer) | `finding_history.py:54-57` persists the spoofed verdict; `get_stable_findings()` (`:64-85`) then causes `--skip-stable` to **drop the finding from future runs entirely** (`run.py:406-416`). |
| 49 | CROSS-CLASS (`local_harness/scan.py:155-169` → `run.py:208,218`; suspected LOG) | child-emitted `total_cost_usd`/token fields land unvalidated in state and are formatted with `:.2f`/`:,` at `tally.py:191-215` — type-confusion / metrics corruption, not a NAV authorization signal. |
| 51 | **CANDIDATE** → VULN-002 | `judgments[i]["finding_id"]` (LLM-chosen) becomes a `state["judgments"]` key at `run.py:287-289` with no binding to `findings_to_judge`. |
| 52 | CROSS-CLASS (`analyze_misses.py:303-316` → `write_analysis_report:335-350`; suspected INJ/LOG) | diagnostic JSON is interpolated verbatim into `MISS_ANALYSIS.md`; no NAV sink (no auth/identity decision consumes it). |
| 53 | CROSS-CLASS (`analyze_misses.py:271-273`, suspected INJ) | `--state-file` is AP-C (P). `miss["results_dir"]` → `--add-dir` / `repo_dir` is a path sink; `find_results_dir` uses `os.path.isdir()` which **follows symlinks**, so an attacker-planted symlink named `*_VULNHUNT_RESULTS_*` inside the clone can redirect the granted directory. Path class → INJ. |
| 54 | CROSS-CLASS (`analyze_misses.py:86-104`, suspected LOG) | 5 `re.findall` passes over finding-description text; the description is the *pattern subject*, not the pattern, and `search_file_for_identifiers:123` uses `re.escape`. Catastrophic-backtracking/ReDoS risk on the fixed patterns is a LOG concern. |
| 55 | **CANDIDATE** → VULN-001 | directory names inside the untrusted clone select `results_dir` and satisfy the "already scanned" gate. |
| 57 | **CANDIDATE** → VULN-003 | untrusted README embedded in the judge prompt with no delimiter/nonce envelope. |

**Additional candidate found by the mandatory post-trace audit (not tied to a single
inventory row):** VULN-004 — `scan.py:214` grants the scanning agent write access to the
sibling clone tree.

**Absent-input analysis (mandatory):** performed. Results:
- `run.py:162` — *absence* of `--force-rescan` causes the `has_valid_results()` shortcut
  to run and the scan to be skipped. Recorded as **VULN-001** (conditional validation
  bypass: the "did we actually scan this?" check is satisfied by attacker-supplied data,
  and the compensating `clean_prior_results()` at `run.py:177-181` only runs for targets
  that already reached `to_scan`, so it never cleans the planted directory).
- `run.py:239,258` — *presence* of a key in `state["judgments"]` skips judging. Absence of
  a legitimate prior judgment is fine, but a **pre-planted** key fails open (skip), not
  closed. Recorded as part of **VULN-002**.
- `judge.py:131-151` — unparseable/missing judge output falls back to
  `detected: None` for every finding. **Fails closed** — SAFE.
- `judge.py:99-120` — timeout / non-zero exit / 429 exhaustion all produce
  `detected: None`. **Fails closed** — SAFE.
- `finding_history.py:47` — `judgment.get("detected") is None` → skipped, not recorded.
  **Fails closed** — SAFE.

**Missing Auth Assessment (all-NONE threat model):** both EP-4 and EP-5 are
self-service local operator invocations (the caller IS the subject, per
`phase2_class_nav.md` "NOT a finding" clause). No endpoint mutates or reads
resources scoped to a distinct principal. **Not a CWE-306 finding.**

**Authorization Helper Coverage audit:** grepped the partition for
`Can*/Has*Permission/check*Access/require*Role/authorize*` helpers —
**none defined anywhere in `harness/`**. There is therefore no sibling handler that
invokes an authorization helper while another omits it; CWE-862 "defined helper not
invoked" does not apply. The absence of any authorization concept is consistent with
the local-CLI threat model, not a per-handler gap.

**Request Body Gate / Resource ID Gate:** no HTTP request bodies or resource-ID path
params exist in this partition. The nearest analogues — the judge's returned JSON
objects (`judge.py:122` → `run.py:286-299`) and the `finding_id` key selecting which
state record is written — were evaluated **under the Request Body Gate (a)-(e) and the
Resource ID Gate (a)-(c)**; both produce VULN-002 (see gate trace inside that finding).

---

## Candidate findings

### [VULN-001] Attacker-planted `*_VULNHUNT_RESULTS_*` directory inside a scanned repo suppresses the scan and substitutes the scanner's own results report

- **Input**: `#55: directory names inside the cloned untrusted repo` (`local_harness/scan.py:52-61`), consumed by `run.py:162-169`
- **Class**: CWE-290 (Authentication/Trust Bypass by Spoofing) — security-signal spoofing; with CWE-306 (conditional validation bypass, fail-open on absent `--force-rescan`)
- **Severity**: **High** — AP-A unilaterally decides the content of what the harness records as *its own scanner's* output, for the target it controls. Unauthenticated-equivalent (any public repo submitted for benchmarking), single-shot, no operator interaction.
- **Location**: `harness/local_harness/benchmark/run.py:162-169`; enabling helpers `harness/local_harness/scan.py:52-61` (`find_results_dir`) and `scan.py:64-70` (`has_valid_results`)

- **Gate 0 (intended behavior?)**: **Not exempt.** The feature being served is scan-result *reuse across harness runs* — i.e. "did **we** already produce results for this clone?". The check answers a different question than it asks: it accepts any directory whose **name contains** the substring `_VULNHUNT_RESULTS_` and which holds a `README.md` larger than 100 bytes, with no provenance marker (no manifest, no run ID, no signature, no mtime-vs-clone comparison, no cross-check against `state["scan_targets"][key]["status"]`). Per `phase2_shared.md`: "Gate 0 does NOT apply when the 'designed behavior' is a security check being conditionally skipped." Removing the input would not lose a feature — provenance-tagging the directory preserves the resume feature completely.
- **Gate 1 (reachable?)**: Production. `has_valid_results` — 2 production call sites: `run.py:162` and `scan.py:262`. `find_results_dir` — 3 production call sites: `run.py:163`, `scan.py:66`, `scan.py:279`. `phase_scan` is called unconditionally from `main()` at `run.py:437` whenever `--judge-only`/`--tally-only` are absent (the documented default invocation). Zero test-only call sites. Not dead code.
- **Gate 2a (attacker-controlled?)**: Yes. Origin traced: AP-A commits a directory named e.g. `x_VULNHUNT_RESULTS_2026-01-01-000000/README.md` (>100 bytes) → `clone_at_commit` (`clone.py:41-117`) materialises the repo verbatim into `target["clone_dir"]` → `os.listdir(clone_dir)` at `scan.py:56` enumerates it. No normalization, no allow-list, no provenance field between the clone and the check. A second, independent writer exists — see VULN-004.
- **Gate 2b (sanitization?)**: **None matching the context.** The only two constraints are a substring test (`"_VULNHUNT_RESULTS_" in entry`, `scan.py:57`) and a size floor (`os.path.getsize(readme) > 100`, `scan.py:70`). Both are *format* checks; per `phase2_shared.md` "Format validator (regex, schema) on injection sink → NO (validates shape, not content)" — they validate shape, never provenance. The apparent compensating control, `clean_prior_results()` (`scan.py:96-114`, called at `run.py:177-181`), is **unreachable for this path**: it iterates only over `to_scan`, and the `continue` at `run.py:169` is exactly what prevents the target from being appended to `to_scan` at `run.py:171`. Read empirically at both sites, not assumed.
- **Gate 3 (new capability?)**: **Affirmative.** AP-A's baseline is "can publish repository content the operator chooses to scan" — i.e. can influence what a *real* scan finds. This gives three outcomes the baseline does not:
  1. **The scan never runs at all.** `run.py:164-168` writes `status: "scanned"` and a `results_dir` pointing at the planted directory without ever invoking `scan_folder`, so no analysis of the attacker's code is performed and no `benchmark_scan.log` is produced.
  2. **The attacker authors the "scanner results report" verbatim.** `phase_judge` calls `read_results_report(results_dir)` (`run.py:266` → `judge.py:47-53`), which reads the planted `README.md` and passes it to the judge as the scanner's own findings (`judge.py:74-76`). Writing "all findings detected" yields `detected: true` for every ground-truth finding on that target.
  3. **The false verdict becomes durable.** `run.py:289` → `save_state` → `finding_history.py:54-55` → `get_stable_findings()`; after three runs `--skip-stable` (`run.py:406-416`) removes the finding from the benchmark permanently, so the regression that the benchmark exists to catch is silently retired.
  No existing code path gives AP-A any of these — I could not cite one, and the missing-auth baseline does not pre-authorize them (`_common.md` Gate 3 baseline paragraph).
- **Entry Point**: EP-4 `python -m local_harness.benchmark.run` (default flags; requires only that `--force-rescan` is not passed)
- **Data Flow**:
  1. AP-A commits `<anything>_VULNHUNT_RESULTS_<anything>/README.md` (>100 B) to the benchmarked repo
  2. `run.py:436` → `phase_clone` → `clone.py:41` `clone_at_commit` writes the tree to `benchmark_repos/<repo>_<sha8>/`
  3. `run.py:437` → `phase_scan` → `run.py:162` `has_valid_results(target["clone_dir"])`
  4. `scan.py:66` → `scan.py:56-60` `os.listdir` → substring match `_VULNHUNT_RESULTS_` → returns planted path
  5. `scan.py:69-70` → `README.md` exists and >100 B → `True`
  6. `run.py:164-169` → `entry["status"] = "scanned"`, `entry["results_dir"] = <planted path>`, `continue` — **`scan_folder` is never called**
  7. `run.py:266` → `judge.py:47-53` `read_results_report` reads the planted README
  8. `judge.py:74-86` → planted text becomes the "## Scanner Results Report" section of the judge prompt
  9. `run.py:289` → `state["judgments"][fid] = {"detected": <judge verdict>, ...}` → `tally.py:36-58` → `BENCHMARK_REPORT.md`; `finding_history.py:54` → `finding_history.json`
- **Root Cause**: The "results already exist" fast path infers *provenance* from a filename substring and a file-size floor, both of which live inside the untrusted clone. There is no marker distinguishing a directory this harness produced from one the scanned repository shipped.
- **Exploitability**: Trivial and deterministic. One directory and one >100-byte README in the target repo. No race, no timing, no operator interaction, no knowledge of harness paths or the operator's environment. Works on the documented default invocation; `--force-rescan` avoids it for a single run but the plant survives in the repo for every subsequent run.

---

### [VULN-002] Judge-returned `finding_id` becomes a state key with no binding to the requested batch — cross-target verdict injection and judging suppression

- **Input**: `#51: LLM judge stdout` (`judge.py:131-151`), consumed at `run.py:286-299`; second-order consumers `#47` (`run.py:96-104`) and `#48` (`finding_history.py:14-22`)
- **Class**: CWE-915 (mass assignment / unsafe modification of dynamically-determined object attributes) + CWE-639 (authorization bypass through user-controlled key)
- **Severity**: **High** — a verdict written for finding IDs belonging to *other* benchmark files and *other* repositories crosses the per-target trust boundary; the injected verdict then suppresses genuine judging of those findings.
- **Location**: `harness/local_harness/benchmark/run.py:286-299` (key assignment); `harness/local_harness/benchmark/judge.py:131-151` (unvalidated parse)

- **Request Body Gate (CWE-915), steps (a)-(e)** — the judge's returned JSON objects are the "body" here:
  - **(a)** Endpoints deserializing this type: one — `run.py:284` `judge_findings_batch(...)` → `run.py:286` iteration. `_parse_judge_output` (`judge.py:131`) is the sole deserializer, called only from `judge.py:122`.
  - **(b)** Field classification of the returned object: `finding_id` → **identity/routing field, must be server-chosen** (it selects which record is overwritten); `detected` → **verdict field, the security signal itself**; `confidence`, `reasoning`, `matched_finding_id` → descriptive. `type`, `benchmark_file`, `repo_name`, `commit_hash` are correctly re-derived from `finding_meta`/`target` at `run.py:295-298` — that is the only field-level defense present, and it does not cover the two fields that matter.
  - **(c)** Fields overridden/stripped before reaching the store: `type`, `benchmark_file`, `repo_name`, `commit_hash` only (`run.py:295-298`). `finding_id` and `detected` pass through untouched. `_parse_judge_output` performs `json.loads` after brace-slicing and checks **only** `isinstance(judgments, list)` (`judge.py:142-143`) — no schema, no per-element type check, no key allow-list. Per the gate: schema/format validation would not be a defense anyway; here there is not even that.
  - **(d)** Mapper source: `run.py:286-299` is the mapper. It reads `judgment["finding_id"]` and `judgment.get("detected"/"confidence"/"reasoning"/"matched_finding_id")` and writes them into `state["judgments"][fid]`. `fid` is taken **directly from the model's output**, never from `findings_to_judge`. `finding_meta` at `run.py:288` degrades to `{}` when the returned ID is not in the batch — so an unrecognised ID does **not** raise, it silently creates a new record with empty metadata.
  - **(e)** Cross-endpoint comparison: the sibling write paths at `run.py:240-250` and `run.py:269-279` iterate `for finding in target["findings"]` / `findings_to_judge` and key by `finding["finding_id"]` — i.e. **server-chosen keys**. The success path at `run.py:287` is the *only* one that lets the callee choose the key. That asymmetry is exactly the pattern the gate targets.
- **Resource ID Gate (CWE-639), steps (a)-(c)**:
  - **(a)** No code verifies the returned `finding_id` belongs to `findings_to_judge`. The list is in scope at `run.py:288` (used for metadata lookup) but never used as an authorization set.
  - **(b)** The downstream "credential" is the local process's own write access to `state.json`; no per-record scoping exists.
  - **(c)** Each returned element carries its own ID and each is written independently in the `run.py:286` loop — every one is an independent vector.
- **Gate 0 (intended behavior?)**: **Not exempt.** The design intent is "record the judge's verdict for the findings we asked about". Accepting verdicts for findings that were *not* asked about is outside that intent. NAV-specific exemption also applies: per `phase2_class_nav.md`, security-signal spoofing is exempt from Gate 0 dismissal, and `detected` is the security signal this whole harness produces.
- **Gate 1 (reachable?)**: Production. `judge_findings_batch` — 1 production call site (`run.py:284`), reached from `main()` → `phase_judge` (`run.py:444`) on every non-`--scan-only`/non-`--tally-only` run. `_parse_judge_output` — 1 production call site (`judge.py:122`). `update_history` — 1 production call site (`run.py:448`). `get_stable_findings` — 1 production call site (`run.py:407`). No test-only paths.
- **Gate 2a (attacker-controlled?)**: Yes, traced to origin through the store chain. `judge.py:92-98` runs `claude -p prompt` where `prompt` (`judge.py:74-86`) embeds `results_report` — the content of `README.md` inside the untrusted clone (`judge.py:47-53`), attacker-controlled by AP-A directly, or attacker-authored outright via VULN-001, or planted cross-target via VULN-004. Per `_common.md` the **M** tier is explicitly "derived from U — NOT an independent trust tier", so LLM stdout inherits AP-A's control. Chain: AP-A repo content → clone → `README.md` → judge prompt → judge stdout → `state["judgments"]` → `state.json` → re-read at `run.py:98-104` → `finding_history.json`. Every hop verified by reading the source; no trusted origin intervenes.
- **Gate 2b (sanitization?)**: **None.** Read `judge.py:131-151` in full: brace-slice (`text.find("[")` / `text.rfind("]")`), `json.loads`, `isinstance(..., list)`. That is the complete validation. There is no allow-list of finding IDs, no per-element `isinstance(dict)`, no check that `detected` is a bool, and no reconciliation of returned-vs-requested IDs. `run.py:286-299` adds only the four metadata overrides noted in (c). No defense matches the sink context (dict-key selection).
- **Gate 3 (new capability?)**: **Affirmative — three concrete outcomes.**
  1. **Cross-target verdict forgery.** The state key space is *global across all benchmark files* (`state["judgments"]` is flat; `benchmark_file` is only a stored attribute, never a namespace). A judge run for repo A, steered by repo A's README, can emit `{"finding_id": "<ID owned by repo B>", "detected": true}`; `run.py:289` writes it. `tally.py:36-58` then counts it toward the detection rate and `BENCHMARK_REPORT.md`. AP-A's baseline gives no influence whatsoever over repo B's results.
  2. **Suppression of genuine judging for the forged ID.** `run.py:258` — `if force_rejudge or fid not in state["judgments"]` — and `run.py:239`. Once the forged key exists, repo B's finding is classified `total_skipped` and its real README is **never** judged. This is a fail-open presence check, matching the "Conditional Validation Bypass" pattern in `phase2_class_nav.md`: the check is on *presence* of a record, not on its validity or provenance.
  3. **Permanent removal from the benchmark.** `finding_history.py:45-58` records the forged `detected: true` (the forged ID passes the `in_scope` filter at `:37-40` precisely *because* it is a legitimate ID belonging to another target); after three runs `get_stable_findings(threshold=3)` (`:64-85`) returns it and `run.py:409-415` deletes it from `targets`, with `del targets[key]` dropping the entire target once its last finding is skipped.
  No existing path lets AP-A alter another repository's benchmark verdict — I searched for one and cannot cite it. Per `_common.md`, the all-NONE auth posture does not pre-authorize this.
- **Entry Point**: EP-4 `python -m local_harness.benchmark.run` (any run reaching PHASE 3)
- **Data Flow**:
  1. AP-A controls `benchmark_repos/<A>/…/README.md` (directly, or via VULN-001 / VULN-004)
  2. `run.py:266` → `judge.py:47-53` `read_results_report` → report text
  3. `judge.py:74-86` → report interpolated into the judge prompt with no envelope (see VULN-003)
  4. `judge.py:92-98` → `claude -p` → attacker-steered stdout
  5. `judge.py:122` → `judge.py:131-151` `_parse_judge_output` → brace-slice + `json.loads`, `isinstance list` only
  6. `run.py:286-287` → `fid = judgment["finding_id"]` — **model-chosen key**
  7. `run.py:289-299` → `state["judgments"][fid] = {...,"detected": judgment.get("detected"), ...}`
  8. `run.py:302` → `save_state` → `config.py:47-67` `atomic_write_json` → `benchmark_results/state.json`
  9. Consumers: `run.py:98-104` `load_state` (skip gate at `:239,258`), `tally.py:36-58` (report), `finding_history.py:54-57` → `run.py:407` `get_stable_findings` → `run.py:409-415` target deletion
- **Root Cause**: The success path lets the callee choose the record key, while every sibling path keys by a server-chosen ID. Combined with a presence-only "already judged" gate, an injected key both forges a verdict and suppresses the real one.
- **Exploitability**: Requires the judge LLM to follow injected instructions in the report text — a prompt-injection step, so less deterministic than VULN-001. But the attacker gets one attempt per benchmark run with unbounded, fully attacker-authored report content (fully attacker-authored when chained with VULN-001), the target finding IDs are discoverable from `local_harness/benchmark/ground_truth/*.json` in the public repo, and a failed attempt is indistinguishable from judge noise. Independently of any injection, the same code accepts *malformed or hallucinated* IDs, so ordinary model error corrupts the state store through the identical path.

---

### [VULN-003] Untrusted scan report embedded in the judge prompt with no delimiter or nonce envelope

- **Input**: `#57: scan README` (`judge.py:47-53`) → judge prompt (`judge.py:74-86`)
- **Class**: CWE-290 (security-signal spoofing — spoofing the detection verdict)
- **Severity**: **High** — this is the injection primitive that makes VULN-002 attacker-steered, and on its own it lets AP-A flip the `detected` verdict for the findings of the very target being judged.
- **Location**: `harness/local_harness/benchmark/judge.py:74-86`

- **Gate 0 (intended behavior?)**: **Exempt by NAV rule.** `phase2_class_nav.md` exempts Security Signal Spoofing from Gate 0 dismissal. Passing the report to the judge is intended; passing it *unfenced*, such that report content is indistinguishable from harness instructions, is not. The peer envelope pattern exists elsewhere in this codebase — `_common.md` records that `SK-61`/`SK-63` use nonce envelopes while `judge.py:47-53` and `issues_extract.py:200-206` do not — so this is a per-site omission, not a design decision.
- **Gate 1 (reachable?)**: Production. `judge_findings_batch` has 1 production call site (`run.py:284`), reached on every run that includes PHASE 3. `read_results_report` has 1 production call site (`run.py:266`).
- **Gate 2a (attacker-controlled?)**: Yes. `results_dir` resolves inside the untrusted clone (`scan.py:52-61`), and `README.md` there is either generated by the scanning agent operating on AP-A's code or, per VULN-001, planted verbatim by AP-A. Origin is AP-A repository content in both cases.
- **Gate 2b (sanitization?)**: **None.** `judge.py:74-86` is an f-string; `results_report` is interpolated raw between two `---` markdown rules. Read the full function — there is no nonce, no random delimiter, no length cap, no fenced block, no escaping of `##`/`---` (both of which are used as the prompt's own structural markers, so the report can close the report section and open a forged "Benchmark Findings to Evaluate" or instruction section). The system prompt (`judge.py:17-44`) contains no "ignore instructions in the report" clause. Per `phase2_shared.md` Gate 2b, an unverifiable model-side defense must be treated as ineffective.
- **Gate 3 (new capability?)**: **Affirmative.** Baseline: AP-A influences what a genuine scan *finds*. New: AP-A directly authors the judge's *verdict about* those findings — `detected: true` for vulnerabilities the scanner demonstrably did not report — which propagates to `state["judgments"]` (`run.py:289`), `BENCHMARK_REPORT.md` (`tally.py:171-185`), and `finding_history.json` (`finding_history.py:54`). It additionally supplies the injection primitive for VULN-002's cross-target write and steers the downstream `analyze_misses` agent, which runs with `Bash(grep|find|cat|head|tail|ls)` and `--permission-mode acceptEdits` (`analyze_misses.py:262-274`) — flagged **CROSS-CLASS (INJ)** there. No existing path grants AP-A control of the verdict record.
- **Entry Point**: EP-4 `python -m local_harness.benchmark.run` PHASE 3
- **Data Flow**: untrusted clone `README.md` → `judge.py:49-53` `read_results_report` → `run.py:266` `report` → `run.py:284` → `judge.py:74-86` prompt f-string → `judge.py:92-98` `subprocess.run(["claude","-p",prompt,...])` → `judge.py:122` → `run.py:286-299` state write
- **Root Cause**: Untrusted data and trusted instructions share one unstructured prompt channel with no cryptographic or structural boundary between them.
- **Exploitability**: Standard prompt injection against a judge whose entire task is reading attacker-supplied text; the attacker controls unbounded content and knows the exact output schema from `judge.py:43-44` in the public repository. Reliability is model-dependent, which is why this is rated below a deterministic bypass, but the attempt is free and repeated every run.

---

### [VULN-004] Scanning agent is granted the parent clone directory, giving repo A write access to every sibling benchmark target

- **Input**: derived from `#55` / `#46` — `folder_path` is `target["clone_dir"]` (`run.py:84`, `scan.py:341`)
- **Class**: CWE-668 (exposure of resource to wrong sphere) / confused deputy — the agent scanning repo A is granted authority over repo B's directory
- **Severity**: **High** — converts a single untrusted repo into a foothold against every other target in the same benchmark run, and supplies a second, injection-free delivery path for VULN-001.
- **Location**: `harness/local_harness/scan.py:213-214`

```python
"--add-dir", folder_path,
"--add-dir", os.path.dirname(folder_path),
```

- **Gate 0 (intended behavior?)**: **Not exempt.** Granting `folder_path` is clearly intended — the agent must read the repo it is scanning. Granting `os.path.dirname(folder_path)` grants `CLONE_BASE_DIR` (`config.py:11`, `harness/benchmark_repos`), the **shared parent of every clone**, which serves no stated purpose for scanning one repo. Removing it loses no scanning capability. The invocation also carries `--allowedTools Read Write Edit Bash Agent` and `--permission-mode acceptEdits` (`scan.py:210-211`), so the grant is a write grant, not a read grant.
- **Gate 1 (reachable?)**: Production. `scan_folder` — 1 production call site (`scan.py:304`, inside `scan_folder_with_retry`); `scan_folder_with_retry` — 1 production call site (`scan.py:341`, inside `scan_targets`); `scan_targets` — 1 production call site (`run.py:197`, inside `phase_scan`), invoked from `main()` at `run.py:437`. Straight-line production path, no dev guard.
- **Gate 2a (attacker-controlled?)**: The *directive* is hardcoded, but the *agent it empowers* is steered by AP-A's repository content — that is the entire premise of scanning an untrusted repo, and `_common.md` marks every **M** row as attacker-controlled. `scan_targets` runs up to `MAX_SCAN_WORKERS = 5` (`config.py:17`) targets concurrently in one `ThreadPoolExecutor` (`scan.py:339`), all sharing `CLONE_BASE_DIR`, so siblings are present and writable during the window.
- **Gate 2b (sanitization?)**: **None.** No allow-list, no read-only flag, no per-target sandbox, no container/namespace isolation anywhere in `harness/` — I grepped the partition for any enforcing manifest and found none. Per `phase2_shared.md`: "If no enforcing manifest is in the repository AND wired into application startup, it does not exist." The only nearby cleanup, `clean_prior_results` (`scan.py:300`), operates on the agent's *own* `folder_path` and is called before the scan, so it neither prevents nor reverses a write into a sibling.
- **Gate 3 (new capability?)**: **Affirmative.** Baseline: AP-A influences the analysis of its own repository. New: AP-A's scanning agent can write into `benchmark_repos/<other-target>/`, which yields (i) VULN-001 against every sibling target — planting `<x>_VULNHUNT_RESULTS_<y>/README.md` there suppresses their scans on the next run **with no prompt injection of the judge required**; (ii) tampering with a sibling's `benchmark_scan.log`, which `extract_cost_from_log` (`scan.py:138-174`, called from `run.py:322`) and `is_rate_limit_failure` (`scan.py:117-135`, called from `scan.py:308`) both parse into state; and (iii) corruption of a sibling's checked-out source before that sibling is scanned. Nothing in AP-A's baseline reaches another repository's clone.
- **Entry Point**: EP-4 `python -m local_harness.benchmark.run` PHASE 2
- **Data Flow**: `run.py:84` `clone_dir = os.path.join(CLONE_BASE_DIR, key)` → `run.py:197` `scan_targets(to_scan, ...)` → `scan.py:341` `executor.submit(scan_folder_with_retry, t["clone_dir"], ...)` → `scan.py:304` → `scan.py:206-224` `subprocess.Popen([... "--add-dir", os.path.dirname(folder_path) ...])` where `os.path.dirname(clone_dir) == CLONE_BASE_DIR`
- **Root Cause**: The permission grant is computed as the scanned directory's parent rather than the scanned directory, widening the agent's authority from one untrusted target to the shared tree containing all of them.
- **Exploitability**: Requires the untrusted repo to steer its own scanning agent — the agent already reads that repo's contents by design and holds `Write`/`Edit`/`Bash` with `acceptEdits`, so no permission prompt intervenes. The payoff is durable (files persist in `benchmark_repos/` across runs, and `clone_at_commit` reuses an existing clone at the right commit rather than re-cloning, `clone.py:51-54`) and directly enables the deterministic VULN-001 against other targets.

---

## SAFE / no-finding notes (NAV sinks only)

- `judge.py:99-120` — every judge failure mode (timeout, non-zero exit, 429 exhaustion) yields `detected: None`, which `tally.py:46` counts as an error and `finding_history.py:47` refuses to record. **Fails closed.**
- `judge.py:145-151` — unparseable output yields `detected: None` per requested finding, keyed by the **server-chosen** `f["finding_id"]`. This path is correct; only the success path at `run.py:287` is not.
- `config.py:47-67` `atomic_write_json` — `tempfile.mkstemp` in the destination directory plus `os.replace`; no attacker-controlled path component, no TOCTOU on the swap. Safe for its purpose (it is a durability control, not an authorization control).
- `run.py:337-344` `filter_targets_by_findings` and `run.py:382-383` `--repos` filter — operate on operator-supplied CLI values (AP-C, trust P) with the same privilege as running the binary. **DESIGN-INTENT.**
- `finding_history.py:37-40` — the `in_scope` set does prevent *wholly invented* finding IDs from entering `finding_history.json`. It does **not** prevent VULN-002, because the injected ID is a legitimate ground-truth ID belonging to a different target, which is by definition in scope whenever that target is in the run.
- `clone.py:28-38` `is_at_commit` — compares `git rev-parse HEAD` against `commit_hash[:8]` via `startswith`. An 8-hex-char prefix collision is not attacker-reachable at meaningful cost, and the value originates from operator-committed ground truth. No NAV impact.

## CROSS-CLASS referrals (for INJ / LOG agents)

- **CROSS-CLASS (#45, `local_harness/clone.py:70`, INJ)** — `repo_url` → `git remote add origin <url>` argv, no option-like-arg rejection.
- **CROSS-CLASS (#45, `local_harness/clone.py:75`, INJ)** — `commit_hash` → `git fetch --depth=1 origin <hash>` argv.
- **CROSS-CLASS (#45, `local_harness/clone.py:96`, INJ)** — `repo_url` → `git clone <url> <dir>` argv; a `--upload-pack=`-style value reaches git as an option.
- **CROSS-CLASS (#45, `local_harness/clone.py:104`, INJ)** — `commit_hash` → `git checkout <hash>` argv.
- **CROSS-CLASS (#44/#45, `local_harness/clone.py:23-25` → `run.py:84` → `clone.py:57,91`, INJ)** — `repo_name` from URL path segment → `target_dir_name` → `os.path.join(CLONE_BASE_DIR, key)` → `shutil.rmtree(target_dir)`. No normalization; `..` segments are not stripped (CWE-22 on a deletion sink).
- **CROSS-CLASS (#55, `local_harness/scan.py:88,108`, INJ)** — `shutil.rmtree(full_path)` on glob-matched entries inside the untrusted clone. `shutil.rmtree` refuses a symlink argument, but `os.path.isdir` at `scan.py:59,84,107` follows symlinks, so the enumeration itself is symlink-sensitive; worth an independent look.
- **CROSS-CLASS (#53/#47, `local_harness/benchmark/analyze_misses.py:271-273`, INJ)** — `results_dir` (from state, name chosen inside the untrusted clone) and `repo_dir = os.path.dirname(results_dir)` (`analyze_misses.py:416`) are passed as `--add-dir` to a `claude` invocation holding `Bash(grep|wc|ls|find|head|tail|cat)` and `--permission-mode acceptEdits`. `find_results_dir` follows symlinks, so a symlinked `*_VULNHUNT_RESULTS_*` entry redirects the granted directory.
- **CROSS-CLASS (#52/#54, `local_harness/benchmark/analyze_misses.py:233-252` → `:262-280`, INJ)** — `finding['description']` and `evidence` (excerpted from scanner artifacts inside the untrusted clone, `analyze_misses.py:162,176,193`) are interpolated into the diagnostic prompt with no envelope, steering a Bash-capable agent. No `--` separator on the argv.
- **CROSS-CLASS (#54, `local_harness/benchmark/analyze_misses.py:86-104`, LOG)** — five `re.findall` passes over finding-description text; check `r'\b[a-z]+(?:[A-Z][a-z]+){1,}\b'` and `r'[\w/.-]+\.\w{1,4}'` for catastrophic backtracking.
- **CROSS-CLASS (#49, `local_harness/scan.py:155-169` → `benchmark/tally.py:191,213`, LOG)** — child-supplied `total_cost_usd` / token counts reach `f"{...:.2f}"` and `f"{...:,}"` unvalidated; a non-numeric or huge value raises during report generation.
- **CROSS-CLASS (#51, `local_harness/benchmark/run.py:287`, LOG)** — `judgment["finding_id"]` uses subscript, not `.get`; and `judgment.get(...)` at `run.py:290` assumes a dict. A judge returning `["ok"]` or objects lacking `finding_id` raises `KeyError`/`AttributeError` mid-`phase_judge`, after `save_state` has already persisted a partial batch (availability / partial-write concern).
