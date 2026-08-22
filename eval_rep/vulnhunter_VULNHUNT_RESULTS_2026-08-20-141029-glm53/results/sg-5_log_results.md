# SG-5 LOG Trace Agent Results

Class group: Race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow (Logic/Crypto).
Partition: SG-5 harness batch + benchmark. Inputs #39-43. Files under `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/`.

Baseline context (threat model, partition file): the harness clones operator-listed repos and runs a Bash-enabled Claude session over their content — this is the documented contract and the Gate 3 baseline for attacker profile (b) (repo authors).

Verified negatives (grep across harness/local_harness): no crypto primitives (no md5/sha1/DES/RC4, no TLS options, no `random` for security), no deserialization sinks beyond `json.load` (safe), no secrets/token logging (CWE-532 negative), no JS prototype-pollution merge utilities (Python), no integer-overflow-relevant arithmetic (Python arbitrary-precision ints). No authorization decisions, credentials, sessions, or rate-limit counters exist in this partition, so cache-isolation / credential-scope / counter-scope classes have no applicable sinks.

---

## Dispositions by Input

### Input #39 — REPO_LIST.txt URLs (batch/run.py:81 `parse_repo_list`)

**CANDIDATE → VULN-001** (repo content, delivered via #39's clone flow, trusted by harness validity check). Details below.

- SAFE (#39, URL → `git clone` argument): `shallow_clone` (clone.py:136-139) passes the URL as an array-form argv element — no shell. Threat model: URLs are operator-curated; the repo author controls content, not the URL. Gate 2a fails (no attacker control).
- SAFE (#39, target-name collision): `repo_target_name_from_url` (batch/run.py:73-76) forms `{owner}__{repo}` casefolded. The `__` delimiter is collidable (`owner="a__b", repo="c"` vs `owner="a", repo="b__c"` both → `a__b__c`) — a cache-key-collision shape (LOG class). But collision requires controlling two entries in REPO_LIST.txt, which is operator-curated. Effect is only silent dedup/skip of one repo — a correctness quirk, not an attacker capability. Gate 2a fails.
- DESIGN-INTENT (#39, repo content → Bash-enabled scan session): scan.py:206-224 runs `claude -p` with `--allowedTools Read Write Edit Bash Agent` over cloned attacker-influenced content. Explicitly the documented contract for this harness (partition threat model), including any resource consumption (fork/disk fill) or file writes the injected session performs. Gate 0/baseline.
- DESIGN-INTENT (#39, resource exhaustion via repo size / scan cost): `git clone --depth 1` disk usage and 6h scan cost scale with repo size — inherent to "clone and scan listed repos." Gate 3: repo author already achieves arbitrary resource consumption via the documented Bash-enabled session (scan.py:210). No new capability.
- SAFE (#39, race conditions): single operator process; `scan_targets` workers are isolated per clone dir (own log file, own subprocess); `state.json` mutations are single-threaded in the main thread. Multi-process concurrency (two simultaneous batch runs) is operator-only. No attacker-triggerable check-then-act / read-modify-write on shared state.

### Input #40 — batch CLI flags (batch/run.py:194-211)

**CANDIDATE → VULN-002** (`--readonly` not enforced). Details below.

- SAFE (#40, `--max-workers` unbounded → ThreadPoolExecutor size): resource-exhaustion shape (CWE-400) but the flag is a local CLI arg controlled by the fully-trusted operator (threat model attacker profile (a)). Gate 2a fails. Negative/zero values crash with ValueError (DoS of own tool by own operator — not a boundary).
- SAFE (#40, `--upload-dir` → `shutil.rmtree`/`copytree` destinations): operator-local, full trust. Gate 2a fails. (Path handling itself would be a NAV concern; operator-controlled regardless.)
- SAFE (#40, `--re-clone` / `--resume`): booleans steering local operator behavior only.

### Input #41 — benchmark CLI flags (benchmark/run.py:348-365)

- SAFE (#41, all flags): `--scan-only/--judge-only/--tally-only/--force-rescan/--force-rejudge` (mode booleans), `--repos` (case-insensitive substring filter on target keys — can over-match, operator-only correctness quirk), `--findings` (ID set → forces rescan/rejudge), `--max-workers` (as #40 — trusted operator), `--skip-stable` (reads harness-written `finding_history.json`). All are local, fully-trusted operator input (Gate 2a fails for every LOG-class sink they touch). No attacker-controlled value reaches a LOG-class sink via these flags.

### Input #42 — benchmark ground truth rows (benchmark/run.py:49-66, judge.py)

- CROSS-CLASS (#42, clone.py:75 and clone.py:96 and clone.py:104, suspected class: **INJ**): `finding["source_code"]` → `parse_source_url` (clone.py:10-20) → `commit_hash = parts[-1]`, `repo_url = "/".join(parts[:5])` → passed as positional argv to `git fetch --depth=1 origin <commit_hash>` (clone.py:75), `git clone <repo_url>` (clone.py:96), `git checkout <commit_hash>` (clone.py:104). No validation rejects values beginning with `--`. Git accepts interspersed options, so a crafted `source_code` (e.g. ssh/local-path remote + `--upload-pack=<cmd>` commit hash) is a potential git option-injection → command execution. Threat model grants attacker control of ground-truth rows; note ground_truth/ currently contains only EXAMPLE.json (maintainer-curated, synthetic) — reachability of a hostile row requires a malicious benchmark file. Route to INJ agent.
- CROSS-CLASS (#42, judge.py:74-98, suspected class: **INJ** — weak): ground-truth `description`/`type` (judge.py:69-72) and the scanner README report (attacker-influenced repo content via scan output) are interpolated into the `claude -p` judge prompt with no tools granted (judge.py:92-98 has no `--allowedTools`). Worst case is prompt-injection manipulating judgment text (benchmark-integrity impact, no code execution). Route to INJ agent for triage; likely DESIGN-INTENT (LLM-as-judge over untrusted content is the app's purpose).
- SAFE (#42, judgments cache / "revocation window" analog): `state["judgments"]` keyed by finding_id and skipped when present (benchmark/run.py:239, 258). Cache key omits the model: changing `MODEL` in config.py leaves old-model judgments tallied under the new model (benchmark/run.py:428 stamps `state["model"]`). This is benchmark bookkeeping, not an authorization/credential cache — no security semantics (class file scopes cache isolation to authorization decisions). Correctness note only.
- SAFE (#42, ReDoS): regexes in `extract_identifiers` (analyze_misses.py:86-104) are linear / `re.escape`d; no nested quantifiers or overlapping alternation on attacker-controlled description text.
- SAFE (#42, unbounded allocation): findings count → judge prompt size is bounded by `JUDGE_TIMEOUT` (config.py:19, 600s) and ground-truth files are in-repo maintainer-curated (currently one synthetic example). No request-body collections exist in this partition (CWE-400 mandatory collection check: N/A — no DTO/body inputs).

### Input #43 — benchmark state / analyze_misses flags (analyze_misses.py:354-362)

**CANDIDATE → VULN-003** (`Bash(find:*)` restricted-toolset escape in diagnostic session). Details below.

- SAFE (#43, `--state-file` / `--finding`): local operator CLI args, full trust (Gate 2a fails). The `results_dir` consumed at analyze_misses.py:384-385 is harness-written into state by benchmark/run.py:204 (scan output path), not an attacker-writable field; threat model grants the attacker no local-FS write outside harness dirs, and the judge-influenced judgment fields (`detected`, `reasoning`) do not flow into path construction. `--state-file` pointing anywhere is the operator's own choice.
- SAFE (#43, race conditions): `write_analysis_json` uses `atomic_write_json` (config.py:47-67, temp + `os.replace`); ThreadPoolExecutor(3) workers operate on independent findings; concurrent analyze_misses processes racing on output files is operator-only.

---

## Candidates

#### [VULN-001] Repo-authored `*_VULNHUNT_RESULTS_*` directory trusted as harness-generated scan output
- **Input**: #39 (repo content delivered through the batch clone flow; same mechanism applies to #42 benchmark repos)
- **Class**: CWE-345: Insufficient Verification of Data Authenticity (logic flaw — validity check without provenance)
- **Severity**: Low
- **Location**: sink `harness/local_harness/scan.py:64-70` (`has_valid_results`); consumers `harness/local_harness/batch/run.py:137-138`, `harness/local_harness/scan.py:262`, `harness/local_harness/scan.py:279-280`, `harness/local_harness/benchmark/run.py:162-169`
- **Gate 0 (intended behavior?)**: No. RESULTS directories are intended to be harness-generated scanner output; a repo shipping its own is not a feature. The check `"_VULNHUNT_RESULTS_" in entry` + `README.md > 100 bytes` (scan.py:69-70) verifies shape, not provenance — no harness-written marker, no log cross-check.
- **Gate 1 (reachable?)**: Production call sites confirmed via grep: batch/run.py:137 (every `scan --resume` run), benchmark/run.py:162 (every default benchmark run without `--force-rescan`), scan.py:262 (every scan timeout evaluation). Test files excluded.
- **Gate 2a (attacker-controlled?)**: Repo author (threat-model profile b). `git clone` (clone.py:136-139) materializes attacker-controlled repo content — including a pre-seeded `<anything>_VULNHUNT_RESULTS_2026-01-01-000000/README.md` (>100 bytes) — into the clone dir the checks inspect.
- **Gate 2b (sanitization?)**: None matching the threat. Both conditions (directory-name substring, README size) are trivially attacker-satisfiable. `find_results_dir` (scan.py:52-61) returns the first matching directory — the attacker's pre-seeded dir wins over the scanner's real output regardless of order in one dir.
- **Gate 3 (new capability?)**: Attacker gains: (a) scans skipped entirely under `--resume` while reported as "already have results" (batch/run.py:139-142); (b) timed-out/killed scans recorded as valid successes (scan.py:262-263 clears `timed_out`); (c) the judge (benchmark/run.py:266, judge.py:56-86) evaluates the attacker-fabricated README as the scanner's report — full control over benchmark detection outcomes; (d) fabricated results copied to the upload dir by `collect_results` (utils.py:68-74). Baseline caveat, stated honestly: a successfully prompt-injected scan session (documented Bash/Write baseline, scan.py:210) could fabricate the same directory mid-scan — but pre-seeding works unconditionally, including when the scan fails, times out, or is never run, and masks those failures as success.
- **Entry Point**: EP-C `python -m local_harness.batch.run scan [--resume]` (operator lists attacker's repo in REPO_LIST.txt); EP-D benchmark run without `--force-rescan`.
- **Data Flow**: REPO_LIST.txt URL (#39) → `shallow_clone` clone.py:120-149 (repo content lands on disk) → attacker's `<name>_VULNHUNT_RESULTS_<ts>/README.md` present in clone dir → `has_valid_results` scan.py:64-70 returns True (name substring + size only) → batch/run.py:137-138 skips scan / scan.py:262 masks timeout / scan.py:279 & benchmark/run.py:162-169 adopt attacker dir as results → judge.py:74-86 evaluates attacker README as scan report → utils.py:68-74 uploads fabricated results.
- **Root Cause**: Scan-result validity is determined by an attacker-forgeable filesystem convention (directory-name substring + README size) with no provenance marker tying results to a harness-run scan.
- **Exploitability**: Trivial for any repo author whose repo is listed (add one committed directory). Impact bounded to benchmark/scan-result integrity and operator deception (fabricated reports uploaded/published as genuine scan output) — no direct data compromise or code execution, hence Low.

#### [VULN-002] `--readonly` flag does not enforce read-only scanning — Bash/Write/Edit remain granted
- **Input**: #40 (`--readonly`, batch/run.py:204-205)
- **Class**: CWE-358: Improperly Implemented Security Check (logic flaw — advertised control not enforced)
- **Severity**: Low
- **Location**: `harness/local_harness/scan.py:197-201` (prompt-only "restriction") vs `scan.py:206-216` (unchanged tool grant)
- **Gate 0 (intended behavior?)**: No. Gate 0 explicitly does not apply when designed behavior is a security check being conditionally skipped: the flag's contract ("Read-only scan: skip dependency installation and code execution", batch/run.py:205) is an opt-in restriction, and the implementation appends a prompt sentence while leaving `--allowedTools Read Write Edit Bash Agent` and `--permission-mode acceptEdits` intact.
- **Gate 1 (reachable?)**: Yes — `cmd_scan` → `scan_targets(..., readonly=args.readonly)` (batch/run.py:155-156) → `scan_folder` scan.py:197-224; single production path, exercised on every `scan --readonly`.
- **Gate 2a (attacker-controlled?)**: The actor that benefits is the repo author (profile b): their content reaches a session still holding full Bash/Write/Edit under a mode the operator requested specifically to withhold code execution.
- **Gate 2b (sanitization?)**: The appended sentence (scan.py:198-201) is advisory natural language, not a technical control; the tool grant is byte-identical to non-readonly mode. No effective sanitization.
- **Gate 3 (new capability?)**: Stated honestly: in default mode the documented baseline already grants repo content full Bash, so the absolute capability is not new. The delta is conditional: when the operator opts into `--readonly`, the restriction they selected is silently not delivered (control fails open in both the flag-present and flag-absent branches — see CVB note below). Recorded for phase 3 adjudication given the documented-baseline tension.
- **Entry Point**: EP-C `python -m local_harness.batch.run scan --readonly`.
- **Data Flow**: `--readonly` argv (#40) → batch/run.py:155-156 → scan.py:197-201 (prompt sentence appended only) → scan.py:206-216 (`--allowedTools Read Write Edit Bash Agent`, `--permission-mode acceptEdits` unchanged) → attacker-influenced repo content executes Bash/Write/Edit despite the requested restriction.
- **Root Cause**: Read-only posture implemented as prompt text instead of restricting the subprocess tool allowlist (e.g. dropping `Bash`/`Write`/`Edit` from `--allowedTools`).
- **Exploitability**: Certain, whenever an operator uses `--readonly` believing it constrains the scan; indistinguishable from normal mode at the process level.

#### [VULN-003] Diagnostic session's `Bash(find:*)` grant permits arbitrary command execution via `find -exec`
- **Input**: #43 (state/judgment-derived miss data) carrying #42-derived ground-truth descriptions and repo-content-influenced scan artifacts into the diagnostic prompt
- **Class**: CWE-358: Improperly Implemented Security Check (restricted toolset not actually restrictive)
- **Severity**: Low
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:267-269` (tool grant), prompt sink `analyze_misses.py:233-252`
- **Gate 0 (intended behavior?)**: No. The toolset (`Read`, `Bash(grep:*)`, `Bash(wc:*)`, `Bash(ls:*)`, `Bash(find:*)`, `Bash(head:*)`, `Bash(tail:*)`, `Bash(cat:*)`) is visibly curated for read-only investigation; `find -exec <cmd>` (also `-delete`, `-fprintf`) breaks that intent. A deliberately read-only diagnostic grant is a security check implemented incorrectly.
- **Gate 1 (reachable?)**: Yes — `analyze_misses` main → `_analyze_one` → `invoke_diagnostic` (analyze_misses.py:418, 255-300); the only production path, run after any benchmark with misses.
- **Gate 2a (attacker-controlled?)**: The diagnostic prompt embeds `finding['description']` (ground truth, #42) and `evidence` excerpts read from scan artifacts (`locate_loss_phase`, analyze_misses.py:142-195) whose content derives from the scanned repo (attacker-influenced, profile b). Attacker-influenced text reaches a session with the `find:*` grant.
- **Gate 2b (sanitization?)**: None — evidence/description are interpolated verbatim into the prompt (analyze_misses.py:233-252); no content filtering exists.
- **Gate 3 (new capability?)**: Honest caveat as with VULN-002: the scan session baseline (scan.py:210, full Bash over the same repo content) already yields arbitrary execution, so this grant adds no absolute capability — it matters only if the diagnostic path is treated as more restricted than the scan path (which its curated toolset signals). Recorded for phase 3 adjudication.
- **Entry Point**: EP-D `python -m local_harness.benchmark.analyze_misses [--finding ID] [--state-file PATH]`.
- **Data Flow**: state.json judgments (#43) + ground-truth descriptions (#42) → misses list (analyze_misses.py:374-386) → `locate_loss_phase` reads repo-content-derived scan artifacts (analyze_misses.py:142-195) → evidence/description into prompt (analyze_misses.py:233-252) → `claude -p` with `Bash(find:*)` (analyze_misses.py:262-274) → injected instruction runs `find <path> -exec <arbitrary command>`.
- **Root Cause**: Prefix-based tool permission `Bash(find:*)` allows `find`'s `-exec`/`-delete` actions, which are not read-only.
- **Exploitability**: High mechanism (single well-formed `find -exec`), but consequence overlaps the documented Bash-enabled baseline of this harness — hence Low.

---

## Mandatory Checks

**Request Body Gate / Resource ID Gate**: N/A — no HTTP request bodies or resource IDs in this partition (local CLI harness; NAV-only gates).

**Absent-input analysis (CVB)**:
- `--readonly` (VULN-002): the "validation" (skip code execution) is a prompt sentence in BOTH branches — fails open when present, absent by design when absent. Control never enforces.
- `--resume` / absence of `--force-rescan` (VULN-001): when no fresh state exists, the code trusts on-disk artifacts (`has_valid_results`) with no provenance — attacker-forgeable input substitutes for harness-generated state.
- No authentication, session, CSRF, or rate-limit inputs exist in this partition; no other conditional-validation bypasses found.

**Authentication branch enumeration**: N/A — no authentication paths in this partition.

**Completeness**: All five inputs (#39, #40, #41, #42, #43) have dispositions recorded above. Every row in the partition inventory is resolved.
