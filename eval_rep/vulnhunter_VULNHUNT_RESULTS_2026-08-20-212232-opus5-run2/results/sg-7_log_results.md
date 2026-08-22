# Partition SG-7 — LOG class trace results

**File scope:** `harness/local_harness/benchmark/analyze_misses.py` (458 lines, read in full)
**Class group:** Race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow
**Mode:** READ-ONLY static analysis. No target code executed; the one measurement below was a standalone `re.findall` timing in a scratch interpreter, not the target program.

## Disposition table

| # | Input | Disposition |
|---|---|---|
| H-27 | CLI `--finding` (`:356`) | SAFE — string compared for equality at `:377`; never reaches a LOG sink. Operator-supplied. |
| H-28 | CLI `--state-file` (`:358`) | DESIGN-INTENT — the flag's documented purpose (`:12`, `:359`) is to point at an alternate state file; operator-supplied per threat model ("Attacker does NOT control ... every CLI flag"). Arbitrary read of a JSON file by the operator's own process is the feature. |
| H-29 | CLI `--verbose` (`:360`) | SAFE — boolean, gates a `print` at `:413-414`. |
| H-30 | state `results_dir` → `--add-dir` argv (`:384-386, :405, :416, :270-271`) | **CANDIDATE** VULN-A (over-permissioned capability grant). Also CROSS-CLASS(INJ). |
| H-31 | GT `description` / `repo_name` (`:147, :227, :238`) | **CANDIDATE** VULN-B (polynomial ReDoS) + **CANDIDATE** VULN-C (unbounded identifier×line scan). CROSS-CLASS(INJ) for the prompt path; CROSS-CLASS(NAV/INJ) for the glob at `:227`. |
| H-32 | scan artifacts `phase2b_output.md`, `results/*`, `phase1_output.md` (`:152-181`) | **CANDIDATE** VULN-C (unbounded read/scan) + CROSS-CLASS(INJ) — artifact text flows verbatim into the LLM prompt at `:248`. |

## Candidates

#### [VULN-A] Diagnostic sub-agent is granted edit rights over the scanner's own prompt files
- **Input**: #H-30 (`results_dir` from state file) plus #H-31/#H-32 (attacker-influenced prompt text)
- **Class**: CWE-732 / CWE-269 — over-permissioned generated capability grant (LOG: "Credential/Policy Scope Over-Permissioning — capability grants")
- **Severity**: High — persistent modification of the scanner's detection prompts (`skill/phases/*.md`) is a durable degradation of every future scan, i.e. audit/detection-integrity manipulation.
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:262-274`
- **Gate 0**: The *feature* is a read-only diagnostic ("Read the relevant prompt file(s)", `:48-49`; "Come up with a plan", `:250`). The grant issued is write-capable. Granting more than the feature needs is not the design purpose — Gate 0 does not clear it.
- **Gate 1**: Reachable — `invoke_diagnostic` called at `:418` inside `_analyze_one`, dispatched from `main()` at `:430`, which is the module `__main__` (`:457-458`) and the partition's declared entry point. No dev-only guard.
- **Gate 2a**: Attacker-controlled. `--permission-mode acceptEdits` (`:269`) is static, but the *content steering* the sub-agent is not: `finding['description']` (`:238`) comes from ground-truth JSON (`_get_finding_description`, `:448-454`) and `evidence` (`:248`) is verbatim text from `phase2b_output.md` / `results/*` / `phase1_output.md` inside the scanned clone (`:152-181`). Both are repo-controlled/model-tainted per the SG-7 trust key (H-8, H-16..H-18).
- **Gate 2b**: None. `--allowedTools` (`:267-268`) lists only Read/grep/wc/ls/find/head/tail/cat, but it is an auto-approve allowlist, not a tool restriction; `--permission-mode acceptEdits` (`:269`) auto-accepts file-modifying tools, and `--add-dir` (`:272`) explicitly adds `<REPO_ROOT>/skill/phases` to the writable roots. No sanitisation of `description` or `evidence` before interpolation; `evidence` is only length-truncated to 500 chars (`:248`), `description` is not truncated at all.
- **Gate 3 (new capability)**: The G1/G5/G6 baseline is "publish a repository and get it scanned." This yields *write access to files outside the clone* — specifically the scanner's own phase prompts under `REPO_ROOT/skill/phases` and anything under the clone dir (`repo_dir = os.path.dirname(results_dir)`, `:416`). That is a capability the baseline explicitly excludes.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**: scanned-repo file content / GT JSON → `_get_finding_description:448-454` / `locate_loss_phase:152-181` → `build_diagnostic_prompt:233-252` → `invoke_diagnostic` `cmd` list `:262-274` → `subprocess.run:278` with `acceptEdits` + four `--add-dir` roots
- **Root Cause**: The generated grant (permission mode + add-dir set) is scoped to what the *operator* trusts rather than to what the read-only diagnostic actually needs; every branch gets the same wildcard-ish write mode with no read-only variant.
- **Exploitability**: Requires the operator to run the miss analyser over a repo/GT entry the attacker authored. No shell metacharacter needed (argv list, no `shell=True`) — the vector is prompt-steering an agent that already holds write permission.

#### [VULN-B] Polynomial ReDoS in `extract_identifiers`
- **Input**: #H-31 — ground-truth finding `description`
- **Class**: CWE-1333 / CWE-400 — inefficient regular expression, quadratic backtracking
- **Severity**: Low — CPU/wall-clock exhaustion of an operator-run analysis process; no data effect.
- **Location**: `analyze_misses.py:86` — `re.findall(r'[\w/.-]+\.\w{1,4}', description)`
- **Gate 0**: Identifier extraction is intended; unbounded backtracking on it is not.
- **Gate 1**: Reachable — `extract_identifiers` called at `:147` from `locate_loss_phase`, called at `:410` from `_analyze_one`, dispatched at `:430`.
- **Gate 2a**: Attacker-controlled — `description` is read from the ground-truth JSON files in `BENCHMARK_DIR` (`:448-453`); GT JSON is listed as attacker-controlled (H-8) in the SG-7 threat model.
- **Gate 2b**: None — no length cap, no timeout, no `regex` module timeout, no `re` flags limiting backtracking. The value is passed straight from `json.load` output.
- **Gate 3**: Measured behaviour of the pattern alone (standalone interpreter, not target code): 2k chars 0.013s, 4k 0.049s, 8k 0.197s, 16k 0.788s — clean O(n²). A ~1.6 MB description projects to hours of single-threaded CPU inside a `ThreadPoolExecutor` worker (`:429`), stalling the whole run before any diagnostic is issued. Baseline gives the attacker no way to consume operator CPU indefinitely.
- **Data Flow**: GT JSON `description` → `_get_finding_description:453` → `miss["description"]:381` → `locate_loss_phase:147` → `extract_identifiers:86`
- **Root Cause**: `[\w/.-]+` overlaps the following `\.`, so every start offset in a dot-free run walks the full remaining string on backtrack.
- **Exploitability**: Straightforward once a GT entry / scanned repo description is attacker-authored; impact is denial of the analysis run only.
- **Note**: the other three patterns were checked and are linear — `:91` (alternation, no nested quantifier), `:97`/`:100` (anchored literals), `:103` `\b[a-z]+(?:[A-Z][a-z]+){1,}\b` (inner classes are disjoint, so iteration boundaries are deterministic).

#### [VULN-C] Unbounded whole-file read and identifier×line scan over attacker-supplied artifacts
- **Input**: #H-31 (identifier count) × #H-32 (artifact size)
- **Class**: CWE-400 — uncontrolled resource consumption
- **Severity**: Low
- **Location**: `analyze_misses.py:114-115` (`f.readlines()` on an unbounded file) and `:118-138` (nested loop: every identifier × every line, each a compiled-regex search)
- **Gate 0**: Searching artifacts is intended; doing it with no size or count bound is not.
- **Gate 1**: Reachable — `search_file_for_identifiers` called at `:153`, `:169`, `:180`, all on the `locate_loss_phase` path from `:410`.
- **Gate 2a**: Attacker-controlled on both axes. Identifier count is `len(set(...))` over matches from the GT `description` (no cap, `:106`). File set is `phase2b_output.md`, **every** file in `results/` (`os.listdir` loop, `:167-169`, no count or size filter), and `phase1_output.md` — all inside the scanned clone, so a scanned repo can plant a large `*_VULNHUNT_RESULTS_*` tree.
- **Gate 2b**: None. `os.path.isfile` (`:111`) is the only guard; no `st_size` check, no line cap, no identifier cap. `:155` additionally reads `phase2b_output.md` a second time in full via `f.read()`.
- **Gate 3**: Memory exhaustion (entire artifact resident via `readlines`) plus O(identifiers × lines) regex work, in a process the attacker otherwise cannot make allocate. Separate fix from VULN-B (bounding the regex does not bound this loop), so a distinct finding per shared-file rule 3.
- **Data Flow**: planted clone files → `locate_loss_phase:152/165-169/179` → `search_file_for_identifiers:114-138`
- **Root Cause**: No size/count bounds on either the file set, the per-file read, or the identifier set.

## Cross-class referrals

- **CROSS-CLASS (#H-31/#H-32, `analyze_misses.py:233-252` → `:278`, suspected class: INJ)** — LLM prompt injection. `finding['description']` (untruncated, `:238`) and `evidence` (`:248`) are interpolated verbatim into the `-p` prompt of a `claude` sub-agent that holds Read + `Bash(grep|wc|ls|find|head|tail|cat)` (`:267-268`) and `acceptEdits` (`:269`). The mechanical grant is written up above as VULN-A; the injection vector itself belongs to INJ.
- **CROSS-CLASS (#H-31, `analyze_misses.py:227`, suspected class: NAV/INJ)** — `glob.glob(os.path.join(BENCHMARK_DIR, f"{finding['repo_name']}*.json"))`. `repo_name` comes from judge/model output in the state file (`:383`) and is concatenated into a glob pattern with no separator sanitisation; `../` or glob metacharacters redirect the pattern outside `BENCHMARK_DIR`. The resolved path is only echoed into the prompt (`:242`), so impact is bounded here, but the pattern-injection primitive is NAV/INJ territory.
- **CROSS-CLASS (#H-30, `analyze_misses.py:405, 416`, suspected class: NAV)** — `results_dir` is taken from state (`:384-386`) and its **parent** (`os.path.dirname`, `:416`) is handed to `--add-dir`; the value originates from `scan.find_results_dir` (`harness/local_harness/scan.py:52-61`), which returns the *first* `os.listdir` entry containing `_VULNHUNT_RESULTS_`. A scanned repo can plant such a directory and influence which one is selected. Selection/staging authority is a NAV concern and `scan.py` is outside this partition's file scope.

## Class-group sinks checked and clear

- **Crypto**: no cipher, hash, KDF, TLS-verification, or RNG call anywhere in the file. `MODEL`/`REPO_ROOT` constants carry no secret. No hardcoded credential.
- **Deserialization**: only `json.load`/`json.loads` (`:310`, `:370`, `:450`) — no pickle/yaml.load/marshal. Safe by construction.
- **Race conditions**: `ThreadPoolExecutor(max_workers=3)` (`:429`) — workers share only read-only `args`; the sole mutation, `analyses.append` (`:432`), runs on the main thread in the `as_completed` loop. Output writes go through `atomic_write_json` (`harness/local_harness/config.py:47-67`: `mkstemp` in the destination directory + `os.replace`, 0600, temp cleaned on any `BaseException`) — no read-modify-write, no check-then-act on shared state. `write_analysis_report` (`:349-350`) is a plain truncating write but is called once, after the pool has drained.
- **TOCTOU**: `os.path.isfile(args.state_file)` at `:364` → `open` at `:369`, and `os.path.isdir(miss["results_dir"])` at `:405` → use at `:410`. Both windows exist but the paths are operator-supplied or already inside a directory the process is about to hand to a sub-agent wholesale; no privilege is gated on either check, so no capability is gained. SAFE.
- **Cache/state isolation**: no cache, no memoisation, no shared authorization state in the module.
- **Integer overflow**: Python arbitrary-precision ints; the only arithmetic is slice bounds (`:129-130`), timing deltas (`:282`, `:289`), and `len()` — no allocation size or index derived from user arithmetic.
- **Prototype pollution**: N/A (Python).
- **CWE-532 (secrets in logs)**: `print` calls at `:283`, `:291-293`, `:299`, `:403-424` emit finding IDs, exit codes, timings, and truncated stderr/root-cause text. No variable named password/token/secret/key is in scope in this module.

## Absent-input analysis (mandatory)

No input in this partition gates an authentication, authorization, session, CSRF, or rate-limit block — the threat model records `NONE` for all three auth fields on G6, so there is no security check to fail open. Omission behaviour of each: `--finding` absent → all misses analysed (broader, not a bypass); `--state-file` absent → defaults to `STATE_FILE` (`:358`) and `:364-367` fails closed with `sys.exit(1)` when missing; `--verbose` absent → less output. `miss["results_dir"]` absent/None → `:405-408` fails closed, skipping the sub-agent invocation entirely. No Conditional Validation Bypass candidate.

## Completeness

All 6 assigned inputs (H-27..H-32) have a recorded disposition. 3 CANDIDATEs, 3 cross-class referrals, 1 DESIGN-INTENT, 2 SAFE.
