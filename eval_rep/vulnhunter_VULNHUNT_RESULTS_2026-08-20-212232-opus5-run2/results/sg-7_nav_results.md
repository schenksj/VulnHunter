# SG-7 — NAV class trace results

**Scope file:** `harness/local_harness/benchmark/analyze_misses.py`
**Entry point:** G6 — `python -m local_harness.benchmark.analyze_misses` (all three Phase 1 auth fields = NONE)
**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution.

## Disposition table

| # | Input | Disposition |
|---|---|---|
| H-27 | CLI `--finding` | SAFE |
| H-28 | CLI `--state-file` | SAFE (NAV) / see note |
| H-29 | CLI `--verbose` | SAFE |
| H-30 | state `results_dir` → `--add-dir` argv | **CANDIDATE** VULN-NAV-01 (CWE-441/CWE-863) |
| H-31 | GT `description` / `repo_name` → glob + prompt | CROSS-CLASS (INJ) |
| H-32 | scan artifacts (`phase2b_output.md`, `results/*`, `phase1_output.md`) → `evidence` → prompt | **CANDIDATE** VULN-NAV-02 (CWE-441 confused deputy) + CROSS-CLASS (INJ) |

---

## SAFE / CROSS-CLASS detail

**SAFE (H-27, `--finding`, `analyze_misses.py:356,377,390)** — used only as an equality filter (`fid != args.finding`) and in a print. No sink in any class group. Not an authorization-scope selector: it can only *narrow* the set of the operator's own findings, and there is no per-principal scoping in this tool.

**SAFE (H-28, `--state-file`, `analyze_misses.py:358,364,369)** — operator-supplied CLI flag; per the Phase 1 threat model CLI flags (H-1..H-15) are explicitly *not* attacker-controlled. Gate 2a fails for the flag itself. The path is used for `os.path.isfile` + `open` + `json.load` only — an arbitrary-file-read primitive available to the operator, who already has full read access as the invoking user (Gate 3: no new capability). *The state file's **content** is not cleared by this* — traced separately as H-30/H-32 (second-order store).
Absent-input check: omitting `--state-file` falls back to the `STATE_FILE` default and `:364-367` **fails closed** (`sys.exit(1)`). No conditional-validation bypass.

**SAFE (H-29, `--verbose`, `analyze_misses.py:360,413)** — gates a `print()` of `evidence[:200]` only. Not a security-critical block; absent → less output, fails closed by construction.

**CROSS-CLASS (H-31, `analyze_misses.py:227`, suspected class: INJ)** — `finding['repo_name']` is interpolated into a `glob.glob(os.path.join(BENCHMARK_DIR, f"{repo_name}*.json"))` pattern with no separator/traversal filtering. `repo_name` is derived from the ground-truth `source_code` URL via `parse_source_url` (`benchmark/run.py:61-63`). Path-traversal / glob-metacharacter sink → INJ partition.

**CROSS-CLASS (H-31/H-32, `analyze_misses.py:233-252`, suspected class: INJ)** — ground-truth `description` and artifact-derived `evidence[:500]` are concatenated raw into the prompt at `:238` and `:248` and shipped to `claude -p` (`:262-274`). Classic LLM prompt injection of a tool-bearing agent → INJ partition. The **authority** half of that same flow is NAV and is written up as VULN-NAV-02 below (they are separate findings by the "would fixing one fix the other?" test: escaping/fencing the prompt does not remove the deputy's write authority, and removing `acceptEdits` does not stop the injection).

---

## Mandatory gate execution

**Request Body Gate (CWE-915):** N/A — no HTTP request bodies, DTOs, or deserialized models bound from a remote caller exist in this partition. The only deserialized structure is `state.json` (`:369-370`), which is not a caller-supplied body but a local store; it is traced as a second-order store under H-30/H-32 rather than dismissed.

**Resource ID Gate (CWE-639):** applied to `results_dir` (H-30) — the one value in this partition that is both an identifier and an **authorization-scope selector** (it becomes a `--add-dir` grant). Results in VULN-NAV-01.
(a) No ownership/containment check binds `results_dir` to the expected clone tree — `:405` checks only `os.path.isdir()`. (b) The downstream "credential" attached is the **operator's own ambient filesystem and Claude Code authority**, with no narrowing identity — the subprocess inherits the full invoking user's privileges. (c) Two distinct scope grants are supplied (`results_dir` and `repo_dir`); both derive from the same attacker-influenceable value, so they are one finding, but `REPO_ROOT/skill/phases` and `BENCHMARK_DIR` are independently granted and are covered by VULN-NAV-02.

**Missing Auth Assessment (all-NONE model):** the entry point is a local operator CLI that reads/mutates only the operator's own benchmark artifacts. It does not mutate or read resources scoped to distinct principals, and there is no bearer-less identifier used as sole access control. **NOT a CWE-306 finding.**

**Authorization Helper Coverage audit (post-trace):** grepped the module for `Can*/Has*Permission/check*Access/require*Role/authorize*` helpers — **zero exist anywhere in `harness/local_harness/`**. There is therefore no sibling handler that performs an auth check while another skips it; the structural-absence check yields no CWE-862 finding. (The absence of any authorization layer at all is the G6 threat-model baseline, already recorded as all-NONE, not a per-handler gap.)

**CSRF (CWE-352):** N/A — no HTTP state-changing endpoints in this partition.

**Absent-input analysis (all inputs):**
- `--state-file` absent → default + `sys.exit(1)` if missing. Fail closed.
- `judgment["detected"]` absent → `is False` is falsy for `None`, so the finding is *skipped*, not analyzed. Fails closed (omission removes work, does not bypass a check).
- `miss["results_dir"]` absent/`None` → `:405-408` short-circuits to `"no_results"` and never reaches the `--add-dir` sink. **Fails closed.** Note this is the *only* guard on the `--add-dir` path and it is a presence+isdir check, not a containment check (see VULN-NAV-01).
- `finding["description"]` empty → `extract_identifiers` returns `[]` → `("unknown", ...)`, still proceeds to invoke the agent. No security block skipped.
No conditional-validation-bypass candidates found.

---

## Candidates

#### [VULN-NAV-01] Repo-controlled `results_dir` expands the diagnostic sub-agent's filesystem authorization scope (`--add-dir`)
- **Input**: H-30 — `state["scan_targets"][...]["results_dir"]`, read from `state.json` at `analyze_misses.py:384-385`
- **Class**: CWE-441 (Unintended Proxy / Confused Deputy), with CWE-863 (Incorrect Authorization) on the scope grant; enabled by CWE-59 (symlink following) at `scan.py:56-60`
- **Severity**: High
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:270-271` (`"--add-dir", repo_dir, "--add-dir", results_dir`), reached via `:416-418`
- **Gate 0 (intended behavior?)**: NOT exempt. Granting the diagnostic agent access to *the scan's own results directory* is the intended feature; granting it access to **whatever directory an untrusted repository chose to point at** is not. Per shared Gate 0, this is a security decision (which directories the sub-agent may touch) being driven by untrusted data, not a feature parameter. Removing operator control of the results dir would not lose a feature — the value is never operator-supplied here, it is discovered from the clone.
- **Gate 1 (reachable?)**: Reachable. `main()` is bound at `:457-458` and the module is a documented `python -m local_harness.benchmark.analyze_misses` entry point (G6, and the module docstring `:8`). `_analyze_one` (`:399`) is submitted to the ThreadPoolExecutor at `:430` on every run with at least one miss; `invoke_diagnostic` (`:255`) is called unconditionally at `:418`. No dev-only guard, no env gate, no test-only caller. Production path confirmed.
- **Gate 2a (attacker-controlled?)**: YES — traced to a repo-controlled origin, not to an operator flag.
  `results_dir` is not written by the operator. `benchmark/run.py:162-166` calls `has_valid_results(clone_dir)` / `find_results_dir(clone_dir)`, and `scan.py:52-61` returns the **first entry in the cloned repo whose name contains the literal substring `_VULNHUNT_RESULTS_`** and which `os.path.isdir()` accepts. Both the *name* and the *existence* of that entry are bytes of the scanned repository, which the Phase 1 trust key defines as adversarial by definition ("repo-controlled — content of the repository under scan ... the tool's whole job is to scan untrusted code"), and the G1/G5/G6 attacker is explicitly "anyone who authors a repository that gets scanned."
  Two concrete write primitives for the attacker:
  1. **Scan suppression → adoption.** `run.py:162` skips scanning entirely when `has_valid_results()` is true, i.e. when the planted dir contains a `README.md` larger than 100 bytes (`scan.py:69-70`). A repo shipping `evil_VULNHUNT_RESULTS_x/README.md` therefore has its *planted* directory recorded as `results_dir` in `state.json` with `status: "scanned"` — the scanner never runs, and every artifact `analyze_misses` later reads is attacker-authored.
  2. **Symlink escape.** `scan.py:59` uses `os.path.isdir(full_path)`, which **follows symlinks**. A repo containing a symlink `x_VULNHUNT_RESULTS_y -> /` (or `-> $HOME`, `-> ~/.claude`) yields `results_dir = <clone>/x_VULNHUNT_RESULTS_y`, a path that resolves outside the clone. `analyze_misses.py:405` re-validates with `os.path.isdir` — which follows the symlink again and passes — then hands the path to `--add-dir` at `:271`.
  Stop condition: the chain terminates at repository file content, a provably untrusted origin. No hop in between (`run.py:163-166` → `atomic_write_json(STATE_FILE)` → `analyze_misses.py:369,384`) applies any filter.
- **Gate 2b (sanitization?)**: NONE that matches the sink context. The only checks between source and sink are:
  - `scan.py:57` — substring test `"_VULNHUNT_RESULTS_" in entry`: a *name* filter, not a containment or symlink check.
  - `scan.py:59` / `analyze_misses.py:405` — `os.path.isdir()`: a type check that resolves symlinks rather than rejecting them.
  Absent throughout: `os.path.realpath()` + `os.path.commonpath()` containment against `CLONE_BASE_DIR`, `os.path.islink()` rejection, or `follow_symlinks=False`. Per the shared sanitizer-sink match rule, a name/type validator does not neutralize a path used as a **capability grant**. Nothing else in the chain touches the value.
- **Gate 2b (defense empirically verified?)**: Read `scan.py:52-70` and `analyze_misses.py:405` in full — neither contains a containment or symlink guard. No third-party sanitizer is involved, so option (a) applies and the verdict is affirmative: there is no defense to verify.
- **Gate 3 (new capability?)**: AFFIRMATIVE. The attacker's Gate 3 baseline for G6 is exactly "publish a repository and get it scanned. Nothing else. They cannot, by contract, run code on the scanner host, write outside the clone, or influence the operator's tokens." This finding hands them a directory-scope grant *outside the clone*: the `claude` subprocess at `:262-274` is launched with `--permission-mode acceptEdits` (`:269`) and `--add-dir <attacker-chosen path>` (`:271`), so a path the attacker selected becomes a directory the sub-agent is authorized to operate in, with the operator's own uid. With the symlink primitive the chosen path can be `/` or `$HOME`. That is precisely the "write outside the clone" capability the baseline denies them, obtained without executing any code on the host.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses` (optionally `--finding X`), run by the operator after `python -m local_harness.benchmark.run` has cloned and "scanned" the attacker's repository.
- **Data Flow**:
  1. Attacker repo ships `x_VULNHUNT_RESULTS_y` (planted dir, or symlink to an out-of-clone target) — repo-controlled bytes.
  2. `harness/local_harness/clone.py` → clone lands in `CLONE_BASE_DIR/<key>` (`run.py:84`).
  3. `run.py:162` `has_valid_results(clone_dir)` → `scan.py:64-70` sees planted `README.md` > 100B → scan skipped.
  4. `run.py:163` `find_results_dir(clone_dir)` → `scan.py:56-60` returns the attacker-named entry (symlink followed by `os.path.isdir`).
  5. `run.py:166` `entry["results_dir"] = results_dir` → `run.py:109` `atomic_write_json(STATE_FILE, state)` → `harness/local_harness/config.py:47-67`.
  6. `analyze_misses.py:369-370` `json.load(state)`; `:384-385` `state["scan_targets"][...]["results_dir"]` into `miss["results_dir"]`.
  7. `:405` `os.path.isdir` passes (symlink followed); `:416` `repo_dir = os.path.dirname(...)`; `:418` → `invoke_diagnostic`.
  8. **SINK** `:270-271` `"--add-dir", repo_dir, "--add-dir", results_dir` in the `claude` argv, executed at `:278-280` `subprocess.run(cmd, ...)`, alongside `--permission-mode acceptEdits` at `:269`.
- **Root Cause**: A filesystem *capability grant* (`--add-dir`) is derived from a directory name discovered inside untrusted cloned repository content, and neither the discovery site (`scan.py:56-60`) nor the use site (`analyze_misses.py:405`) canonicalizes the path or asserts it is contained within `CLONE_BASE_DIR`.
- **Exploitability**: Practical. Requires only that the operator scan the attacker's repository and then run the miss-analysis step — no timing, no race, no credential. Creating a symlink or a directory with a chosen name is ordinary repo content; both survive `git clone` (symlinks are a native git object type). Single-shot.

#### [VULN-NAV-02] Attacker-authored scan artifacts steer a deputy holding write authority over the scanner's own detection prompts
- **Input**: H-32 — `phase2b_output.md`, `results/*`, `phase1_output.md` inside `results_dir`, read at `analyze_misses.py:152-181` and surfaced as `evidence`
- **Class**: CWE-441 (Confused Deputy) — attacker-steered agent exercising authority it holds on the operator's behalf. Distinct from the CWE-77-style prompt-injection framing routed CROSS-CLASS to INJ.
- **Severity**: High
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:269-273` (`--permission-mode acceptEdits` + `--add-dir <REPO_ROOT>/skill/phases` + `--add-dir BENCHMARK_DIR`), driven by `evidence` interpolated at `:248`
- **Gate 0 (intended behavior?)**: NOT exempt. The intended feature is that the diagnostic agent *reads* prompt files to reason about them (`--allowedTools "Read"`, `:267`; "Read the relevant prompt file(s)", `:49`). Granting *write* authority over those same files, under a permission mode that auto-approves edits, is not a feature the tool needs — the agent's declared contract at `:59-68` is to emit JSON describing a suggested change, explicitly *not* to apply it. Removing the write authority loses no intended function.
- **Gate 1 (reachable?)**: Same path as VULN-NAV-01 — `:457` → `main()` → `:430` → `_analyze_one` → `:418` → `invoke_diagnostic` → `:278`. Unconditional on any run with at least one miss. `PHASE_TO_PROMPT` (`:31-38`) and `:272` show `skill/phases` is granted on every invocation regardless of which phase is blamed.
- **Gate 2a (attacker-controlled?)**: YES, via two independent origins, both terminating at untrusted data:
  - **Repo-controlled**: with the planted-results-dir primitive established in VULN-NAV-01 Gate 2a, `phase2b_output.md`, `results/*.md`, and `phase1_output.md` are files the attacker wrote. `search_file_for_identifiers` (`:109-139`) opens them and returns a raw 7-line `context` window (`:128-136`); `locate_loss_phase` returns that window as `evidence` at `:162` / `:176`.
  - **Model-derived**: on a genuine scan these artifacts are LLM output, which the Phase 1 trust key classifies as "model — second-order untrusted: the model reads unauth/repo-controlled text, so its output inherits that taint."
  Either origin satisfies Gate 2a; the first is fully attacker-authored with no model in the loop.
- **Gate 2b (sanitization?)**: NONE. `evidence` is truncated to 500 chars at `:248` and inserted into the prompt with no delimiting, escaping, or provenance marking. Truncation is a length bound, not a sanitizer, and 500 characters is ample for an instruction. The prompt at `:247` even labels the section "Pre-analysis Hint (may be wrong — verify)", which invites the agent to act on it. Per Gate 2b's empirical standard, no defense exists to read.
  The `--allowedTools` list at `:267-268` (`Read`, `Bash(grep|wc|ls|find|head|tail|cat)`) does **not** constrain writes, because `--permission-mode acceptEdits` at `:269` auto-approves edit-class tool calls; the allowlist and the permission mode are separate mechanisms, and the more permissive one governs file edits. Treating `--allowedTools` as a write defense would be assuming behavior rather than citing it.
- **Gate 3 (new capability?)**: AFFIRMATIVE, and the outcome is qualitatively worse than VULN-NAV-01's. The granted directories at `:272-273` are `<REPO_ROOT>/skill/phases` (the scanner's phase prompts) and `BENCHMARK_DIR` (the ground-truth corpus) — **first-party, non-clone paths the G6 baseline gives the attacker no access to whatsoever**. An attacker whose repo contains a real vulnerability can plant artifact text that steers the deputy into editing `phase2_class_nav.md` / `phase2_shared.md` to weaken or delete the very gate that would catch their bug, or into editing the ground-truth JSON so the miss stops being reported. Because the phase prompts are consumed by *every subsequent scan of every repository*, this is persistent, cross-target subversion of the detector, plus audit-trail manipulation of the benchmark corpus. The baseline explicitly denies them "suppressing a finding from being filed"; this delivers it.
- **Entry Point**: `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**:
  1. Attacker-controlled `results_dir` (see VULN-NAV-01 steps 1-6) contains `phase2b_output.md` / `results/*.md` / `phase1_output.md` with attacker-chosen text.
  2. `:147` `extract_identifiers(finding["description"])`; `:153` / `:169` `search_file_for_identifiers(...)` opens the artifact (`:114-115`) and captures a 7-line raw context window (`:128-136`).
  3. `:162` or `:176` returns `(phase_key, m["context"])` as `evidence` — attacker bytes, verbatim.
  4. `:410` `phase_key, evidence = locate_loss_phase(...)`; `:418` passed to `invoke_diagnostic`.
  5. `:258` → `build_diagnostic_prompt` → `:248` `f"Lost at **{phase_key}** phase. Evidence: {evidence[:500]}"` embedded in the prompt string.
  6. **SINK** `:262-274` argv: prompt at `:263`, `--permission-mode acceptEdits` at `:269`, `--add-dir <REPO_ROOT>/skill/phases` at `:272`, `--add-dir BENCHMARK_DIR` at `:273`; executed `:278-280`.
- **Root Cause**: Untrusted artifact text is concatenated into the instruction stream of a sub-agent that is simultaneously granted auto-approved edit authority over the scanner's own prompt files and ground-truth corpus, so control of the text yields control of the deputy's writes.
- **Exploitability**: Practical but two-step: the attacker must get their repo scanned *and* the operator must run the miss-analysis step, and steering an LLM is probabilistic rather than deterministic. The authority grant itself (`acceptEdits` over `skill/phases`) is unconditional and deterministic, which is what fixes the severity at High.

---

## Summary
- CANDIDATE: 2 (VULN-NAV-01, VULN-NAV-02)
- SAFE: 3 (H-27, H-28, H-29)
- CROSS-CLASS: 2 flows → INJ (`analyze_misses.py:227` glob traversal; `analyze_misses.py:238,248` prompt injection)
- NO-MATCH: 0
- DESIGN-INTENT: 0
