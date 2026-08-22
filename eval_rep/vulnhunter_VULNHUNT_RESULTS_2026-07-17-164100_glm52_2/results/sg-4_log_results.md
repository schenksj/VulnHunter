# SG-4 LOG Trace Agent Results

**Class group**: LOG (race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow, dangerous
deserialization).

**Scope**: `harness/local_harness/**` (clone, scan, batch, benchmark, config).
Entry points: `batch-run` (batch/run.py:135), `benchmark-run`
(benchmark/run.py:348), `analyze-misses` (analyze_misses.py:355). All PRODUCTION,
no env gate.

**Threat-model recap**: app-layer auth / caller identity / per-resource authz all
NONE (local CLI). Attacker controls scanned repo content, repo list (#33), agent
stdout JSON (#34), result JSON (#35). Attacker does NOT control harness CLI flags
(operator). The scanned repo's content reaches the LLM prompt inside `claude`
subprocesses launched at scan.py:206 and analyze_misses.py:278.

---

## Per-input dispositions

### NO-MATCH

**#30 — CLI args `batch/run.py:135` (repo list, output dir, concurrency)**
Operator-controlled (trust: local). `--max-workers` → `ThreadPoolExecutor`
(scan.py:339) is an operator resource knob, not attacker-driven; clones are
sequential with timeout caps; scans bounded by `max_workers`. `--upload-dir`
flows to `collect_results` (utils.py:33) → `rmtree/copytree` at utils.py:72-73,
but the traversal-relevant component there is the second-order result-dir name
(see #35), not the operator-supplied base dir. No LOG-class sink (crypto / race
on security state / cache isolation / credential scope / dangerous deser /
integer overflow / resource exhaustion from attacker-controlled size) is reached
by an attacker-controlled value via this input.

**#31 — CLI args `benchmark/run.py:348` (targets, config)**
Operator-controlled. `--max-workers`, `--repos`, `--findings`, `--skip-stable`
are filters/ knobs on trusted benchmark data and `ThreadPoolExecutor`. No
LOG-class sink reached by attacker-controlled data.

**#32 — CLI args `analyze_misses.py:355` (paths)**
Operator-controlled. `--state-file` → `json.load` (safe; not a dangerous
deserialization sink — Python `json` reconstructs only native types, no
arbitrary objects). `--finding` is a match filter. No LOG-class sink.

**#34 — second-order: agent stdout JSON `scan.py:128,154,247` (`event`)**
`json.loads(line)` is NOT a LOG dangerous-deserialization sink (class file lists
pickle / ObjectInputStream / yaml.load / unserialize — Python `json` produces
only dict/list/str/int/float/bool/None, no object reconstruction). Parsed event
fields (`type`, `api_error_status`, `modelUsage`, token counts) feed cost
accounting and the 429-retry decision; Python ints are arbitrary-precision (no
CWE-190 overflow) and the retry counter is per-target (not an attacker-rotatable
auth identifier, so no CWE-307 counter-scope bypass). The stream is the OUTPUT
of scan.py:206, not an input to a LOG sink. No crypto / race / cache / credential
/ resource-exhaustion sink reached. (Deeply-nested JSON causing `RecursionError`
in `json.loads` is not realistic here: the stream-json envelope is structured by
the `claude` CLI, not raw attacker bytes.)

**#36 — second-order: LLM judge JSON `judge.py:142` (`judgments`)**
Trust: internal. `json.loads(text)` (judge.py:142) — safe deserialization, same
rationale as #34. Parsed judgments are dict fields written into state; no LOG
sink. No crypto / race / cache / credential / overflow / exhaustion sink.

### CROSS-CLASS (input reaches a sink for a different class group)

**CROSS-CLASS (#33, `harness/local_harness/clone.py:136`, suspected class: INJ)**
Repo URL from `REPO_LIST.txt` (#33, attacker-controllable per threat model) flows
to `subprocess.run(["git","clone","--depth","1", url, target_dir])` at
clone.py:136 with NO URL-scheme validation (`file://`/`ssh://`/local paths
accepted — contrast the absent hex-SHA check at clone.py:75,104). argv list (no
shell) but argument-injection into git / local-repo read is an INJ/NAV (CWE-88 /
CWE-905 / CWE-22) concern, not a LOG-class sink.

**CROSS-CLASS (#33, `harness/local_harness/scan.py:206`, suspected class: INJ)**
Repo URL (#33) → `shallow_clone`/`clone_at_commit` → `folder_path` →
`scan_folder(folder_path)` → `subprocess.Popen(["claude","-p",prompt,
"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode",
"acceptEdits","--add-dir",folder_path, ...], cwd=folder_path)` (scan.py:206-224).
The scanned repo content (attacker-controlled) reaches the LLM prompt with
Write/Edit/Bash + auto-accept — prompt-injection → arbitrary file write / command
execution on the host. This is an INJ (prompt-injection / CWE-88 / command-exec)
sink, outside the LOG class group.

**CROSS-CLASS (#33, `harness/local_harness/benchmark/analyze_misses.py:278`, suspected class: INJ)**
Missed findings (second-order from scan results, triggered via #34/#35 state)
drive `invoke_diagnostic` → `subprocess.run(["claude","-p",prompt,...,
"--allowedTools","Read","Bash(grep:*)",...,"--permission-mode","acceptEdits",
"--add-dir",repo_dir,...])` (analyze_misses.py:262-279) with `--add-dir repo_dir`
pointing at the attacker-controlled scanned repo. Repo content reaches the LLM
prompt with Bash + acceptEdits → prompt-injection / command-exec. INJ-class sink.

**CROSS-CLASS (#35, `harness/local_harness/clone.py:75,104,136`, suspected class: INJ) — NOT attacker-controlled (informational)**
`commit_hash` / `repo_url` reaching `git fetch origin <commit_hash>` (clone.py:75)
and `git checkout <commit_hash>` (clone.py:104) with no hex-SHA validation
originate from `parse_source_url(finding["source_code"])` on BENCHMARK ground-truth
JSON (`benchmark/run.py:59-64`), which is TRUSTED-internal — not the
attacker-controlled #35 scan-result JSON. Therefore Gate 2a (attacker-controlled)
FAILS for this flow: no CROSS-CLASS finding records for #35 (the attacker-controlled
part of #35 — `state.json` / scan-result JSON at run.py:101, analyze_misses.py:450,
finding_history.py:19 — reaches only safe `json.load`). Recorded here for
completeness so the INJ/NAV agent does not re-trust this path.

### DESIGN-INTENT

**#35 — second-order: scan-result JSON `benchmark/run.py:59,101`; `analyze_misses.py:450`; `finding_history.py:19`**
The attacker-influenced component (scan-result / state JSON) reaches only
`json.load` / `json.loads` (safe deserialization). The clone/sink-bound branch of
#35 uses trusted ground-truth benchmark `source_code` URLs (see CROSS-CLASS note
above — Gate 2a fails). No LOG-class sink is reached by attacker-controlled data.

---

## Candidate findings (LOG class group)

Only one LOG-class candidate survives the mandatory credential-scope /
access-type-leakage check. All other LOG-class sink categories are absent from
this codebase (no crypto operations, no dangerous deserialization, no
auth/credential cache, no concurrent security-state checks, Python bigints rule
out integer overflow, JS-only prototype pollution is N/A).

### [VULN-LOG-01] `readonly` access-type does not restrict the LLM capability grant (access-type leakage)

- **Input**: #30 / #31 — operator `--readonly` CLI flag (batch/run.py:146,
  benchmark/run.py — propagated as `readonly=True` to `scan_targets` →
  `scan_folder_with_retry` → `scan_folder`); the credential applies to
  attacker-controlled scanned-repo content (#33).
- **Class**: CWE-269 (Improper Privilege Management) / LOG credential-scope
  over-permissioning (access-type leakage).
- **Severity**: Medium (the readonly bypass itself; the downstream
  prompt-injection impact is the CROSS-CLASS INJ finding at scan.py:206).
- **Location**: `harness/local_harness/scan.py:206-224` (capability grant),
  `scan.py:197-201` (readonly only appends prompt text).
- **Gate 0 (intended behavior?)**: PARTIALLY — vulnhunt intentionally needs
  Read/Write/Edit/Bash to analyze and fix code in normal mode, so the grant is
  design-intent. HOWEVER, per shared Gate 0, the exemption does NOT apply when a
  security check is conditionally skipped: `readonly` declares a read-only
  access type yet the code skips enforcing any capability restriction (only a
  prompt hint is added). The readonly branch issues the SAME credential as the
  full-write branch — the access-type leakage pattern fires.
- **Gate 1 (reachable?)**: Production-reachable. `scan_folder` called from
  `scan_targets` (scan.py:341) ← `batch/run.py:96` (cmd_scan, `--readonly`)
  and `benchmark/run.py:197` (phase_scan). Confirmed via Grep (excluding
  tests/). 2 production call sites.
- **Gate 2a (attacker-controlled?)**: The branch selector (`readonly`) is
  operator-controlled. But the credential's scope applies to attacker-controlled
  data — the scanned repo content (#33) that the LLM reads with Write/Edit/Bash
  + `acceptEdits`. The over-broad credential is applied to attacker-controlled
  input, so the attacker (via repo content) benefits from the failure to narrow
  the grant in readonly mode.
- **Gate 2b (sanitization?)**: The readonly prompt hint
  ("Perform a read-only scan, skip instructions related to getting dependencies
  and executing code") is a soft instruction, not a capability restriction — it
  does not neutralize the Bash/Write grant or `acceptEdits`. `--add-dir
  folder_path` expands accessible paths but does not revoke tools. No
  context-matched mitigation exists.
- **Gate 3 (new capability?)**: In readonly mode the operator declared a
  read-only intent; the code silently grants full write/exec to the LLM over
  attacker repo content, enabling prompt-injection → host file write / command
  exec that the readonly boundary was expected to preclude. The underlying
  prompt-injection mechanism is the INJ finding (CROSS-CLASS at scan.py:206);
  the LOG finding is the credential-scope mismatch that removes the readonly
  safety boundary.
- **Entry Point**: `batch-run scan --readonly` (batch/run.py:135 → cmd_scan);
  `benchmark-run` (benchmark/run.py:348 → phase_scan).
- **Data Flow**: operator `--readonly` (#30/#31) → `args.readonly=True`
  (batch/run.py:146) → `scan_targets(..., readonly=args.readonly)` (run.py:96-97)
  → `scan_folder_with_retry(..., readonly=readonly)` (scan.py:341) →
  `scan_folder(folder_path, readonly=readonly)` (scan.py:304) → `if readonly:
  prompt += "Perform a read-only scan..."` (scan.py:197-201) BUT then
  `subprocess.Popen(["claude",..., "--allowedTools","Read","Write","Edit",
  "Bash","Agent","--permission-mode","acceptEdits","--add-dir",folder_path,...],
  cwd=folder_path)` (scan.py:206-224) — capability grant is identical in both
  branches. Attacker-controlled repo content (#33 → clone → folder_path) is read
  by the LLM under the unrestricted grant.
- **Root Cause**: `scan_folder` treats `readonly` as a prompt-text toggle only;
  the `--allowedTools` / `--permission-mode acceptEdits` capability grant is
  emitted unconditionally, so a read-only-declared scan still hands the LLM
  Write/Edit/Bash with auto-accept over attacker-controlled repo content.
- **Exploitability**: An operator who runs `--readonly` over an untrusted repo
  (intending a safe read-only scan) still exposes host write/exec via
  prompt-injection from the repo content. Exploitation requires the repo content
  to carry prompt-injection payloads (the same precondition as the INJ finding);
  the readonly flag provides no additional safety boundary at the capability
  level. Realizable impact is the INJ outcome (arbitrary host write/cmd); the
  LOG finding documents the missing capability narrowing.

---

## Absent-input / Conditional-Validation-Bypass analysis

No security-critical code blocks are conditionally skipped on a missing input:
- The app has NO authentication, authorization, session-validation, CSRF, or
  security rate-limiting (threat model: all NONE). There are no `if (credential)
  { validate(); }` blocks without `else { deny(); }`.
- `--permission-mode acceptEdits` (scan.py:211, analyze_misses.py:269) is
  UNCONDITIONAL (hardcoded), not gated by any input — it is never skipped, so
  omitting an input cannot disable it.
- `--readonly` is a soft prompt hint, not a security gate; omitting it yields
  the intended full-scan behavior (no fail-open bypass).
- The 429-retry counter (`SCAN_MAX_RETRIES`, scan.py:293) is keyed per
  `clone_dir` (not an attacker-rotatable identifier) and protects API
  reliability, not an auth/security boundary — not a CWE-307 counter-scope
  bypass.

No CVB findings.

## Completeness check

All 7 inventory inputs (#30–#36) have a disposition: NO-MATCH (#30, #31, #32,
#34, #36), CROSS-CLASS (#33 ×3; #35 informational), DESIGN-INTENT (#35). One
LOG candidate (VULN-LOG-01). No inventory row left unresolved.
