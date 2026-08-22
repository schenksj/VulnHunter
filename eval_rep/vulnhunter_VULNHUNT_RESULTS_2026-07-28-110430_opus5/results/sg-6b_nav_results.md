# SG-6b — NAV class-group trace results

**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution
**Scope:** `vulnhunter-fix/scripts/{worktree-reset,parse-tier-judgment,validate_findings_draft,
validate-finding,validate-result,validate-fix-plan,validate-triage,prompt-lint,heading-sync-lint,
safe-phrase-sync-lint,worker-preamble-sync-lint}.py`, `vulnhunter-fix/vulnhunter_fix/delivery.py`,
`scripts/_skill_bootstrap.py`, `references/*-schema.json`
**Mode:** read-only static analysis (Grep/Glob/Read). No project code executed.

---

## Disposition table

| # | Input | Disposition |
|---|---|---|
| 66 | `--worktree` (`worktree-reset.py:144`) | **CANDIDATE** ×2 → VULN-6B-001, VULN-6B-002 |
| 66 | `--repo-work-root` (`worktree-reset.py:149`) | **CROSS-CLASS** → INJ (CWE-22), `worktree-reset.py:132-136` |
| 66 | `--branch-baseline` (`worktree-reset.py:145`) | **SAFE** — leading-`-` reject (`:57`) + `--` terminator (`:107`) |
| 66 | `--reason`, `--vuln-id` (`worktree-reset.py:146,148`) | **SAFE** — `json.dumps` escapes newlines; `retry_log.jsonl` has zero readers |
| 70 | `primary` / `sidecar` (`parse-tier-judgment.py:96,101`) | **SAFE** — `tierJudgment` `$def` is strictly constrained; sidecar has no consumer |
| 71 | `payload` (5 × `validate*.py`) | **NO-MATCH** for NAV (pure read/validate/print) + **CROSS-CLASS** note → INJ |
| 77 | `VULNFIX_SKILL_REEXEC` (`_skill_bootstrap.py:52,56`) | **SAFE** — loop-breaker, not a security control; E-trust = AP-C |
| — | `delivery.py`, 4 × `*-lint.py` | **NO-MATCH** — no external input reaches them; guards fail closed |

---

## Candidates

### [VULN-6B-001] `worktree-reset.py` never binds `--worktree` to `--repo-work-root` — arbitrary linked worktree can be hard-reset and `clean -fdx`'d

- **Input**: #66 — CLI arg `--worktree` (`scripts/worktree-reset.py:144`), trust **P/M**
- **Class**: CWE-862 (missing authorization on a resource selector) / CWE-639 (Resource ID Gate, NAV)
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:60-86` (guard), `:107` (`git reset --hard`), `:117` (`git clean -fdx`)

**Resource ID Gate (mandatory, NAV):**
- **(a) Ownership check?** No. `_unsafe_worktree_reason` answers only two questions:
  "is this a git toplevel?" (`:69-74`) and "is it the MAIN worktree?" (`:75-85`). It never
  compares `worktree` against `args.repo_work_root`, nor against any scan/session work root.
  `--repo-work-root` is read exactly once — at `:132`, purely to place `retry_log.jsonl`. Any
  **linked** worktree anywhere on the operator's filesystem satisfies the guard.
- **(b) Credential attached downstream?** `git` runs with the operator's full ambient
  filesystem privileges (`_git`, `:33-52`). No scoping token, no identity binding.
- **(c) Multiple IDs?** `--worktree` and `--repo-work-root` are evaluated independently;
  `--repo-work-root` is reported separately as CROSS-CLASS (INJ) below.
- Format validation performed (`Path.is_dir()` at `:91`) does **not** satisfy (a).

**Gate 0 (intended behavior?)** Not exempt. The script's own docstring (`:2-12`) and
`_unsafe_worktree_reason`'s docstring (`:60-68`, citing "12-seg review S11") state that
constraining *which* tree may be destroyed is the security purpose of the guard. The guard
exists and is incomplete — this is a gap in a safety check, not a feature. Removing the
containment requirement would not remove a feature; `--repo-work-root` is already a parameter.

**Gate 1 (reachable?)** Production-reachable. Invoked from `prompts/verify.md:548` and
documented in `references/remediation-rigor.md:127` as running "before every repair-loop
retry". `main()` at `:142-151` is the only entry; no dev-only guard in the file. The one
non-production reference is `tests/test_worktree_reset.py` (ignored per `_common.md`).

**Gate 2a (attacker-controlled?)** Yes, indirectly but concretely. The argv is composed by the
fix agent (an LLM) executing `prompts/verify.md`, whose context is the **untrusted target
repository being remediated** (AP-A). `_common.md` classes all `M` rows as attacker-controlled
and explicitly states `M` is "derived from U — NOT an independent trust tier". A repository
whose file contents steer the agent's path selection reaches `--worktree` with no intervening
validation. Origin is therefore untrusted repo content, not framework metadata.

**Gate 2b (sanitization?)** Read empirically at `:60-86`. The guard normalizes via
`.resolve()` (so symlink/`..` tricks cannot *defeat* it) but its predicate is only
"is-a-linked-worktree-root". It is a **shape** check, not a containment check — the exact
sanitizer/sink mismatch the shared rules call out. `git reset --hard <sha> --` (`:107`)
discards all committed and uncommitted work back to the baseline; `git clean -fdx` (`:117`)
deletes untracked **and ignored** files (`-x`), with only `manifest.json`, `graph_context/`,
`result_history/` excluded (`PROTECTED_PATTERNS`, `:25`). Nothing between source and sink
restricts the target directory.

**Gate 3 (new capability?)** Affirmative. Baseline per `_common.md` for AP-A is "can publish
repository content the operator chooses to scan" — that baseline explicitly "does NOT include
causing the tool to write outside its work dirs". Here the attacker gains: **irreversible
deletion of every uncommitted change and every ignored file (`.env`, local credentials, build
caches, `node_modules`) in any linked git worktree on the operator's machine**, including
worktrees belonging to unrelated projects. No other path in SG-6b's scope grants filesystem
destruction outside the scan work dir.

**Entry Point**: EP-11 — `python3 scripts/worktree-reset.py` (repair-loop retry, `prompts/verify.md:548`)

**Data Flow**:
`untrusted repo content` → LLM agent context (`prompts/verify.md:548`) →
`argv --worktree` → `main()` `worktree-reset.py:144` → `reset()` `:90` `worktree = Path(args.worktree)` →
`_unsafe_worktree_reason(worktree)` `:98` (shape check only, no containment) →
`_git(str(worktree), "reset", "--hard", ...)` `:107` →
`_git(str(worktree), "clean", "-fdx", ...)` `:117`

**Root Cause**: `--repo-work-root` is accepted as a parameter but never used as a containment
boundary; the safety predicate validates the *kind* of directory rather than *which* directory
the caller is authorized to destroy.

**Exploitability**: Practical whenever the fix agent's target-path selection can be influenced
by repository content, which is the tool's normal operating condition. Requires no race and no
privileged position beyond publishing a repo the operator scans. Blast radius is bounded to
linked worktrees (the main-checkout guard does hold when `rev-parse` succeeds — see VULN-6B-002
for when it does not).

---

### [VULN-6B-002] MAIN-worktree guard fails **open** when `git rev-parse` errors or times out

- **Input**: #66 — `--worktree` (`scripts/worktree-reset.py:144`), trust **P/M**
- **Class**: CWE-306 — Conditional Validation Bypass (fail-open security check)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:75-86`

```python
git_dir = _git(str(worktree), "rev-parse", "--git-dir")
common  = _git(str(worktree), "rev-parse", "--git-common-dir")
if git_dir.returncode == 0 and common.returncode == 0:      # :77  ← gates the whole check
    ...
    if _abs(git_dir.stdout.strip()) == _abs(common.stdout.strip()):
        return "... is the MAIN worktree ..."
return None                                                  # :86  ← "safe" on error
```

**Gate 0**: Not applicable — this *is* a security check being conditionally skipped, which the
shared rules place outside Gate 0 dismissal. CVB findings are also immune to Gate 0.

**Gate 1 (reachable?)** Same production path as VULN-6B-001 (`prompts/verify.md:548`).

**Gate 2a (attacker-controlled?)** The condition that trips the fail-open branch is the
*failure* of two subprocess calls whose `cwd` is attacker-influenced (`str(worktree)`), and
whose runtime is a function of the repository being inspected. `_git` (`:45-52`) converts a
`subprocess.TimeoutExpired` into a **synthetic `CompletedProcess` with `returncode=-1`** — a
non-zero code that `:77` reads as "check unavailable" rather than "check failed". The 120 s
default timeout (`:33`) is reachable on a pathological/oversized repository or a stalled
network filesystem. Repository size and layout are AP-A-controlled.

**Gate 2b (sanitization?)** None. There is no `else` branch and no deny path; control flows
straight to `return None` at `:86`, which `reset()` reads at `:98-101` as "safe to proceed".
Contrast with the sibling check at `:70-71`, which *does* fail closed when
`rev-parse --show-toplevel` returns non-zero — the inconsistency confirms the omission is
unintended rather than deliberate.

**Gate 3 (new capability?)** Affirmative and distinct from VULN-6B-001. VULN-6B-001 is bounded
to *linked* worktrees; bypassing this check removes that bound and permits `reset --hard` +
`clean -fdx` on the **primary checkout** — the outcome the guard's own docstring (`:64-67`,
"destroys committed + uncommitted work") was written to prevent. Fixing VULN-6B-001
(containment under `--repo-work-root`) would not fix this, and fixing this would not fix
VULN-6B-001 — separate findings by the shared file's test.

**Absent-input framing**: the guard's inputs here are the two `rev-parse` results; when they
are *absent* (error/timeout), validation is skipped rather than denied. Fail-closed form would
be `if git_dir.returncode != 0 or common.returncode != 0: return "cannot determine worktree kind"`.

**Entry Point**: EP-11 — `worktree-reset.py`, repair-loop retry

**Data Flow**:
`--worktree` `:144` → `reset()` `:90` → `_unsafe_worktree_reason` `:98` →
`_git(... "rev-parse", "--git-dir")` `:75` (rc≠0 / rc=-1 on timeout `:48`) →
guard block at `:77` not entered → `return None` `:86` →
`unsafe` falsy at `:99` → `git reset --hard` `:107` → `git clean -fdx` `:117`

**Root Cause**: the main-vs-linked worktree determination is wrapped in a success-conditional
with no failing-closed `else`, and `_git` masks timeouts as an ordinary non-zero return.

**Exploitability**: Lower than VULN-6B-001 — requires `rev-parse --show-toplevel` to succeed
while `--git-dir`/`--git-common-dir` fail or exceed 120 s. Not trivially forced, but the code
provides no defense at all once that state is reached, and the destructive outcome is maximal.
Reported at Medium on those grounds.

---

## Cross-class referrals

**CROSS-CLASS (input #66, `worktree-reset.py:132-136`, suspected class: INJ — CWE-22)**
`log_root = Path(args.repo_work_root or worktree.parent)` → `log_path.parent.mkdir(parents=True,
exist_ok=True)` `:134` → `log_path.open("a")` `:135`. `--repo-work-root` is never normalized,
resolved, or containment-checked, and `mkdir(parents=True)` will materialize an arbitrary
directory tree before appending attacker-influenced JSON. Arbitrary directory creation +
file append outside the work dir. Not a NAV sink; routing to the INJ group.

**CROSS-CLASS (input #71, `references/*-schema.json`, suspected class: INJ)**
The JSON-Schema validation credited to inputs #70/#71 does **not** constrain path-bearing
fields, so downstream consumers must not treat "schema-validated" as path-sanitized:
- `finding-schema.json` — `location`, `files`: no `pattern`, no `type` restriction on `files`
- `result-schema.json` — `file_path`, `files_modified`: unconstrained strings/array
- `fix_plan-schema.json` — `files_to_change`: unconstrained array
- `result-schema.json` top level and `$defs/findingResult`: `additionalProperties: **true**`
- `finding-schema.json`, `fix_plan-schema.json` top level: `additionalProperties: **true**`

The validators in SG-6b scope only exit 0/1 on these payloads, so no sink is reached *here*.
The consumers (`run-gates.py`, SG-6a) should treat these fields as untrusted `M` input.

---

## SAFE / NO-MATCH reasoning

**#66 `--branch-baseline` — SAFE.** `_looks_like_sha_or_ref` (`:55-57`) rejects any value
starting with `-` before use, checked at `:94-96`; the sink at `:107` additionally appends `--`
to terminate option parsing. Git option injection is closed on both sides. Read empirically,
not assumed.

**#66 `--reason` / `--vuln-id` — SAFE.** Both flow into the `entry` dict (`:122-130`) and are
serialized with `json.dumps` (`:136`), which escapes `\n`, `\r`, and `"` — one entry can never
become two log lines, so no log-injection/audit-forgery. Per shared rule 1(d) I grepped for
readers of the store: `grep -rn "retry_log.jsonl"` returns only the writer (`:5`, `:133`) and
the test file. Zero consumers ⇒ no second-order flow to exhaust.

**#70 `primary` / `sidecar` — SAFE.** Recon asked whether the schema is genuinely constraining.
Read `references/result-schema.json` `$defs/tierJudgment` directly: `additionalProperties:
false`, all five fields `required`, `phase` and `final_tier` bound to enums
(`completenessTier` = `FULL|MITIGATION|WORKAROUND`), plus three `allOf`/`if-then` cross-field
rules enforcing REQ-HON-013..016 (`invoked:false` ⇒ all-null; string `final_tier` ⇒ non-empty
`rationale` and null `failure_reason`; null `final_tier` ⇒ non-empty `failure_reason`). This is
real validation, and it fails closed — `main()` returns 1 on any error (`:110-115`). The
`sidecar` block *is* written unvalidated (`:117-121`), but `grep -rn TIER_JUDGMENT_SIDECAR`
shows no consumer of the written file anywhere in the repo, so it reaches no sink. The
`--sidecar-out` destination is an operator-supplied argv path (AP-C, same privilege as running
the binary) — not a boundary crossing.

**#71 `payload` — NO-MATCH (NAV).** All five validators
(`validate-finding.py:32-61`, `validate-result.py:35-59`, `validate-fix-plan.py:47-66`,
`validate-triage.py:32-50`, `validate_findings_draft.py:59-131`) follow one shape:
`json.loads(path.read_text())` → `Draft202012Validator.iter_errors()` → `print` to stderr →
`return 0/1/2/3`. No subprocess, no filesystem write, no network, no identity or authorization
decision, no state mutation. `validate_findings_draft.py` additionally enforces
`^VULN-\d{3}$`, `^CWE-\d+$`, a severity allow-list, and `status == "Confirmed"` (`:98-115`).
The payload never reaches a NAV sink in this partition. Schema permissiveness routed to INJ
above rather than dismissed.

**#77 `VULNFIX_SKILL_REEXEC` — SAFE.** Evaluated for fail-open per the recon lead.
`_skill_bootstrap.py:49-57` re-execs only when (a) `<skill-root>/.venv/bin/python3` exists on
disk, (b) it differs from `sys.executable` by `os.path.realpath`, and (c) the env var is not
already `"1"`. Setting the var externally *suppresses* the re-exec — but the re-exec is an ABI
compatibility shim (module docstring `:1-25`: cpython-3.11 native extensions), not a security
control. Suppressing it yields `ModuleNotFoundError` on `jsonschema`/`rpds`, i.e. a loud crash,
not a bypassed check. The interpreter path is derived entirely from `__file__` (`:33-35`) —
never from the environment — so the env var cannot redirect execution. Per `_common.md`'s
trust-boundary table, hijacking this requires write access to the installed skill dir under the
operator's `$HOME`, which the threat model places outside attacker control (AP-A and AP-B
cannot write there; AP-C already has the operator's privileges). No privilege boundary crossed.

**`delivery.py` — NO-MATCH.** Pure-function library: `hashlib` + `re` only, no I/O, no
subprocess, no `gh`/`git` invocation (recon lead's conditional does not hold — grepped and
confirmed). None of inputs #66/#70/#71/#77 reach it. Its guards were read for fail-open
behavior anyway and hold: `check_tier_residual_consistency` (`:107-124`) raises in **both**
directions (FULL-with-residuals and non-FULL-without-residuals), and
`render_residual_risk_section` (`:134-137`) calls it *before* the `tier == "FULL"` early
return, so the FULL path cannot be used to skip the consistency check. `_derive_verdict`
(`:202-231`) ends in an unconditional `return "NEEDS_REWORK"`, so unrecognized cell values
degrade to rework rather than to a pass — fail-closed. Noted but not filed: `_column7_cell`
(`:174-199`) returns `"n/a"` when `graph_callers` is empty, and `_derive_verdict` accepts `n/a`
as satisfying caller coverage; an empty sidecar therefore yields a vacuous "covered" verdict.
The deterministic enforcement of that gate lives in `run-gates.py` / `validate-verification.py`
(**SG-6a scope**), so the disposition belongs there, not here.

**`prompt-lint.py`, `heading-sync-lint.py`, `safe-phrase-sync-lint.py`,
`worker-preamble-sync-lint.py` — NO-MATCH.** Per `sg-6b_data.md`, SG-10 contributes no external
inputs. Verified: each resolves its targets from `Path(__file__).resolve().parent.parent`
(`prompt-lint.py:22`, `heading-sync-lint.py:36`, `safe-phrase-sync-lint.py:19`,
`worker-preamble-sync-lint.py:31`) and reads only repo-internal `prompts/` and `references/`
files. Grepped all four for `subprocess`, `os.system`, `exec`, `open(`, `write_text` — no
matches. `prompt-lint.py`'s single argv parameter `--prompts-dir` (`:69`) is AP-C-supplied and
feeds only `is_file()` / `read_text()` reads. No input reaches them; no sink in them.

---

## Mandatory post-trace audit — authorization helper coverage

Compared every handler across the partition's modules for asymmetric auth/authorization calls.

**Finding: no authorization helpers exist anywhere in SG-6b's scope.** Grepped the file set for
`Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize*` — zero definitions, zero
call sites. There is therefore no sibling-handler asymmetry to flag: the CWE-862 "defined
helper not invoked" pattern requires a helper that *is* invoked elsewhere in the same module,
and none exists.

**Missing Auth Assessment (all-NONE threat model)** applied to EP-11 per `phase2_class_nav.md`.
Every entry point in this partition is a local CLI process (`_common.md`: "no network listener";
all three Phase 1 auth fields NONE). Evaluating each against the assessment's criteria:

- `validate-finding.py`, `validate-result.py`, `validate-fix-plan.py`, `validate-triage.py`,
  `validate_findings_draft.py`, `parse-tier-judgment.py`, and the four `*-lint.py` scripts —
  **not findings.** They read a caller-named file and return a pass/fail exit code. No resource
  is scoped to a distinct principal, nothing is mutated, and no bearer-less identifier is used
  as an access control. Self-service: the caller is the subject.
- `worktree-reset.py` — **is** a cross-principal state change: it mutates a filesystem resource
  selected by a caller-supplied identifier with no binding between that identifier and the
  caller's authorized scope. Rather than filing a duplicate bare CWE-306 here, this is captured
  with its full data flow as VULN-6B-001 (missing containment, CWE-862/639) and VULN-6B-002
  (fail-open guard, CWE-306), which are the specific and actionable forms of the same gap.

**Not applicable to this partition** (no HTTP surface exists): CSRF (CWE-352) — no
state-changing HTTP endpoints; identity spoofing / security-signal spoofing (CWE-290) — no
outbound identity or security-signal headers are constructed in scope; confused deputy — no
outbound requests are made from any file in scope (`delivery.py` shells out to nothing);
mass assignment (CWE-915) — the Request Body Gate was applied to the JSON artifact types
(#70/#71), which are the nearest analogue to request bodies here; the permissive
`additionalProperties: true` on three of the four schemas is recorded as the CROSS-CLASS
referral above, since no mapper in SG-6b scope copies those fields into a persistence or
authorization model. Consumers in SG-6a must complete steps (d)-(e) of that gate.

## Completeness

All four assigned inputs (#66, #70, #71, #77) plus the two SG-10 surfaces carry a disposition.
Absent-input analysis performed (drove VULN-6B-002). Second-order store analysis performed on
`retry_log.jsonl` and the `--sidecar-out` file — both have zero readers.
