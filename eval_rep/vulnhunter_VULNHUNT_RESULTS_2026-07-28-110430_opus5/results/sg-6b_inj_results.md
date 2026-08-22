# SG-6b — INJ trace results

**Partition:** SG-6b (fix standalone validators, `worktree-reset.py`, delivery/lint utilities)
**Class group:** INJ (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
**Mode:** read-only static analysis. Repo root `/Users/schenksj/tmp/x/vulnhunter`, branch `main` @ `8c2e20a`.
All paths below are absolute or relative to `vulnhunter-fix/`.

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 66 | `worktree-reset.py` CLI args (`--worktree`, `--branch-baseline`, `--vuln-id`, `--reason`, `--repo-work-root`) | **CANDIDATE** ×2 (VULN-6B-001 `--worktree`, VULN-6B-002 `--repo-work-root`); `--branch-baseline` SAFE; `--reason`/`--vuln-id` SAFE |
| 70 | `parse-tier-judgment.py` `primary` / `sidecar` | `primary` **SAFE** (schema-constrained, no sink); `sidecar` **CANDIDATE** (VULN-6B-003, unvalidated → file write) |
| 71 | `validate_findings_draft.py` / `validate-{finding,result,fix-plan,triage}.py` `payload` | **NO-MATCH** (validate-and-exit; no INJ sink) — see note N-1 |
| 77 | `VULNFIX_SKILL_REEXEC` (`_skill_bootstrap.py:52,56`) | **SAFE** (see N-2) |
| — | SG-10 merged surfaces (`delivery.py`, 4 `*-lint.py`) | `delivery.py` **CANDIDATE** ×2 (VULN-6B-004, VULN-6B-005); lint scripts **NO-MATCH** (see N-3) |

---

## Candidates

### [VULN-6B-001] `worktree-reset.py` hard-reset + `git clean -fdx` is not bounded to `--repo-work-root`
- **Input**: #66 — `--worktree <path>`
- **Class**: CWE-73 (External Control of File Name or Path) → destructive filesystem operation; CWE-22-adjacent
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:98-120` (guard at `:60-86`, sinks at `:107` and `:117`)
- **Gate 0 (intended behavior?)**: NOT design-intent. The script ships a dedicated safety predicate `_unsafe_worktree_reason()` and accepts a `--repo-work-root` parameter — the designers intended the reset to be bounded. The guard only proves the target is *a* linked worktree root; it never checks containment under `--repo-work-root` (or under `.work/`). An incomplete security check is a vulnerability in the check, not a feature (phase2_shared Gate 0 carve-out).
- **Gate 1 (reachable?)**: Production. Invoked from the delivery flow per `prompts/verify.md:548` and `references/remediation-rigor.md:127` ("Before every repair-loop retry, `python3 scripts/worktree-reset.py` hard-resets the worktree"). Only other reference is `tests/test_worktree_reset.py` (ignored). `main()` → `reset()` is the sole path; no dev-only guard in the file.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly. The argv is composed by the Claude agent following `prompts/verify.md`, whose context is saturated with untrusted target-repo content (AP-A) and, upstream, GitHub issue bodies (AP-B). Per `_common.md` this is trust class **M** (model output derived from **U**) — explicitly listed under "Attacker controls". The value is never re-derived from a trusted server-side source; `Path(args.worktree)` at `:90` is the raw argv string.
- **Gate 2b (sanitization?)**: `_unsafe_worktree_reason()` (`:60-86`) is the only defense. Read in full:
  - `:69-71` `git rev-parse --show-toplevel` must succeed → target must be inside *some* git work tree (any repo on the filesystem qualifies).
  - `:72-74` toplevel must equal `worktree.resolve()` → target must be the *root* of that work tree.
  - `:75-85` `--git-dir` vs `--git-common-dir` must differ → target must be a *linked* worktree, not the main checkout.
  - **No path normalization against, or containment check under, `args.repo_work_root`.** `repo_work_root` is read only at `:132`, for the log path, *after* the destructive operations at `:107`/`:117`. Grep for `repo_work_root` in the file returns exactly two hits (`:132`, `:149`) — it is never used as a boundary.
  - **Secondary fail-open at `:77`:** the MAIN-worktree check is wrapped in `if git_dir.returncode == 0 and common.returncode == 0:`. If either `rev-parse` fails or times out, `_git()` (`:45-52`) returns `rc=-1`, the guard is skipped, and `_unsafe_worktree_reason` returns `None` (= safe). A `git rev-parse` failure therefore permits `git reset --hard` + `git clean -fdx` on the **main** checkout — precisely the case the guard's docstring says it exists to prevent. This is fail-open, not fail-closed.
- **Gate 3 (new capability?)**: Yes. Per `_common.md` the Gate 3 baseline for AP-A is "can publish repository content the operator chooses to scan" and explicitly does **not** include "causing the tool to write outside its work dirs". Concrete outcome: irrecoverable destruction of the operator's uncommitted and untracked work in *any* linked git worktree on the host — `git reset --hard` discards uncommitted tracked changes, `git clean -fdx` deletes all untracked and ignored files including `.env`, local credentials, build caches, and `node_modules`. The `PROTECTED_PATTERNS` exclusions (`:25`, `:116`) protect only VulnHunter's own artifacts, not the victim directory's. No other AP-A capability in this codebase deletes files outside `.work/`.
- **Entry Point**: EP-11 — `python3 scripts/worktree-reset.py --worktree <path> --branch-baseline <sha> ...`
- **Data Flow**: untrusted repo/issue content → LLM context (`prompts/verify.md:548`) → argv `--worktree` → `worktree-reset.py:90` `Path(args.worktree)` → `:98` `_unsafe_worktree_reason()` (no containment check, fail-open at `:77`) → `:107` `git reset --hard` → `:117` `git clean -fdx`
- **Root Cause**: The safety predicate validates the *shape* of the target (is it a linked worktree root?) but not its *location* (is it under the work root we own?), and it silently degrades to "safe" when its `rev-parse` probes fail.
- **Exploitability**: Requires steering the agent's argv via prompt injection in scanned repo content or an issue body — the documented AP-A/AP-B capability. The "must be a linked worktree" constraint narrows the target set but does not bound it; developers commonly keep linked worktrees for the very repos being scanned. Rated Medium rather than High because the constraint is real and impact is destruction, not disclosure or execution.

### [VULN-6B-002] `--repo-work-root` gives unbounded directory creation and JSON-line append
- **Input**: #66 — `--repo-work-root <path>` (with `--reason` / `--vuln-id` as the content channel)
- **Class**: CWE-73 (External Control of File Name or Path)
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:132-136`
- **Gate 0**: Not design-intent as an arbitrary-path primitive; the flag exists to relocate the log inside `.work/<repo>/`, per the module docstring at `:5`.
- **Gate 1**: Same production path as VULN-6B-001 (`prompts/verify.md:548`).
- **Gate 2a**: Yes — same M-trust argv channel as VULN-6B-001.
- **Gate 2b**: **None.** `log_root = Path(args.repo_work_root or worktree.parent)` (`:132`) is used verbatim; `:134` `log_path.parent.mkdir(parents=True, exist_ok=True)` creates the whole directory chain, `:135-136` appends. No normalization, no containment check, no `..` rejection. `--repo-work-root ../../../../Users/victim/somewhere` is accepted.
- **Gate 3**: Attacker gains (a) arbitrary recursive directory creation anywhere the process can write, and (b) append of one attacker-influenced JSON line (via `--reason` / `--vuln-id`, `:126-128`) to any file named `retry_log.jsonl` at an arbitrary path. Both fall outside the "write inside work dirs" baseline in `_common.md`. Bounded by the fixed filename `retry_log.jsonl` and by `json.dumps` (`:136`) escaping the payload, which is why this is Low rather than an arbitrary-file-write High.
- **Data Flow**: argv `--repo-work-root` → `:132` `Path(...)` → `:133` `/ "retry_log.jsonl"` → `:134` `mkdir(parents=True)` → `:135-136` append
- **Root Cause**: Log destination taken from argv with no containment check against the worktree or a known work root.
- **Exploitability**: Same prompt-injection prerequisite as VULN-6B-001. Note this sink runs *after* the reset succeeds, so it is reachable in the same invocation.

### [VULN-6B-003] `parse-tier-judgment.py` sidecar is written to disk with no schema validation
- **Input**: #70 — `sidecar` (the `<!-- TIER_JUDGMENT_SIDECAR: {...} -->` block)
- **Class**: CWE-20 (Improper Input Validation) → unvalidated model output persisted to a caller-named path
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/parse-tier-judgment.py:117-124` (parse at `:76-83`)
- **Gate 0**: The sidecar is an intentional extension channel, but the recon lead's premise ("schema-validated") does not hold for it — worth recording because the partition brief asks it to be verified.
- **Gate 1**: Production — referenced by `prompts/tier_judgment.md:49,68`.
- **Gate 2a**: Yes. `sidecar` is parsed straight out of raw LLM stdout (`:77-82`, `SIDECAR_RE` at `:37-40`) — trust class **M**, derived from untrusted diff/repo content.
- **Gate 2b**: **Asymmetric.** `primary` IS properly constrained: `_load_tier_judgment_validator()` (`:43-51`) resolves `#/$defs/tierJudgment` in `references/result-schema.json`, which I read — it sets `"additionalProperties": false`, `required` on all five fields, enums on `phase`/`final_tier`, `minLength: 1` on `rationale`, plus three `if/then` cross-field rules. That is genuine validation. The `sidecar` dict, however, passes through **zero** validation: it is `json.loads`-ed at `:80` and written at `:119-121` without ever touching the validator at `:109-115`.
- **Gate 3**: Attacker gains persistence of arbitrary attacker-authored JSON (unbounded keys, nesting, size) at the `--sidecar-out` path. Impact is capped because `json.dumps` (`:120`) guarantees well-formed JSON output and I found **no in-repo consumer** of the sidecar file — grep for `sidecar-out` across `prompts/`, `references/`, `scripts/` returns only the producer. Consequently there is no second-order sink to trace and no demonstrated downstream effect, which caps this at Low.
- **Data Flow**: LLM stdout → `:101` `sys.stdin.read()` → `:77-82` `SIDECAR_RE` + `json.loads` → `:119-121` `Path(args.sidecar_out).write_text(json.dumps(sidecar))`
- **Root Cause**: The validator is applied to `primary` only; the sidecar branch bypasses it entirely.
- **Exploitability**: Trivially reachable by any input that reaches the tier-judgment prompt, but with no known consumer the practical impact today is storage of junk. Flagged so the gap is closed before a consumer is added.

### [VULN-6B-004] `render_verification_row` interpolates unescaped cells into the Markdown verification table
- **Input**: SG-10 surface — `vuln_id`, `cells6`, `graph_callers` passed to `vulnhunter_fix.delivery.render_verification_table`
- **Class**: CWE-1236 / CWE-93-adjacent (structural delimiter injection into a validated tabular format)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:246` (row assembly), `:190-199` (`_column7_cell`), `:257-275` (table assembly)
- **Gate 0**: Not design-intent. The table is a *security gate artifact*: `prompts/verify.md:524` states `scripts/validate-verification.py` "refuses uncited cells (REQ-GRA-012) and refuses tables whose headers don't match verbatim". Corrupting the structure the gate parses is an attack on the gate, not a feature.
- **Gate 1**: Production. `render_verification_table` is invoked per `prompts/verify.md:524` ("Assembled via `vulnhunter_fix.delivery.render_verification_table`") and its output feeds column 8 per `prompts/sweep.md:35`. Non-test callers confirmed.
- **Gate 2a**: Yes. Every cell value originates in model output about the target repo — `stated_closed`, `test_real`, `fail_closed`, `residual_doc`, `sweep_ok` are model verdict strings, and `graph_callers`/`routed_callers` are symbol names harvested from the untrusted repo's own source (AP-A) via `graph.callers_of()`. Trust classes **M** and **U**.
- **Gate 2b**: **None.** `:246` is a bare join: `"| " + " | ".join([str(index), vuln_id, *data_cells, verdict]) + " |"`. No escaping of `|` (the column delimiter) and no stripping of `\n` (the row delimiter). `_column7_cell` at `:193`/`:199` likewise interpolates caller names directly into `f"({c})"`. `_derive_verdict` (`:202-231`) only *reads* the cells to compute a verdict — it performs no sanitization of what is then rendered.
- **Gate 3**: Concrete outcome — a single cell containing `\n` injects a complete additional table row, and a cell containing `|` shifts every subsequent column left, relocating the computed `Verdict` into a different column. Either lets a NEEDS_REWORK finding render as a passing row, or manufactures cited-looking rows for findings that were never verified, defeating the REQ-GRA-012 citation check in `validate-verification.py`. This is a capability AP-A does not otherwise have — the baseline is "publish repo content", not "forge the delivery gate's verification artifact". Note the verdict *string* is server-computed and not directly forgeable; the forgery is of the table structure the downstream gate parses.
- **Data Flow**: untrusted repo symbols / LLM verdicts → `render_verification_table` rows (`:259-274`) → `render_verification_row` (`:234-246`) → unescaped `" | ".join` at `:246` → PR body → `scripts/validate-verification.py` (Gate 6, SG-6a) → `gh` PR
- **Root Cause**: A structured format is assembled by naive string joining, with no escaping of the delimiters that define the structure.
- **Exploitability**: Requires the attacker to influence a cell value or an enumerated caller symbol name. Caller symbols come straight from the scanned repo, so a function named with an embedded `|` or newline-bearing identifier in a language permitting it — or, more simply, model-echoed attacker text in a verdict cell — reaches the sink. Gate 6 runs on the rendered output, so corruption precedes validation.

### [VULN-6B-005] `render_residual_risk_section` interpolates residual vectors into PR/issue Markdown unescaped
- **Input**: SG-10 surface — `residual_vectors`, `tier`, `issue_number` passed to `render_residual_risk_section` / `render_pr_body_with_residuals`
- **Class**: CWE-79 (third-party markup injection — see phase2_class_inj "Third-party markup injection")
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:139-148`, `:151-163`
- **Gate 0**: Rendering model-authored residual text into a PR body is the feature. But the module explicitly positions itself as a set of "honesty guards" over that text (`:1`, `:95-124`), so incomplete filtering of that channel is in scope rather than pure design-intent.
- **Gate 1**: Production — imported at `prompts/deliver.md:471-473`.
- **Gate 2a**: Yes. `residual_vectors` entries are model prose about the untrusted target repo (**M**, derived from **U**/AP-A).
- **Gate 2b**: Partial and scope-mismatched. `check_hand_wave` (`:95-105`) applies `_HAND_WAVE_RE` (`:40-42`), which matches only the twelve prose phrases in `HAND_WAVE_PATTERNS` (`:33-39`) — "future work", "tbd", "properly handled", etc. It is a *content-quality* filter, not a markup escaper: it neutralizes no Markdown metacharacter and no newline. `check_tier_residual_consistency` (`:107-124`) only compares tier against emptiness. Per the shared "Sanitizer-sink match check", a prose-phrase regex on a markup sink is a mismatch → CANDIDATE, not SAFE. `:139` `"\n".join(f"- {entry}" for entry in residual_vectors)` interpolates verbatim; `:141`/`:144-147` do the same for `issue_number` and `tier`.
- **Gate 3**: Attacker gains the ability to emit chosen Markdown — headings, links, and images — inside a PR/issue body published **under the operator's GitHub identity**. `_common.md`'s Gate 3 baseline explicitly excludes "emit content under the operator's GitHub identity". Practical outcomes: a `![](https://attacker/pixel)` image is fetched by GitHub's camo proxy and by every viewer, confirming the operator scanned the repo and when; injected `##` headings forge sections that the Gate 2 body-completeness check (`scripts/check-body-completeness.py`, SG-6a) keys on; injected links phish reviewers. **Not** stored XSS — GitHub sanitizes raw HTML in rendered Markdown — which is why this is Low, not Medium.
- **Data Flow**: untrusted repo content → LLM `residual_vectors` → `render_residual_risk_section:134-148` (hand-wave regex only) → `render_pr_body_with_residuals:158-163` → PR body → `gh pr create`
- **Root Cause**: The only filter on this channel targets prose quality, not markup structure; no Markdown escaping or newline normalization is applied before publication.
- **Exploitability**: Reachable whenever tier != FULL, which is the common case for a non-trivial fix. Requires the model to carry attacker-influenced text into a residual entry — the standard AP-A prompt-injection path.

---

## SAFE / NO-MATCH / CROSS-CLASS detail

**#66 `--branch-baseline` — SAFE (option injection).** `_looks_like_sha_or_ref` (`worktree-reset.py:55-57`) rejects any value starting with `-`, and the sink at `:107` appends `--` to terminate option parsing: `_git(str(worktree), "reset", "--hard", args.branch_baseline, "--")`. `_git` (`:33-52`) builds a list argv for `subprocess.run` with no `shell=True` and no shell metacharacter surface. `git` resolved via `shutil.which` (`:28-30`), not a relative name. The value can name an arbitrary revision, but selecting the reset target is the flag's entire purpose (Gate 0) and it cannot become a flag or a second command. No command injection, no argument injection.

**#66 `--reason` / `--vuln-id` — SAFE (log injection).** Both land in the `entry` dict at `:126-127` and are emitted via `json.dumps(entry)` at `:136`, which escapes `\n`, `\r`, and `"` — the JSONL record boundary cannot be forged, so no CWE-117 forged-entry primitive. I grepped for consumers of `retry_log.jsonl` across the repo: the only non-test hits are the producer itself (`worktree-reset.py:5,133`) and `tests/test_worktree_reset.py:6,150` (ignored per `_common.md`). No parser exists, so there is no second-order flow to trace. (Note: these two values are still the *content* channel for VULN-6B-002's arbitrary-path append; the path, not the content, is the defect there.)

**#70 `primary` — SAFE.** Fully constrained by the `tierJudgment` `$def` in `references/result-schema.json` (read and verified: `additionalProperties: false`, all five properties `required`, enums on `phase` and `final_tier`, `minLength: 1` on `rationale`, three `if/then` cross-field rules). The validated object's only use is `print(json.dumps(primary, indent=2))` at `:126` — stdout, i.e. exit from the codebase (shared rule 1c). No INJ sink.

**#71 `payload` — NO-MATCH.** All five validators (`validate_findings_draft.py:139`, `validate-finding.py:37`, `validate-result.py:43`, `validate-fix-plan.py:52`, `validate-triage.py:38`) follow an identical shape: `json.loads(path.read_text())` → run `Draft202012Validator` (or hand-rolled checks) → `print` diagnostics → return an exit code. The payload is never passed to a filesystem, subprocess, URL, query, template, or HTML sink; no value is written back out. `validate-fix-plan.py:29-38` builds a `referencing.Registry` from a hardcoded two-element tuple `("result-schema.json", "fix_plan-schema.json")` — the `$ref` resolution surface is closed, so no schema-ref SSRF/file-read (the classic `$ref: "file:///etc/passwd"` / remote-`$ref` vector) is reachable from payload content. `validate_findings_draft.py` additionally constrains `id` (`^VULN-\d{3}$`, `:50`), `primary_cwe` (`^CWE-\d+$`, `:51`), `severity` (a five-element set, `:52`), and `status` (`== "Confirmed"`, `:111`). Payload → sink: none in my class group.

- **N-1 (noted, not a candidate):** `_format_error` in `validate-finding.py:27-29`, `validate-result.py:30-32`, `validate-fix-plan.py:44-46`, and `validate-triage.py:29-31` interpolates `err.message` — which embeds attacker-controlled instance values — into stderr. Raw bytes including ANSI escape sequences reach the operator's terminal. This is terminal-output/log-formatting territory rather than an INJ sink; recording as **CROSS-CLASS (#71, `validate-result.py:31`, suspected class: LOG)** for the LOG agent to adjudicate under CWE-117.

**#77 `VULNFIX_SKILL_REEXEC` — SAFE (for INJ).** At `_skill_bootstrap.py:49-57` the variable is only a loop guard: setting it to `"1"` *suppresses* the `os.execv`, and any other value permits it. It never contributes to the executed path or argv. The interpreter path `_VENV_PY` (`:35`) is derived purely from `os.path.abspath(__file__)` — no env var, no `PATH` lookup, no `shutil.which` — so `PATH`/`VIRTUAL_ENV` manipulation cannot redirect it. `os.execv` (`:57`) takes an explicit binary path and a list argv, so there is no shell and no command-injection surface; `sys.argv` is forwarded positionally. The only way to control what executes is to write `<skill-root>/.venv/bin/python3`, which per `_common.md`'s trust-boundary table requires write access to the operator's `$HOME/.claude/skills` tree — a prerequisite that already grants arbitrary code execution, so **Gate 3 eliminates** (no new capability). Setting the var to `"1"` externally causes the script to run under a mismatched Python and fail with `ModuleNotFoundError` — availability only, no injection.

**SG-10 lint scripts — NO-MATCH.** None of the four takes external input reaching an INJ sink:
- `prompt-lint.py` — reads a fixed 5-name tuple (`:26-32`) from `--prompts-dir` (operator argv, AP-C, same privilege as running the binary) and substring-matches; no sink.
- `safe-phrase-sync-lint.py` — `ast.parse` (never `eval`/`exec`/`compile` for execution) over two hardcoded paths (`:23-24`), extracts a constant, compares tuples.
- `heading-sync-lint.py` — hardcoded `GATE2` / `TEMPLATES` paths (`:35-36`) and a fixed `SCAN_DIRS` tuple (`:46`); `ast.parse` for constant extraction only.
- `worker-preamble-sync-lint.py` — the one path worth checking: `source_name` is captured by `START_RE` (`:35`, pattern `[^:\s]+`, which admits `..` and `/`) and interpolated into `REPO_ROOT / "prompts" / source_name` at `:103`, then `.exists()` / `_extract_blocks()`. That is a genuine traversal-shaped read, but the sentinel is read from `prompts/worker_agent_common.md` (`CONSUMER`, `:33`) — a file inside the operator's own installed skill tree, which `_common.md` lists under "Attacker does NOT control". Writing it already implies skill-tree write access (see #77). Content is never disclosed either: the code emits only `"drift"` / `"source file missing"` messages (`:105-122`), never file contents. **SAFE**, recorded here because the shape warrants the note.
- `delivery.py` — audited fully; contains no `subprocess`, no `os.system`, no network client, and no `gh`/`git` invocation, so the partition brief's "does it shell out to `gh`/`git`" lead is answered **no**. Its sinks are the two Markdown renderers reported as VULN-6B-004 and VULN-6B-005. `compute_idempotency_key` (`:329-342`) and `compute_masked_branch_name` (`:345-355`) are worth a note: the branch name is built from `cwe_to_descriptor` output (a closed map lookup, `:317-326`, defaulting to `"general-hardening"`) plus 8 hex chars of a SHA-256 (`:354`), so no attacker-controlled substring reaches the branch name — no argument injection into a later `git checkout -b` / `gh pr create`. **SAFE.**

## Absent-input analysis

Per the shared file's mandatory pass, checked each input for fail-open behavior when omitted:
- `--worktree`, `--branch-baseline`, `--vuln-id`, `--retry-number`, `--reason` are `required=True` (`worktree-reset.py:144-148`) → argparse exits 2. Fail-closed.
- `--repo-work-root` omitted (`:149`, `default=None`) → falls back to `worktree.parent` (`:132`). Safe fallback; the vulnerability is in the value supplied, not its absence.
- `--sidecar-out` omitted (`parse-tier-judgment.py:90`) → the write at `:117-124` is skipped entirely. Fail-closed.
- `VULNFIX_SKILL_REEXEC` absent (`_skill_bootstrap.py:52`) → `os.environ.get(...) != "1"` is True, so the re-exec proceeds. This is the *intended* default path, not a skipped security check — the variable guards against an exec loop, not against an attacker. Not a Conditional Validation Bypass.
- No input in this partition gates an authentication, authorization, session, CSRF, or rate-limiting block, so no CVB candidates arise.

## Completeness

All four assigned inputs (#66, #70, #71, #77) plus the merged SG-10 surfaces carry a disposition. Every file in the declared scope was read: `scripts/worktree-reset.py`, `scripts/parse-tier-judgment.py`, `scripts/validate_findings_draft.py`, `scripts/validate-finding.py`, `scripts/validate-result.py`, `scripts/validate-fix-plan.py`, `scripts/validate-triage.py`, `scripts/prompt-lint.py`, `scripts/heading-sync-lint.py`, `scripts/safe-phrase-sync-lint.py`, `scripts/worker-preamble-sync-lint.py`, `vulnhunter_fix/delivery.py`, `scripts/_skill_bootstrap.py`, and `references/result-schema.json`. `scripts/run-gates.py` and the dispatched gate scripts were **not** audited — they belong to SG-6a per the partition brief.
