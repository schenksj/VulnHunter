# Partition SG-4 — NAV Trace Results

**Agent**: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
**Partition scope**: `harness/local_harness/` — local CLI harness (batch-run, benchmark-run, analyze-misses)

## Partition Context

This codebase is a **local CLI tool** with no web layer. Confirmed by source review and grep:
- No HTTP endpoints, no request bodies (DTOs/structs/models), no sessions, no cookies
- No authentication system (Phase 1 auth fields: all NONE)
- No authorization helpers (`Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize`, `@requires`, `@authenticated`, `login_required`, `csrf` — grep returned ZERO matches in production source)
- No identity headers, no security-signal headers, no outbound credential forwarding
- No resource ownership checks, no multi-tenant/principal-scoped resources
- No CSRF tokens (no state-changing HTTP endpoints to protect)

Entry points are CLI commands (`batch-run`, `benchmark-run`, `analyze-misses`), not network-exposed interfaces. The operator IS the subject (self-service tool).

## Input Dispositions

### NO-MATCH (input #30) — CLI args at `batch/run.py:135`
repo list subcommand, --re-clone, --resume, --max-workers, --readonly, --upload-dir. All operator-controlled (local trust). Flows to clone/scan control flow, ThreadPoolExecutor concurrency, and `collect_results(upload_dir=...)` → `shutil.copytree/rmtree` (utils.py:72-73). None of these reach NAV-class sinks (no auth, identity, authorization, CSRF, mass-assignment, IDOR). The --upload-dir reaches file operations which are INJ-class (path traversal) — but that is operator-controlled and for the INJ agent.

### NO-MATCH (input #31) — CLI args at `benchmark/run.py:348`
--scan-only, --judge-only, --tally-only, --force-rescan, --force-rejudge, --repos, --findings, --max-workers, --skip-stable. All operator-controlled (local trust). Flows to phase control flow, target filtering (substring match on target keys), scan/judge orchestration. The --repos filter is a substring match — not an auth/identity/authorization sink. No NAV-class sinks reached.

### NO-MATCH (input #32) — CLI args at `analyze_misses.py:355`
--finding, --state-file, --verbose. All operator-controlled (local trust). Flows to state file loading (`json.load`), miss filtering, diagnostic `claude` subprocess invocation (analyze_misses.py:278). The --state-file path reaches `json.load` (data parsing, not NAV). The diagnostic subprocess launches `claude` with Bash+acceptEdits — that is an INJ-class sink (command execution), not NAV. No NAV-class sinks reached.

### NO-MATCH (input #33) — repo list file `batch/REPO_LIST.txt`, repo URLs
Attacker-influenceable per threat model. Flows to `parse_repo_list()` → `shallow_clone(url, ...)` → `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` at `clone.py:137`. Also repo name derived via `repo_name_from_url()` → `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)` → determines clone dir and results dir names. No URL scheme validation (file://, ssh://, local paths accepted).

**No NAV-class sinks reached.** The repo URL → git subprocess is an INJ-class sink (argument/scheme injection, CWE-88/905). The repo name → directory path is a path traversal sink (CWE-22, INJ-class). The cloned folder → `scan.py:206` Popen with `--allowedTools Read Write Edit Bash --permission-mode acceptEdits` over attacker repo content is a prompt-injection → command execution sink (INJ-class). None of these are auth/identity/authorization sinks.

**CROSS-CLASS (input #33, `clone.py:137`, suspected class: INJ)** — repo URL → git clone subprocess, no scheme validation.
**CROSS-CLASS (input #33, `scan.py:206`, suspected class: INJ)** — repo URL determines folder scanned by claude with Bash+Write+Edit+acceptEdits (prompt injection → host file write/command exec).
**CROSS-CLASS (input #33, `batch/utils.py:72-73`, suspected class: INJ)** — repo name from URL → result dir name → `shutil.rmtree(dst=upload_dir/rdir)` / `copytree` (second-order path traversal via crafted repo name containing `..`).

### NO-MATCH (input #34) — second-order: agent stdout JSON at `scan.py:128,154,247`
`json.loads(line)` on claude agent SDK event stream. Parsed events used for: rate-limit detection (`api_error_status == 429`), cost/token extraction, event counting. All parsed values are used for display/metrics only — none reach auth, identity, authorization, or any NAV-class sink. The json.loads itself is a parsing operation (data processing), not a NAV sink.

### NO-MATCH (input #35) — second-order: scan-result JSON at `benchmark/run.py:59,101`; `analyze_misses.py:450`; `finding_history.py:19`
`json.load(f)` on ground truth files (run.py:59, analyze_misses.py:450), state file (run.py:101), and history file (finding_history.py:19). Parsed data used for: benchmark target construction, state management, finding descriptions, detection history tracking. The commit_hash from ground truth JSON flows to `clone_at_commit()` → `git fetch origin <commit_hash>` (clone.py:75) and `git checkout <commit_hash>` (clone.py:104) with no hex-SHA validation — but ground truth files are config-trust, and the state file is harness-written. No NAV-class sinks reached.

**CROSS-CLASS (input #35, `clone.py:75`, suspected class: INJ)** — commit_hash from state JSON → `git fetch --depth=1 origin <commit_hash>` with no hex-SHA validation (flag injection into git). Source is config-trust (ground truth files), so Gate 2a may eliminate, but flagging for INJ agent.
**CROSS-CLASS (input #35, `clone.py:104`, suspected class: INJ)** — commit_hash → `git checkout <commit_hash>` (same flag-injection concern).

### NO-MATCH (input #36) — second-order: LLM judge JSON at `judge.py:142`
`json.loads(text)` on claude judge output in `_parse_judge_output()`. Parsed judgments (`detected`, `confidence`, `reasoning`, `matched_finding_id`) stored in state and used for tally/history. None reach auth, identity, authorization, or any NAV-class sink. No CROSS-CLASS — parsed values are metadata only, not reaching command/file sinks.

## Absent-Input Analysis (Conditional Validation Bypass)

**No CVB findings.** There are no security-critical code blocks gated on the presence of any input. The codebase contains zero authentication checks, zero session validation, zero CSRF checks, zero IP-binding, zero rate-limiting-as-security-control. The 429 retry logic (scan.py:308) is operational resilience, not a security gate. No `if (credential) { validate(); }` patterns exist because there are no credentials or validation routines. Omitting any input does not skip a security check — it affects operational behavior (which targets to scan, which phase to run).

## Missing Auth Assessment (all-NONE threat model)

**NOT a finding.** Entry points are CLI commands, not network-exposed endpoints. Per the assessment rules:
- The caller (operator) IS the subject — this is self-service initiation (operator scanning repos they chose). Exempted.
- No resources are scoped to distinct principals — there is one operator, no multi-tenant resource ownership.
- No bearer-less identifiers used as sole access control — directory paths are operator-supplied, not principal-scoped resource IDs.
- The severity floor ("network-exposed interface without application-layer authentication: Medium minimum") does not apply — these are CLI tools, not network interfaces.

## Authorization Helper Coverage Audit (MANDATORY post-trace)

**No gaps to flag.** Grep for `Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize`, `@requires`, `@authenticated`, `login_required`, `auth_decorator`, `csrf`, `CSRF` across `harness/` returned ZERO production-source matches (all hits were in comments/strings/docstrings). There are no auth helpers in the codebase and no HTTP handlers to compare. This is consistent with the all-NONE local CLI threat model — a local CLI tool correctly has no auth layer. No structural absence findings.

## Summary

| Input | Disposition | Detail |
|-------|-------------|--------|
| #30 | NO-MATCH | CLI args → control flow, no NAV sinks |
| #31 | NO-MATCH | CLI args → phase orchestration, no NAV sinks |
| #32 | NO-MATCH | CLI args → state loading, diagnostics, no NAV sinks |
| #33 | NO-MATCH (NAV) + CROSS-CLASS(INJ) | Repo URL → git clone subprocess, scan.py:206 Popen, batch/utils.py rmtree/copytree — all INJ-class |
| #34 | NO-MATCH | Agent stdout JSON → metrics/display only, no NAV sinks |
| #35 | NO-MATCH (NAV) + CROSS-CLASS(INJ) | Scan-result/state JSON → commit_hash reaches git fetch/checkout (INJ flag injection), config-trust source |
| #36 | NO-MATCH | LLM judge JSON → state metadata only, no NAV sinks |

**NAV-class candidates: 0.** This partition contains no NAV-class vulnerabilities. The codebase is a local CLI tool with no authentication, authorization, session management, identity headers, resource ownership checks, or web-layer request processing. All sinks reachable by assigned inputs are INJ-class (subprocess argument injection, path traversal, prompt injection → command execution) and are flagged as CROSS-CLASS for the INJ agent.
