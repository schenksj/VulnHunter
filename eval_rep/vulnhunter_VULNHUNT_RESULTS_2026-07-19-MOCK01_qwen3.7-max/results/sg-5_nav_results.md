# SG-5 NAV Trace Results (vulnhunter-fix scripts)

**Class group:** Navigation/Auth (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)

**Summary:** 0 CANDIDATE · 0 CROSS-CLASS · 0 SAFE · 11 NO-MATCH · 0 DESIGN-INTENT

## Reasoning
The vulnhunter-fix tooling is a local/operator CLI harness — no HTTP server, no web endpoints, no auth middleware, no sessions, no cookies, no CSRF tokens, no role/resource-ownership checks, no inbound request bodies (no DTOs), and no service-to-service call sites that attach service credentials or forward identity headers on behalf of users. The two outbound `gh api` calls (clone_repo.sh, check_repo_access.sh) use the gh CLI's own OAuth session and cannot be made to assert a different user identity. The only "auth" references in the codebase are CWE-class routing tables that label findings with CWE-287/290/306/862/863/915 as "auth-handling" for the consumer PR renderer. None of the assigned inputs reach a NAV-class sink.

## Mandatory NAV gate applicability
- Request Body Gate (CWE-915): not triggered — no input in the inventory is an HTTP request body / DTO.
- Resource ID Gate (CWE-639): not triggered — CLI path arguments (`--repo-root`, `--work-dir`, `--findings`, `--worktree`) are local filesystem paths controlled by the operator of the tool, not resource identifiers selecting per-principal records in a shared backend.
- Post-trace Authorization Helper Coverage audit: not triggered — codebase contains no authorization helper functions (no `Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize*`); all "handlers" are argparse-driven `main()` entries in standalone scripts with no route/middleware decoration.

## Absent-input analysis
Checked whether omitting any input bypasses a security-critical code block (CVB, CWE-306):
- #59 `VULNFIX_SKILL_REEXEC`: absence *enables* the re-exec branch (it's a loop-guard, not a security gate). Not a security-critical block.
- #60 cloud-LLM env vars: their *presence* is what the security-sensitive check (`check_backend_isolation`) rejects; absence correctly passes the check. Fail-closed behavior is intact.
- All other inputs are required by argparse or consumed unconditionally; absence produces a usage error or empty result, not a skipped security check. → No CVB candidate.

## Per-input dispositions

| # | Disposition | Notes |
|---|---|---|
| 40 | NO-MATCH | CLI args `--repo-root`, `--work-dir`, `--findings` in build_graph.py drive local filesystem reads only. No NAV sink. |
| 41 | NO-MATCH | Generic argparse args across scripts; none reach any auth/session/identity/CSRF sink. |
| 47 | NO-MATCH | `GRAPHIFY_PARALLEL` selects sequential vs. parallel ProcessPoolExecutor in `graphify.extract()`. Behavioral toggle, not a NAV sink. |
| 49 | NO-MATCH | `--fork-org` flows into `gh repo fork … $FORK_TARGET` (unquoted — noted SH-1 in partition data, **INJ-class argument injection**). Outbound `gh api user` at clone_repo.sh:50 uses gh's own session; no identity assertion by the tool. Not a NAV sink. |
| 54 | NO-MATCH | PR/issue body text consumed by validator scripts (check-body-completeness.py, check-severity-mask.py, etc.) for textual/pattern checks. No auth/CSRF/identity sink. |
| 55 | NO-MATCH | result.json drives Gate 2 tier/status decisions in run-gates.py. Local scan output consumed by the orchestrator; no per-principal authorization context. |
| 56 | NO-MATCH | Unified diff text consumed by compute-completeness-tier.py and crypto-trust-chain-checkers.py. Pattern/structural validation only. |
| 57 | NO-MATCH | Regex patterns from sweep-patterns.md feed `re.finditer()` in sweep-root-causes.py:254 (**INJ-class regex injection** candidate, CWE-1333/ReDoS). Not a NAV sink. |
| 58 | NO-MATCH | `--branch` reaches `subprocess.run([git, …, diff, …, "main...<branch>"])` at check-scope.py:55-58 (S19, **INJ-class** command-injection candidate, mitigated by `_looks_like_ref()` guard at :23-25). Not a NAV sink. |
| 59 | NO-MATCH | `VULNFIX_SKILL_REEXEC` is a loop-guard for the interpreter re-exec in `_skill_bootstrap.py:57`. Absence enables re-exec (correct); not a security-critical gate. |
| 60 | NO-MATCH | API key env vars (`ANTHROPIC_API_KEY` et al.) are presence-checked in preflight.py:285-296 via `check_backend_isolation()` to *block* the run when set. Fail-closed behavior correct; no NAV sink. |

## Notes for other class agents (informational)
Sinks reached by assigned inputs that belong to other class groups (no NAV verdict recorded):
- S18 `os.execv` (_skill_bootstrap.py:57) — INJ-class (process replacement).
- S19 `subprocess.run` git diff (check-scope.py:55) — INJ-class (command injection; `_looks_like_ref()` defense present).
- S20 `subprocess.run` gate dispatch (run-gates.py:237) — INJ-class (subprocess injection via GATE_ROUTING argv tail).
- S21 `subprocess.run` git ops (worktree-reset.py:41) — INJ-class (command injection; `_looks_like_sha_or_ref` + `_unsafe_worktree_reason` defenses).
- S22, S23 `subprocess.check_output` / `subprocess.run` (preflight.py) — INJ-class candidates, but commands are hardcoded (`git --version`, `gh --version`, `claude --version`, `git init`); no attacker-controlled argv elements.
- F8, F10 `Path.read_bytes()` (build.py:78) — INJ-class (arbitrary file read via unsanitized `--repo-root` path).
- D7 `re.finditer(pat, …)` (sweep-root-causes.py:254) — INJ-class (ReDoS / regex injection via untrusted `sweep-patterns.md`).
- SH-1 to SH-4 shell-script sinks already noted in partition data — INJ-class.
