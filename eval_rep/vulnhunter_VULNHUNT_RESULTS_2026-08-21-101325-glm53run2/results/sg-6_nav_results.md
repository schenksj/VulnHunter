# SG-6 NAV (Navigation/Auth) Trace Results — vulnhunter-fix core

- **Partition:** SG-6 (fix-skill delivery, graph, gates, clone; installers)
- **Class group:** NAV — CSRF, IDOR, auth bypass, conditional validation bypass (CVB), identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution
- **Trust model (Phase 1):** all-NONE (no inbound auth, no caller binding, no per-resource authz) on every entry point. Attacker profiles: local executor (#39–#41), 2nd-order scan-output controller (#38), remote GitHub content (#42).
- **Codebase shape:** CLI/bash skill scripts driven by `/vulnhunter-fix` (SKILL.md + prompts). No HTTP endpoints, sessions, or cookies → classic CSRF is structurally N/A; the NAV surface is trust-signal integrity, correlation-marker authenticity, gate fail-open behavior, and the GitHub-facing authorization flows.

## Dispositions

| # | Input | Disposition |
|---|-------|-------------|
| 38 | Findings / PR-body / verification JSON (2nd-order) | **CANDIDATE** VULN-004 (run-gates.py:60-62 fail-open field defaults, CWE-306); **CANDIDATE** VULN-006 (PR-body content injection → Gate 2 section-presence bypass, CWE-306/CWE-807). All other #38 flows: **SAFE** (see notes). |
| 39 | CLI args to fix scripts (local) | **SAFE** (NAV) — no auth/authz sinks; path/ref guards verified. |
| 40 | collaborators.json (local file) | **SAFE** (NAV) — permission-grant sink driven solely by operator-shipped config; no attacker-reachable write path. |
| 41 | Repo URL arg → sed → OWNER_REPO (local) | **SAFE** (NAV) — operator-chosen resource, access-checked via check_repo_access.sh; CROSS-CLASS (INJ) notes recorded. |
| 42 | GitHub API responses via `gh` (remote) | **CANDIDATE** VULN-001 (publish-host allowlist bypass), **CANDIDATE** VULN-002 (vulnfix-key correlation-marker forgery / dedup spoofing), **CANDIDATE** VULN-003 (fork-privacy fail-open + false visibility attestation, trigger on gh-API failure), **CANDIDATE** VULN-005 (hardcoded `github.com` clone vs GH_HOST, GHE host confusion). `gh api user --jq .login` flow: **SAFE**. |

---

## Candidates

#### [VULN-001] Publish-host allowlist `github.*` prefix wildcard lets a label-holding attacker redirect the findings report source
- **Input**: #42 — GitHub issue bodies harvested via `gh issue list --label vulnhunter` (remote content; also 2nd-order #38 interaction via report content)
- **Class**: CWE-346 Origin Validation Error / CWE-290 Spoofing (NAV)
- **Severity**: Medium
- **Location**: vulnhunter-fix/prompts/parse_issues.md:386-393 (SKILL-driven Bash; case `github.com|*.github.com|github.*`), sink `git clone` at parse_issues.md:407-409
- **Gate 0**: Not design intent. The allowlist is an explicit security control — the code comment at parse_issues.md:368-373 states its purpose: "An attacker who can apply the `vulnhunter` label to a crafted issue could otherwise inject `Full report: https://attacker.example/...` and we'd clone+trust their repo as the report source." The control exists specifically to stop this attacker and its `github.*` arm does not.
- **Gate 1**: Production-reachable. `parse_issues.md` Step 4 is the mandatory report-staging step of every default in-place run (SKILL.md "Phase 1: Parse Results" → prompts/parse_issues.md).
- **Gate 2a**: Attacker-controlled. `REPORT_URL` is extracted from harvested issue bodies (parse_issues.md:349-354, `first // empty` over the issue array — newest-first ordering favors the attacker's fresh issue). Anyone with triage/write access (label rights) on the target repo can post a crafted issue; the marker regexes in issue_intake.py:34-42 are trivially forgeable, and the `vulnhunt-results-dir` value is public (readable from real issues) so `enforce_homogeneity` passes.
- **Gate 2b**: Sanitizer ineffective for its context. The shell case arm `github.*` (parse_issues.md:387) matches ANY host beginning with `github.` — an attacker-registrable domain such as `github.evil.example` passes the allowlist. Same for the `git@github.evil.example:...` SSH form (host extraction at parse_issues.md:382-385). No other check sits between the URL and `git clone "$PUBLISH_REPO"` (parse_issues.md:407-409).
- **Gate 3**: New capability. A triage-only attacker (cannot push code) gains: (a) control of the cloned "authoritative" findings report — its README drives the findings list (parse_issues.md Step 5a), fix planning, and the automated code edits/PR bodies created under the operator's credentials; (b) silent suppression of real findings by omitting them from the forged report — invisible to the operator phase checkpoints (the checkpoint tables show only titles/severities). A triage-role user has no other path to influence the remediation pipeline's content.
- **Entry Point**: `/vulnhunter-fix` in-place mode → Phase 1 (prompts/parse_issues.md Step 4)
- **Data Flow**: attacker issue body (`Full report: https://github.evil.example/repo/blob/main/...`) → `gh issue list` → `.vulnhunter-fix/raw_issues.json` → jq `capture("Full report:...")` (parse_issues.md:349-354) → `PUBLISH_HOST` extraction (374-385) → allowlist case accepts `github.*` (387) → `git clone "$PUBLISH_REPO"` (407-409) → attacker README parsed as findings (Step 5a) → findings.json → plan/implement/deliver phases.
- **Root Cause**: The publish-host allowlist reuses detect_mode.sh's mode-detection glob (`github.*`, meant to recognize GHE hosts like `github.corp.com`) as a security trust boundary. A prefix wildcard without a registrable-domain anchor accepts attacker-registered `github.<anything>` hosts.
- **Exploitability**: Moderate. Requires label rights on the target repo (the code's own stated threat model) plus a domain registration starting with `github.`. The clone itself is plain https git; no further sandboxing exists between the clone and its consumption as the findings source.
- **Fix direction**: Replace the glob with an operator-configurable exact-host allowlist (config.json), defaulting to `github.com` + explicit GHE host; reject everything else.

#### [VULN-002] `vulnfix-key` correlation marker is an unauthenticated identity assertion — dedup and intake trust forgeable markers on foreign artifacts
- **Input**: #42 — PR/issue bodies on the target repo (remote content, searched/validated via `gh`)
- **Class**: CWE-290 Identity Spoofing / security signal spoofing (NAV)
- **Severity**: Medium
- **Location**: vulnhunter-fix/prompts/deliver.md:343-354 (in-place dedup `gh pr list --search "$VULNFIX_KEY in:body"` + "update that PR's body instead of creating a new one"); supporting logic vulnhunter-fix/scripts/issue_intake.py:34-83 (marker extraction), vulnhunter-fix/scripts/check-idempotency.py:20-36 (presence-only check)
- **Gate 0**: Not design intent. The dedup design assumes markers come from the toolchain ("Each finding has a hash ... embedded in the body of any issue/PR"). Nothing authenticates the marker's author; the vulnerability is that an unauthenticated assertion is used for artifact-identity decisions.
- **Gate 1**: Production-reachable. deliver.md Step 3 (in-place) and the Deduplication section (fork) run in Phase 5 of every delivery; check-idempotency.py is REQUIRED_GATE gate4 in run-gates.py:162-215.
- **Gate 2a**: Attacker-controlled. The key is `SHA-256(location|primary_cwe|root_cause)[:16]` (parse_results.py:34-43, issue_intake.py:183-193) — its inputs (location, CWE, root cause) are published in the `vulnhunter`-labeled issues the scanner posts on the target repo, so anyone who can read the repo can compute it. Anyone who can open a PR (any GitHub user on a public repo) or apply the label (triage+) can place the 16-hex string in a body. GitHub body search matches the bare hex string anywhere in the body — the mechanism the toolchain itself relies on for dedup.
- **Gate 2b**: No sanitization/authentication exists anywhere on the marker: extraction is a regex (issue_intake.py:34-42), Gate 4 checks only presence in the tool's OWN bodies (check-idempotency.py:32), and the dedup search performs no author, signature, or branch verification on the MATCHED foreign artifact (deliver.md:346-354).
- **Gate 3**: New capability for a PR-opening (no-push) attacker: (a) **remediation suppression** — a pre-planted open PR whose body carries a target finding's key makes the skill "update that PR's body instead of creating a new one" (deliver.md:352), so the real fix never lands in a proper PR (the pushed fix branch is orphaned; the matched PR's diff is attacker-controlled); (b) **trust-signal laundering** — the pipeline writes its vetted PR body (gates-passed, RED→GREEN evidence) onto the attacker's PR diff via `gh pr edit`; (c) **run DoS** — a labeled issue carrying valid markers but a mismatched `vulnhunt-results-dir` makes `enforce_homogeneity` raise (issue_intake.py:143-165) and aborts the entire run (parse_issues.md Step 2 + "every error stops the phase"). None of these outcomes is otherwise available to an issue/PR-only actor.
- **Entry Point**: `/vulnhunter-fix` in-place mode → Phase 5 (deliver.md Step 3 / Deduplication) and Phase 1 (parse_issues.md Step 2)
- **Data Flow**: attacker PR/issue body containing `<!-- vulnfix-key: <16 hex> -->` (or the bare hex) → `gh pr list --search "$VULNFIX_KEY in:body"` (deliver.md:346-349) → match → `gh pr edit <number> --body-file <toolchain body>` / skip creation (deliver.md:64-66, 352-354). Issue path: `gh issue list` → extract_markers (issue_intake.py:56-83) → intake.json → work.json join by vulnfix_key (parse_issues.md Step 6) → `Closes #N` in PR body.
- **Root Cause**: The cross-tool idempotency key is a bearer-style identifier with no binding to the artifact's author. Presence of the string in a body is treated as proof the artifact was produced by the vulnhunter/vulnhunter-fix toolchain.
- **Exploitability**: Practical. Key computation requires only read access to the scanner's public issues; planting requires only PR-open rights. Works precisely to the extent the dedup search works at all (the toolchain depends on the same search indexing).
- **Fix direction**: Before reusing a matched artifact, verify provenance — e.g., check the PR author is the operator/the tool's user, or the PR head branch matches the tool-managed branch (`vulnfix/*` or `fix/code-quality-*`), or carry an HMAC of the key under a tool-held secret.

#### [VULN-003] Fork-privacy control fails open and the script's output unconditionally attests `"visibility": "private"`
- **Input**: #42 — outcome of the `gh repo edit --visibility private` API call (failure path); interacts with #40's collaborator grants
- **Class**: CWE-306 (security control does not fail closed) + false security-signal attestation (NAV)
- **Severity**: Medium
- **Location**: vulnhunter-fix/scripts/clone_repo.sh:55 (`gh repo edit ... --visibility private ... || true`), :58 (`--enable-issues ... || true`), :99 (hardcoded `"visibility": "private"` in the success JSON)
- **Gate 0**: Not protected. "Fork is private" is a stated security property (SKILL.md "Controlled access: Fork is private with collaborators managed via collaborators.json"; config.json `behavior.fork_visibility: "private"`). Per shared rules, Gate 0 does not apply to a security check being conditionally skipped.
- **Gate 1**: Production-reachable. clone_repo.sh is the fork-mode clone step (SKILL.md Step 4 / Phase 5; helper-script table lists it).
- **Gate 2a**: The trigger is a `gh` API failure (org policy restricting visibility changes, permissions, transient API error) — attacker-influenced to the extent failures can be induced or policies exist; the vulnerability is the code's behavior on that branch (absent-input analysis), not tainted data.
- **Gate 2b**: No defense. `|| true` swallows the failure; the run proceeds to clone, add collaborators, and report success. The success JSON at line 99 hardcodes `"visibility": "private"` regardless of whether the visibility edit succeeded — the tool's own output misattests the security state to the downstream skill agent and operator.
- **Gate 3**: New outcome: security-fix content (branches carry exploit-demo files + per-finding fixes per implement.md Phase 3) is delivered into a possibly-public fork while every downstream consumer is told it is private; collaborator-based access control on a public repo grants nothing. The operator cannot otherwise be induced to publish exploit material — the silent failure plus false attestation is the only path.
- **Entry Point**: clone_repo.sh `--fork` (fork mode)
- **Data Flow**: `gh repo edit "$FORK_FULL" --visibility private` fails (clone_repo.sh:55) → `|| true` → clone proceeds (96) → success JSON `{"status": "ok", ..., "visibility": "private"}` (99) → skill agent + operator proceed on a false privacy assumption.
- **Root Cause**: Best-effort enforcement (`|| true`) combined with unconditional reporting of the intended (not actual) state.
- **Exploitability**: Conditional — requires the visibility-change call to fail (org-policy forks, i.e., `--fork-org` targets, are the realistic case). When it fires, impact is silent public disclosure of vulnerability/exploit material.
- **Fix direction**: Read back actual visibility via `gh repo view --json visibility` and fail (or loudly warn and report the true value) when it is not private.

#### [VULN-004] run-gates.py defaults result fields to the weakest gate enforcement when absent (fail-open)
- **Input**: #38 — `*_result.json` / verification JSON consumed by the gate orchestrator
- **Class**: CWE-306 Conditional Validation Bypass (NAV)
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/run-gates.py:60-62 (`tier = ctx.result.get("completeness_tier") or "FULL"`, `status = ... or "VERIFIED"`, `sweep_ran = ... else "false"`)
- **Gate 0**: Not design intent — the code's own comment at run-gates.py:262-265 shows the developers made a missing/corrupt `--result` file fail closed precisely to avoid "silently default to tier=FULL/status=VERIFIED — the weakest set". The field-level defaults recreate exactly that weakest set one level down.
- **Gate 1**: Production-reachable. run-gates.py is the mandatory pre-delivery gate suite (prompts/verify.md:531, SKILL.md Phase 5 "The seven mechanical delivery gates ... run BEFORE any `gh pr create`").
- **Gate 2a**: The result.json producer is the worker/verify phase operating on the scanned repo (2nd-order attacker-influenced context; e.g., repo content engineered to steer the worker's artifact writing), plus any local artifact corruption. Per the absent-input rule, the attacker controls which fields are present.
- **Gate 2b**: No defense inside run-gates.py. `validate-result.py` (whose schema REQUIRES `completeness_tier` — references/result-schema.json:91-100) runs as a SEPARATE step (verify.md Step 9) after the gates have already executed on the defaulted values (verify.md Step 8); it is not in the source→sink path at gate time.
- **Gate 3**: Outcome: a result artifact lacking `completeness_tier`/`status`/`sweep_ran` drives Gate 2 with `tier=FULL` (the `## Residual Risk` section NOT required — check-body-completeness.py:111-112), `status=VERIFIED` (no `## Breaking Change` enforcement — run-gates.py:67-69), `sweep_ran=false` (no `## Sweep Summary` — check-body-completeness.py:115-116). The delivery honesty gates are computed under the weakest configuration without any error.
- **Entry Point**: verify.md Step 8 → run-gates.py `--result`
- **Data Flow**: result.json (fields absent) → `_build_gate2_invocations` (run-gates.py:59-81) → `--tier FULL --status VERIFIED --sweep-ran false` → check-body-completeness.py required-section set (100-116) → weakest body contract enforced → `gh pr create` proceeds.
- **Root Cause**: Field-level `or`-defaults choose the least-strict gate configuration instead of failing closed on a required security field.
- **Exploitability**: Requires a malformed result artifact to reach the gate step (schema validation elsewhere would normally catch it, but only after the gate run). Defense-in-depth failure in the honesty-gate chain.
- **Fix direction**: Treat missing `completeness_tier`/`status` as a GateInputError (mirroring the strict `--result` load) instead of defaulting.

#### [VULN-005] Clone URLs hardcode `github.com` while all `gh` operations honor GH_HOST — GHE host confusion
- **Input**: #41/#42 — REPO_URL (local) + `gh api user` response (remote) combined into `FORK_FULL`
- **Class**: CWE-441 Unintended Proxy / origin confusion (NAV, confused-deputy adjacent)
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/clone_repo.sh:96 and :108 (`https://github.com/${FORK_FULL}.git` / `https://github.com/${OWNER_REPO}.git`), vs GH_HOST handling at :26, :44, :50 and check_repo_access.sh:13-15
- **Gate 0**: Not intended — `VULNFIX_GH_HOST`/`GH_HOST` exists precisely to support non-github.com deployments (honored for every `gh` call), so silently cloning from public github.com is an inconsistency, not a feature.
- **Gate 1**: Production-reachable: clone_repo.sh fork and non-fork clone paths.
- **Gate 2a**: On a GHE deployment (`VULNFIX_GH_HOST=github.corp.example`), the fork is created on GHE (gh honors the host) but the codebase the agent then reads, tests, and "fixes" is cloned from public `github.com/<login>/<repo>` — a namespace an attacker can occupy (org squat / username squat when the operator has no github.com account with that name).
- **Gate 2b**: No host validation on the clone URL; the URL is assembled from a hardcoded scheme+host plus gh-derived names.
- **Gate 3**: New capability for an outside attacker in the GHE configuration: control of the source tree the remediation agent operates on (and whose tests it executes during TDD). On plain github.com deployments there is no delta.
- **Entry Point**: clone_repo.sh (fork mode primarily; the non-fork path's sed already fails to strip GHE URLs)
- **Data Flow**: GH_HOST=github.corp.example → `gh repo fork` / `gh api user` (GHE) → `FORK_FULL = <ghe-login>/<repo>` (clone_repo.sh:47-51) → `git clone https://github.com/${FORK_FULL}.git` (96) → public github.com content treated as the fork's codebase.
- **Root Cause**: Transport host selection is split between `gh` (env-driven) and `git` (hardcoded).
- **Exploitability**: Narrow — requires a GHE deployment plus namespace squatting on github.com. Reported at Low for the origin-consistency defect; Phase 2b may filter.

#### [VULN-006] Attacker-influenced finding text can inject a fake `## Residual Risk` heading that satisfies Gate 2's first-match section scan
- **Input**: #38 — findings JSON `root_cause`/`title` (2nd-order: shaped by scanned-repo content, extracted from the report README)
- **Class**: CWE-306/CWE-807 — validation bypass via injected content (NAV, security-signal integrity)
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/check-body-completeness.py:75-97 (`_find_section_content` takes the FIRST heading match; fences masked at 42-59 but prose is not); template interpolation at vulnhunter-fix/templates/pr_body_cluster.md:43 (`{PER_FINDING_SECTIONS}` rendered under `## Fix Description`, i.e., BEFORE the template's own `## Residual Risk` at line 56)
- **Gate 0**: Not intended — Gate 2 exists to enforce honest residual disclosure (REQ-GAT-003); satisfying it with injected attacker text is a bypass of the control.
- **Gate 1**: Production-reachable: check-body-completeness.py is REQUIRED_GATE gate2 (run-gates.py:162-215), run before every `gh pr create`.
- **Gate 2a**: Indirect but real: scanned-repo content is quoted by the scanner into README `root_cause` prose (parse_issues.md Step 5a field table), carried verbatim into findings.json, and interpolated into the PR body by the delivery renderer. A repo can plant a literal `## Residual Risk:` line in content likely to be quoted.
- **Gate 2b**: Partial defense only: `_mask_fences` blinds the scan to fenced blocks — finding prose (root cause descriptions) is not fenced in the templates; the regex `^## Residual Risk\s*(?:$|:)` (check-body-completeness.py:88) anchors only to line start, and `re.search` returns the first occurrence — the injected one precedes the real section.
- **Gate 3**: Outcome: a non-FULL-tier fix ships without a genuine Residual Risk section (the required non-empty content is attacker text); reviewers lose the mandated residual disclosure. No content validation exists on the residual section beyond presence/non-empty.
- **Entry Point**: Phase 5 pre-delivery gates (run-gates.py gate2)
- **Data Flow**: scanned repo content → report README root_cause → findings.json (parse_issues.md Step 5a / parse_results.py:101-103) → PR body per-finding prose (templates/pr_body_cluster.md:43) → `_find_section_content("## Residual Risk")` first-match (check-body-completeness.py:89) → gate passes on the injected section.
- **Root Cause**: Heading-presence validation trusts the first occurrence of a heading anywhere in a document whose earlier sections embed untrusted finding text.
- **Exploitability**: Low-moderate — multi-step injection chain through scanner prose; the outcome is bounded to honesty-gate integrity.
- **Fix direction**: Scan for the LAST heading occurrence, or restrict the section scan to the region after the template's fixed anchor sections / strip/escape heading markers in interpolated finding fields.

---

## Per-input trace notes (SAFE reasoning)

### #38 — findings/PR-body/verification JSON (2nd-order)
- parse_results.py:329 reads README; extracted fields flow to: `compute_vulnfix_key` (SHA-256 prefix — one-way, parse_results.py:34-43), `find_related_files`/`discover_all_vuln_files` (directory enumeration within results_dir only, 129-173), stdout JSON. No NAV sink.
- build_graph.py:145 findings payload → `_build_sidecar` (64-103): `vuln_id` is `VULN_ID_RE`-matched then `.upper()` (VULN-N only) before becoming a filename (173-174); `sink_symbol` → `GraphQuery.callers_of` → `grep_callers_of` with `re.escape(symbol_name)` (fallback.py:119-130). No NAV sink; injection-neutralized.
- sweep-root-causes.py: CWE routed via `_cwe_int` regex + fixed dict (34-49); `sink` from triage sidecar or finding → `pass1_symbol` → `re.escape`'d grep or AST walk (156-195). Graph missing → exit 3 fail-closed (361-368).
- delivery.py: `cwe_to_descriptor` regex-validated map + 8-hex key prefix → masked branch name (317-355); honesty guards raise on violation (95-125). No NAV sink.
- validate-verification.py fails CLOSED on absent sidecar/result: a column-7 "yes" without a sidecar is rejected (155-157, 271-281); `_load_result` None → empty `routed` → strict/token match fails for any graph callers (208-230).
- check-scope.py fails closed on empty `--files-modified` (30-38) and flag-like refs (23-25, 39-44).
- `parse_summary_table` status filter ("confirmed", parse_results.py:333) is scanner-verdict-derived; no authorization meaning. No Request-Body-Gate (CWE-915) exposure: findings.json has no role/permission/status fields consumed by any principal-granting or scope-selecting sink — fields map to display text, hashes, filenames (regex-constrained), and gate hints (covered by VULN-004/006).

### #39 — CLI args (local trust)
- All argparse-driven (paths/refs/flags). Resource-ID-gate analog: `--worktree` guarded by `_unsafe_worktree_reason` (worktree-reset.py:60-86: refuses main checkout and non-root paths), `--branch-baseline` flag-checked (55-57); setup_worktree.sh KEY validated `^[0-9a-f]{16}$` (32-35) and slug sanitized (46-51); check-scope.py `_looks_like_ref`. Caller is the local operator (the subject) — no cross-principal access exists to authorize. No NAV sinks.

### #40 — collaborators.json (local file)
- Sink is an authorization grant: `gh api repos/{fork}/collaborators/{user} -X PUT -f permission={role}` (clone_repo.sh:80-87), role defaulting to "write" (78) with no whitelist. Cleared because: (a) the only writer of the file is install.sh:93-134 (repo → skill dir copy; grep confirms no pipeline code writes it — no 2nd-order/remote write path exists); (b) the grant target is the operator's own newly-created fork, and the grant list is the operator's own team config — the documented feature (clone_repo.sh:4-5, SKILL.md "Collaborators"); (c) the local-executor attacker who could edit the file can invoke `gh api` directly with the same credentials (Gate 3: no new capability). Role-whitelist absence noted as defense-in-depth only. Request-Body-Gate analog: single consumer (clone_repo.sh:68-91), no cross-endpoint field-injection surface.

### #41 — REPO_URL → OWNER_REPO (local trust)
- Resource selection is operator-chosen (Gate 0: the tool's purpose); push authority verified via check_repo_access.sh (`gh api repos/{OWNER_REPO} --jq .permissions` → `.push`, 15-27) and SKILL.md Step 1b `gh repo view`. Caller-is-subject; no weaker-credential branch (see auth enumeration below). `OWNER_REPO`/`$FORK_TARGET` reaching `gh`/`git` argv is INJ-class — noted under CROSS-CLASS.

### #42 — GitHub API responses (remote) — SAFE portions
- `gh api user --jq '.login'` (clone_repo.sh:50): a VERIFIED identity source (authenticated session, cryptographic token). GitHub logins are charset-restricted ([a-zA-Z0-9-]); flows only into quoted gh/git argv (55, 96). Not spoofable by the remote party — this is the correct pattern (identity from verified credential, not from request data).
- `detect_mode.sh` origin-host classification (57-74): same `github.*` glob as VULN-001 but only selects in_place/fork mode from the LOCAL checkout's origin — local trust, no security decision. (The dangerous reuse is parse_issues.md:386.)
- Labels/PR/issue JSON consumed via prompts: covered by VULN-001/VULN-002.

---

## Absent-input (CVB) analysis — security-critical blocks

| Check | Input omitted | Behavior | Verdict |
|---|---|---|---|
| run-gates.py `--result` file | missing/corrupt | GateInputError → exit 2 (267-271) | fail CLOSED ✓ |
| run-gates.py result FIELDS | tier/status/sweep_ran absent | defaults FULL/VERIFIED/false = weakest gate set (60-62) | **fail OPEN → VULN-004** |
| validate-verification.py `--sidecars-dir` | absent | column-7 "yes" rejected without sidecar (153-157, 271-281) | fail CLOSED ✓ |
| validate-verification.py `--result` | absent/None | routed=∅ → caller-coverage match fails for any graph callers (208-230) | fail CLOSED ✓ |
| check-scope.py `--files-modified` | empty | explicit error, exit 1 (30-38) | fail CLOSED ✓ |
| sweep-root-causes.py `--graph` | missing/unparseable | exit 3, "sweep result is not trustworthy" (361-368) | fail CLOSED ✓ |
| parse_results.py README | missing | error dict returned (326-327) | fail CLOSED ✓ |
| run-gates.py REQUIRED_GATES | a builder returns [] | routing-drift failure, exit 1 (300-311) | fail CLOSED ✓ |
| Gate 5 anti-merge | sidecar lacks `anti_merge` block | no-op (108-110) | documented intent (single-finding PRs); quality gate, not security — noted, not flagged |
| clone_repo.sh fork privacy | `gh repo edit --visibility private` fails | `|| true` → continues; output still claims private (55, 99) | **fail OPEN → VULN-003** |
| issue_intake markers | issue lacks markers | issue skipped with warning (parse_issues.md Step 2) — but mismatched `results_dir` aborts the run | noted under VULN-002(c) |
| collaborators.json | file absent | collaborator step skipped (clone_repo.sh:62) | fail-closed equivalent (no grants) ✓ |

No environment-classification env-var (`ENV`/`NODE_ENV`/stage) gates any security block in this partition — no Gate-1 eliminations on that basis.

## Authentication branch enumeration (multi-auth entry points)

- **clone_repo.sh**: two branches (fork / non-fork). Both operate with the operator's `gh` credentials; no alternate weaker-credential branch (no token-in-URL, no anonymous path). The only identity derivation (`gh api user`) is from the verified session.
- **check_repo_access.sh**: single branch — `gh api repos/{OWNER_REPO}` permissions check with the operator's credentials; failure exits 1 (fail closed, 15-18).
- **SKILL.md Step 1b**: `gh auth status` + `gh api user` + `gh repo view` — single verified-credential branch; failures exit.
- **detect_mode.sh**: env/positional dispatch — no credential involved; `mode=ambiguous` exits 2 forcing human disambiguation (fail closed).
- No branch anywhere derives an identity from an unverified request field — except the marker-based correlation paths covered by VULN-002.

## Authorization Helper Coverage audit (mandatory post-trace)

Grep across the partition's scripts found NO auth/authorization helper functions (`Can*`, `Has*Permission`, `check*Access`, `require*Role`, `authorize*`) — consistent with Phase 1's all-NONE fields. Structural-absence check per handler:
- All Python gate/parse/graph scripts: operate on local files with no principal distinction — self-service, exempt.
- clone_repo.sh: grants collaborator access (the one principal-granting handler) — config-driven, cleared under #40.
- check_repo_access.sh, detect_mode.sh, setup_worktree.sh, installers: local self-service (HOME-guarded in install.sh:6-9, uninstall.sh:7-10, bin/install_codex.sh:4-7).
- No CORS/login/health endpoints exist. No CWE-862 gaps to emit.

## CROSS-CLASS referrals (input reaches a different class group's sink)

- **CROSS-CLASS (INJ)** — #41: `OWNER_REPO` (sed-derived from REPO_URL) reaches `gh repo fork`/`git clone` argv (clone_repo.sh:44, 96, 108); unquoted `$FORK_TARGET` (clone_repo.sh:44) is word-splitting-prone. Local-trust context — for the INJ agent.
- **CROSS-CLASS (INJ)** — #42/#41: `FORK_FULL` (gh output + repo name) reaches `gh repo edit`/`gh api`/`git clone` argv (clone_repo.sh:55-58, 96); `REPORT_URL`/`NESTED_PATH` (issue-body-derived) reach `git clone` and a file-existence probe with `..`-traversal potential (parse_issues.md:407-420). Host allowlist is the only control (see VULN-001).
- **CROSS-CLASS (LOG)** — #38: findings `title`/`root_cause`/`location` are interpolated into PR/issue bodies and stdout JSON throughout (parse_results.py:356-365, templates/pr_body_cluster.md) — markdown/log-injection surface for the LOG/INJ agents.
- **CROSS-CLASS (INJ)** — #38: findings `location`/`files` values flow into filesystem reads and graph queries (build_graph.py:54-61, sweep-root-causes.py:283-296); currently escaped/contained (`re.escape`, directory-scoped iteration).

## Partition-specific verification

- **Indirect dispatch (Step 1c)**: `vulnhunter_fix/graph/fallback.py:25-31` `CALL_PATTERN_LANG` — fixed dict of compiled regexes; selection is by file suffix via `config.language_for_path` (config.py:35-45, 73-74). Repo content selects WHICH constant pattern applies, never supplies pattern source. Benign — confirmed.
- **Build-time note**: `_skill_bootstrap.py:49-57` re-execs under the bundled venv python — interpreter swap only, fixed path, no code swap. No NAV relevance.
- **Dependency boundary**: graphifyy/jsonschema are third-party; all NAV-relevant logic above is first-party.

## Completeness

All five assigned inputs (#38–#42) have dispositions; every file in the partition scope was read (scripts, vulnhunter_fix package, clone/access/detect/setup shell scripts, installers, plus the SKILL.md/prompts/templates that define the SKILL-driven Bash flows referenced by inputs #38/#42). Six candidates emitted (VULN-001..006); no input left undispositioned.
