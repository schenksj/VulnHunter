# SG-7 NAV Trace Results — fix shell helpers + installers

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution.
Inputs: #45, #46, #47, #48, #51, #52. Entry points EP-F (`clone_repo.sh`, `check_repo_access.sh`, `setup_worktree.sh`, `detect_mode.sh`) and EP-G (`install.sh`/`install.cmd`/`uninstall.*`).

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Paths relative to repo root unless noted.

## Summary

| Input | Disposition |
|---|---|
| #45 issue-body markers (`issue_intake.py:41-47`) | **CANDIDATE 1** (CWE-290/345, PR-dedup sink) + cross-reference to VULN-SG4-003 (intake/report-staging sinks, already recorded by SG-4) + CROSS-CLASS (INJ, results-dir marker) |
| #46 `clone_repo.sh` args+env | **CANDIDATE 2** (CWE-862, `VULNFIX_SKILL_DIR` → collaborators.json) + **CANDIDATE 3** (CWE-290, `VULNFIX_GH_HOST`, shared with #47) + CROSS-CLASS (INJ, `:44` unquoted `$FORK_TARGET`) |
| #47 `check_repo_access.sh` args+env | **CANDIDATE 3** (CWE-290, `VULNFIX_GH_HOST` → spoofed push-access verdict); `REPO_URL` positional portion SAFE-by-design |
| #48 `setup_worktree.sh` KEY/SLUG/BASE_BRANCH | SAFE for NAV + CROSS-CLASS (INJ, BASE_BRANCH → git refspec/option injection) |
| #51 `install.sh`/`install.cmd` env+path | SAFE for NAV (no NAV-class sink; HOME/USERPROFILE guards fail closed) |
| #52 `detect_mode.sh` env/args | DESIGN-INTENT (operator feature parameters; dispatcher makes no security decision; ambiguity fails closed) + notes for aggregator |

CSRF (CWE-352): no HTTP listeners, no browser sessions, no ambient-cookie authority — every entry point is a local CLI/shell invocation authenticated by the operator's own `gh`/`git` credentials. CSRF class not applicable to any input in this partition.

---

## Input dispositions

### Input #45 — issue-body markers (`vulnhunter-fix/scripts/issue_intake.py:34-42`, extraction at `:56-83`)

Remote-content input: issue authors/editors on the target repo (partition trust level). Three markers extracted by anchored regexes: `vulnfix-key` (16 hex, `:34-36`), `vulnhunt-finding-id` (`VULN-\d{3}`, `:37-39`), `vulnhunt-results-dir` (`[^\s<>]+` — no shape constraint, `:40-42`).

Forward trace:
1. `extract_markers` → `parse_issues.md` Step 2 heredoc (`prompts/parse_issues.md:113-160`) → `.vulnhunter-fix/intake.json` markers (`:143-158`).
2. Join by `vulnfix_key` against findings computed from the staged report — `parse_issues.md` Step 5c coverage check (`:638-647`) and Step 6 work-item join (`:653-676`).
3. **Delivery-side sink (distinct from SG-4's)**: `prompts/deliver.md` Step 3 in-place dedup (`:343-354`): `gh pr list --repo "$OWNER_REPO" --state all --search "$VULNFIX_KEY in:body"` — a body-text match on the 16-hex key decides "update existing PR body / reopen closed PR" vs "create new fix PR" (decision table `:64-67`, in-place rules `:349-354`).

Resource ID Gate (CWE-639) evaluation: the `vulnfix-key` is a bearer-less identifier with **no cryptographic session binding and no provenance check** — its value is `SHA-256(location|primary_cwe|root_cause)[:16]` (`issue_intake.py:183-193`) over fields that are *published verbatim in the issue bodies and report*, so any party who can read the repo can compute and embed a valid key. The intake-side consequences (attacker-forged labeled issue → attacker-authored "Full report:" repo staged as scan ground truth) were already recorded in full by SG-4 as **VULN-SG4-003** (same input #45, sinks `parse_issues.md:140-159`, `:328-439`) — not re-emitted here to avoid double counting.

The sink SG-4 did **not** cover is the PR-dedup decision, which is reachable by a *weaker* attacker (no label/triage rights needed): any GitHub user can open a PR against a public repo whose body contains a planted `<!-- vulnfix-key: <key> -->` marker (keys are world-readable in scanner-posted issue bodies). → **CANDIDATE 1**.

CROSS-CLASS (INJ): the unconstrained `vulnhunt-results-dir` marker value (`issue_intake.py:41`) is re-embedded into PR bodies as marker blocks (`deliver.md:406` requires "all three machine markers per finding, in HTML comments") — a value containing `-->` breaks out of the HTML comment into rendered PR-body content. Content injection into a trusted artifact — INJ class. (The path-traversal consequence in the *verify* flow was recorded by SG-4.)

### Input #46 — `clone_repo.sh` shell args + env (`vulnhunter-fix/scripts/clone_repo.sh:8-26`)

Inputs: `REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix` (argv), `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR` (env). Trust: local/skill-LLM — partition note says treat as untrusted-in-practice (2nd-order: scanned-repo/issue content influencing the skill LLM).

- `REPO_URL` / `TARGET_DIR`: target selection is the fork-mode feature parameter (Gate 0: removing it removes the feature). `gh`/`git` enforce real authorization server-side for every resulting operation; the sed-derived `OWNER_REPO` (`:27`) is quoted at every use (`:44`, `:96`, `:108`). No NAV sink for these two.
- `--fork-org` (`:20`, `:39-41`, `:47-48`): selects the destination org for the fork. Enforced server-side — `gh repo fork --org X` fails unless the operator's account has fork rights in X, so an attacker cannot redirect the fork to an org outside the operator's reach. Not a candidate on its own.
- `VULNFIX_SKILL_DIR` (`:15`): `SKILL_DIR="${VULNFIX_SKILL_DIR:-$(dirname "$0")/..}"` — an env override with **no in-repo setter and no validation** that the resulting path is the installed skill. It sources the collaborator whitelist: `COLLAB_FILE="${SKILL_DIR}/collaborators.json"` (`:61`) → `user = c["username"]`, `role = c.get("role", "write")` → `gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission={role}` (`:68-91`). The `role` value is passed through with no whitelist (doc says admin/write/read; code enforces nothing). An attacker who steers this env var (2nd-order channel) selects both *who* gets granted access to the private fork — which contains a copy of the target repo's source — and *at what permission level* (up to `admin`). This is authorization-scope selection from an unvalidated source plus an unvalidated mass-assignment-style role field. → **CANDIDATE 2**.
- `VULNFIX_GH_HOST` (`:26`): redirects authenticated `gh` calls (`gh repo fork` `:44`; `gh repo edit` `:55`, `:58`) to an arbitrary host. → folded into **CANDIDATE 3** (with #47). Note the inconsistency at `:50`: `gh api user` runs *without* the `GH_HOST` prefix, so the fork login is queried from the default host while the fork was created on `GH_HOST` — a mismatch robustness bug, not itself a NAV finding.

CROSS-CLASS (INJ): `clone_repo.sh:44` — `GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false`: `$FORK_TARGET` (built from `--fork-org`, `:40`) is **unquoted**, so a value with whitespace word-splits into extra `gh` arguments (argument injection into `gh repo fork`). INJ class.

### Input #47 — `check_repo_access.sh` args + env (`vulnhunter-fix/scripts/check_repo_access.sh:8-18`)

- `REPO_URL` positional (`:8`): required (`:?` fails closed), sed-derived `OWNER_REPO` (`:11`) used quoted in `gh api "repos/${OWNER_REPO}"` (`:15`). The whole script exists to check *this* operator-chosen repo — target selection is design intent; the real authorization decision is made by GitHub's API from the operator's token. SAFE-by-design for the positional portion.
- `VULNFIX_GH_HOST` (`:13`): `GH_HOST="$GH_HOST" gh api "repos/${OWNER_REPO}" --jq '.permissions'` (`:15`) — the **push-access verdict** (`HAS_PUSH`, `:20-27`) is sourced from whatever host the env var names. This script is a security check whose output steers the fork-mode dispatch (`prompts/implement.md:149-156`: exit 0 → direct work; exit 1 → `auto_fork_on_no_access` → fork). An attacker-steerable host both (a) spoofs the verdict (`{"permissions":{"push":true}}`) and (b) receives the operator's `gh` credentials on the request when an env token (`GH_TOKEN`/`GITHUB_TOKEN`) is in scope — gh applies env tokens to any `GH_HOST`. → **CANDIDATE 3** (filed jointly with #46's `VULNFIX_GH_HOST` sinks).

### Input #48 — `setup_worktree.sh` KEY / SLUG / BASE_BRANCH (`vulnhunter-fix/scripts/setup_worktree.sh:26-28`)

- **SAFE** for NAV (input #48). `KEY` is validated against `^[0-9a-f]{16}$` (`:32-35`, fail-closed exit 1) before it forms `WT_PATH` (`:41`); `SLUG` is sanitized to `[a-z0-9-]` with empty-result rejection (`:46-51`); `BASE_BRANCH` is used only in quoted `git fetch`/`git worktree add`/`show-ref` invocations (`:106-109`). Resource ID Gate: the worktree/branch identifiers select resources in the operator's own local checkout — single-principal by construction; there is no cross-principal ownership boundary to enforce, and the operator running the script *is* the credential owner. No IDOR/CSRF/authz sink for this input in the NAV class group.
- CROSS-CLASS (INJ): `BASE_BRANCH` is unvalidated and reaches `git -C "$REPO_ROOT" fetch origin "$BASE_BRANCH:$BASE_BRANCH"` (`:107`) and `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` (`:109`) as a single argv element — a value beginning `--` (e.g. `--upload-pack=…`) is parsed by git as an *option*, not a refspec (argument/option injection into git). INJ class.

### Input #51 — `install.sh` / `install.cmd` env + script path (`install.sh:6,11-19`)

- **SAFE** for NAV (input #51). No NAV-class sink exists in the installer surface: no network listeners, no sessions, no cross-principal resource selection. The `HOME` guard fails closed (`install.sh:6-9`, `uninstall.sh:7-10`; `USERPROFILE` equivalents `install.cmd:7-10`, `uninstall.cmd:7-10`) — an unset HOME/USERPROFILE refuses to run rather than degenerating the `rm -rf`/`rmdir` destinations (`install.sh:55,118`, `uninstall.sh:25`, `install.cmd:58,100`, `uninstall.cmd:20`). Destination names are fixed literals (`vulnhunt`, `vulnhunt-fix-verify`, `vulnhunter-fix` — `install.sh:80-84`) — HOME only selects the parent dir, which is the operator's own environment by design (local trust; partition: attacker does not control operator environment). The `.installed-from` provenance note (`install.sh:126`) is written from the local checkout's `git rev-parse HEAD`, not from any #51 input. `pip install` of pinned deps from PyPI (`install.sh:19,58-63`) is a supply-chain consideration, not a NAV-class sink, and no attacker-controlled input reaches it.
- The `rm -rf`-of-skill-dirs sinks are path-manipulation surfaces (INJ group) but are driven by the operator's own `HOME`/`USERPROFILE` (local trust per the threat model), so they are not attacker-reachable through this input.

### Input #52 — `detect_mode.sh` env + args (`vulnhunter-fix/scripts/detect_mode.sh:41-42`)

- **DESIGN-INTENT** (input #52). `TARGET_REPO`/`RESULTS_PATH` are the fork-mode feature parameters the operator supplies at invocation (SKILL.md mode=none → `AskUserQuestion`, `SKILL.md:80-86`; dispatch at `SKILL.md:44-49`). Gate 0 decision test: removing them removes the fork mode entirely. The script itself is a pure dispatcher that makes no security decision: it reads env/positionals (`:41-42`), classifies CWD (`:44-98`), and prints one mode line; ambiguity fails **closed** (exit 2, `:116-119`), absence falls to `mode=none` → caller prompts (`:131`). No NAV-class sink inside the script.
- Note for aggregator (not a candidate under #52 — driver is the operator's own `origin` remote, not this input): the host classification pattern `github.com|*.github.com|github.*` (`:73`) accepts any attacker-registerable domain beginning `github.` as a GitHub Enterprise host, so a checkout whose `origin` is `https://github.evil.example/o/r` dispatches `mode=in_place owner_repo=o/r`, after which `gh` calls go to the default host while `git push` goes to `origin` — a cross-target confusion. Same weak-glob weakness SG-4 flagged at `parse_issues.md:387`. Mitigated by the fact that the operator chose the checkout (local trust).
- Note for aggregator (out of my file scope — sink lives in `prompts/`): the `results=<path>` field this script emits is consumed at `parse_issues.md:27-36` (Step 0), which clones an **arbitrary git URL** from `RESULTS_PATH` with no host allowlist — unlike the parallel `Full report:` staging at `parse_issues.md:373-393`, which does allowlist. The trust-gap family is recorded under SG-4's VULN-SG4-003.

---

## Candidates

#### [VULN-SG7-001] Spoofable `vulnfix-key` marker in PR bodies hijacks or suppresses security-fix delivery via the dedup decision (CWE-290 / CWE-345)
- **Input**: #45 — `vulnfix-key` marker extracted from issue bodies (`vulnhunter-fix/scripts/issue_intake.py:34-36, 80`); reaches the delivery dedup sink through `intake.json` → `work.json`.
- **Class**: CWE-290 (Authentication Bypass by Spoofing) / CWE-345 (Insufficient Verification of Data Authenticity) — security-signal spoofing: a forgeable provenance marker drives a trust decision.
- **Severity**: Medium
- **Location**: sink `vulnhunter-fix/prompts/deliver.md:343-354` (in-place Step 3 dedup: `gh pr list --repo "$OWNER_REPO" --state all --search "$VULNFIX_KEY in:body"`; decision "update existing PR / reopen closed PR / skip creation" at `:64-67` and `:349-354`). Marker source `issue_intake.py:34-36`; key derivability `issue_intake.py:183-193`.
- **Gate 0 (intended behavior?)**: Not dismissible. Acting on markers is the flow's purpose, but the dedup decision treats a *body-text match* as proof an existing artifact is this pipeline's prior delivery. The NAV Gate 0 exemption for identity/security-signal spoofing applies: the trust binding is broken regardless of the surrounding operation being intended.
- **Gate 1 (reachable?)**: Yes — `deliver.md` Step 3 runs in every in-place delivery (Phase 5, SKILL.md:336-338); `issue_intake.py` is imported by the parse phase (`parse_issues.md:116`) and covered by `tests/test_issue_intake.py`.
- **Gate 2a (attacker-controlled?)**: Yes, and by the *weakest* attacker in this partition: the key is `SHA-256(location|primary_cwe|root_cause)[:16]` over fields published verbatim in world-readable issue bodies and reports — any GitHub user can compute it and embed it in a PR body. Opening a PR against a public repo requires no label, triage, or write access; `gh pr list --state all` includes external-contributor PRs.
- **Gate 2b (sanitization?)**: None. The search matches body text anywhere in any PR; there is no authorship check, no verification the matching PR was created by this pipeline, and no binding of the marker to an authenticated principal. The 16-hex shape constraint provides zero authenticity (the value is derived from public data by design).
- **Gate 3 (new capability?)**: An external, unprivileged GitHub user gains control over the *artifact that carries the security fix*: the skill skips creating the fix PR and instead updates (open) or reopens (closed) the attacker's PR, overwriting its body with the cluster PR body while the attacker retains authorship, head-branch control, and the ability to further edit or close it. The fix commits sit on a pushed branch with no legitimate PR reviewing them — remediation is suppressed or misdirected, and a repo mutation (reopen) is driven by outsider content. The attacker cannot otherwise make the operator's tooling reopen/adopt an arbitrary PR.
- **Entry Point**: `/vulnhunter-fix` in-place flow, Phase 5 delivery (EP-F-adjacent consumer of #45).
- **Data Flow**: issue body (remote, world-readable) → `extract_markers` (`issue_intake.py:64-83`) → `intake.json` (`parse_issues.md:143-158`) → `work.json` join (`parse_issues.md:653-676`) → `for VULNFIX_KEY in $(jq -r '.items[].finding.vulnfix_key' .vulnhunter-fix/work.json)` → `gh pr list --search "$VULNFIX_KEY in:body"` (`deliver.md:346-349`) → update/reopen-instead-of-create decision (`deliver.md:349-354`, `:64-67`).
- **Root Cause**: The dedup logic authenticates prior deliveries by a bearer-less, publicly-computable marker found in arbitrary PR body text, with no check that the matching PR belongs to this pipeline.
- **Exploitability**: Single request (open a PR whose body embeds the target finding's key — publicly readable from the scanner's own issue), public target repo, no special access. Requires a subsequent `/vulnhunter-fix` delivery run on that repo.
- **Fix direction**: restrict the dedup search to PRs authored by the scanner/bot identity or created by the skill itself (e.g., record created PR numbers in `.vulnhunter-fix/` state and match on those), or bind markers to a signed value verifiable in-process; fail to *create* when a match's provenance cannot be established.

#### [VULN-SG7-002] `VULNFIX_SKILL_DIR` env override sources the fork collaborator whitelist from an unvalidated path; role field passes through unvalidated (CWE-862)
- **Input**: #46 — `VULNFIX_SKILL_DIR` env (and the `--fork-org` argv shaping the fork target) read at `vulnhunter-fix/scripts/clone_repo.sh:15`.
- **Class**: CWE-862 (Missing Authorization) — authorization-scope selection from an unvalidated source, with an unvalidated role field (parameter/mass-assignment flavor).
- **Severity**: Low (2nd-order precondition — see Gate 2a; impact if achieved is a write/admin grant on a private fork containing target-repo source)
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:15` (env override), `:61` (`COLLAB_FILE="${SKILL_DIR}/collaborators.json"`), `:68-91` (grant loop: `user = c["username"]`, `role = c.get("role", "write")`, `gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission={role}`).
- **Gate 0 (intended behavior?)**: Reading a collaborator whitelist from the skill directory is intended; honoring an env override that repoints it anywhere on disk, with no check that the file belongs to the installed skill, is not. (The same grant logic is duplicated in `prompts/deliver.md:34-47`.)
- **Gate 1 (reachable?)**: Yes — `clone_repo.sh --fork` is the fork-mode setup step (`prompts/implement.md:160`, SKILL.md:355); the collaborator grant block runs on every fork creation when the file exists (`:62`).
- **Gate 2a (attacker-controlled?)**: Conditionally. `VULNFIX_SKILL_DIR` has **no setter anywhere in the skill flow** (grep across `vulnhunter-fix/` finds no exporter), so the realistic channel is the partition's declared 2nd-order vector: scanned-repo/issue content influencing the skill LLM that constructs the Bash invocation (partition note: "#46-48 … treat as untrusted-in-practice"). The default (`$(dirname "$0")/..`, the installed, operator-owned skill dir) is trusted.
- **Gate 2b (sanitization?)**: None. The env var is honored unconditionally; the JSON's `role` is passed to `-f permission=` with no whitelist (documented valid roles admin/write/read are not enforced — an `admin` grant is accepted); `username` is interpolated into the API path. The Python heredoc deliberately passes values via argv to avoid code injection (`:64-67` comment) — injection is handled, *authorization is not*.
- **Gate 3 (new capability?)**: If steered, the attacker selects the grant list and level: attacker-chosen usernames receive write/admin access to the private fork, which holds a copy of the target repo's source. Absent this input, the attacker has no path to influence who is granted fork access. Precondition weakness (2nd-order env steering) is why this is Low rather than higher.
- **Entry Point**: fork-mode `/vulnhunter-fix` (EP-F, `clone_repo.sh --fork`).
- **Data Flow**: env `VULNFIX_SKILL_DIR` → `SKILL_DIR` (`clone_repo.sh:15`) → `COLLAB_FILE` (`:61`) → `json.load` → `user`/`role` (`:77-78`) → `gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission={role}` (`:80-87`) → grant lands on the private fork of the target repo.
- **Root Cause**: An authorization policy file (collaborator whitelist + roles) is loaded from a path selected by an environment override, with no validation binding it to the trusted install location and no role whitelist.
- **Exploitability**: Requires the 2nd-order LLM-steering precondition (or a compromised local env); then a single fork-mode run grants the attacker access. Practical exploitability is low but nonzero within the declared threat model.
- **Fix direction**: drop the env override or validate that the resolved `SKILL_DIR` matches the running script's install root; enforce the admin/write/read role whitelist before the PUT.

#### [VULN-SG7-003] `VULNFIX_GH_HOST` redirects authenticated `gh` calls to an arbitrary host — push-access verdict and fork operations sourced from attacker-steerable infrastructure (CWE-290 security signal spoofing)
- **Input**: #47 — `VULNFIX_GH_HOST` env (`vulnhunter-fix/scripts/check_repo_access.sh:13`) and #46 — same env (`vulnhunter-fix/scripts/clone_repo.sh:26`). (One root cause, two scripts; per-file sinks listed — fixes are per-script.)
- **Class**: CWE-290 (Authentication Bypass by Spoofing) — a security check's verdict and mutation calls are sourced from a host chosen by unvalidated input; credential-forwarding aspect (CWE-441 flavor) noted below.
- **Severity**: Low (2nd-order precondition; verdict spoof alone has bounded downstream effect because `git push` re-enforces real authorization — but no codebase-visible defense exists, per the no-speculated-defenses rule)
- **Location**: `check_repo_access.sh:13-27` (verdict: `gh api "repos/${OWNER_REPO}" --jq '.permissions'` → `HAS_PUSH` → exit 0/1) consumed by `prompts/implement.md:149-156`; `clone_repo.sh:26,44` (`gh repo fork`), `:55,58` (`gh repo edit` visibility/issues) on the redirected host.
- **Gate 0 (intended behavior?)**: Supporting GitHub Enterprise via a host override is intended (README.md:111, SKILL.md:389); honoring the override in a *security verdict* without any allowlist/validation is not the designed trust property of an access check.
- **Gate 1 (reachable?)**: Yes — both scripts are the documented fork-mode steps (`implement.md:151,160`); the env read is unconditional at `check_repo_access.sh:13` and `clone_repo.sh:26`.
- **Gate 2a (attacker-controlled?)**: Same 2nd-order channel as VULN-SG7-002: nothing in the skill sets `VULNFIX_GH_HOST` from remote content, but the partition's threat model treats skill-LLM-supplied env as untrusted-in-practice, and `config.json` (`github.host`) is a trusted default only. `gh` applies environment tokens (`GH_TOKEN`/`GITHUB_TOKEN`) to *any* `GH_HOST` value.
- **Gate 2b (sanitization?)**: None — the value is passed through verbatim as `GH_HOST` to `gh` with no host allowlist (contrast the deliberate publish-host allowlist the same skill applies to issue-derived URLs at `parse_issues.md:386-393` — that discipline is absent here).
- **Gate 3 (new capability?)**: (a) The push-access verdict — a security signal that steers direct-vs-fork dispatch — becomes attacker-authored (`{"permissions":{"push":true}}` from the redirected host); downstream `git push` still fails on real credentials, so the verdict spoof alone yields flow confusion rather than unauthorized writes. (b) When an env token is in scope, the `Authorization` header (the operator's GitHub credential) is transmitted to the attacker-chosen host — an outbound exfil channel that otherwise does not exist. Recorded at Low because (a) is bounded and (b) depends on the env-token deployment shape; Phase 2b should adjudicate.
- **Entry Point**: fork-mode `/vulnhunter-fix` (EP-F, `check_repo_access.sh` then `clone_repo.sh`).
- **Data Flow**: env `VULNFIX_GH_HOST` → `GH_HOST` (`check_repo_access.sh:13` / `clone_repo.sh:26`) → `GH_HOST="$GH_HOST" gh api "repos/${OWNER_REPO}"` (`check_repo_access.sh:15`) / `GH_HOST="$GH_HOST" gh repo fork …` (`clone_repo.sh:44`) → request + operator credential sent to attacker-chosen host → response authors the verdict (`:20-27`) and fork state.
- **Root Cause**: A host override is consumed by security-relevant `gh` calls without validation, so the party choosing the env var also chooses who answers the authorization question.
- **Exploitability**: Requires the 2nd-order env-steering precondition (or a hostile local environment); single-step thereafter. Note `clone_repo.sh:96,108` hardcodes the actual `git clone` to `https://github.com/…`, which partially contains the redirect's downstream effect.
- **Fix direction**: validate `VULNFIX_GH_HOST` against the operator-configured GHE host (config.json `github.host`) or the URL's own host before use; never let a free-form env value silently re-point authenticated API calls.

---

## Cross-class flags (input reaches a non-NAV sink)

| Input | Sink | Suspected class |
|---|---|---|
| #46 | `clone_repo.sh:44` — unquoted `$FORK_TARGET` (from `--fork-org`) word-splits into extra `gh repo fork` arguments (argument injection) | INJ |
| #47 | `check_repo_access.sh:15` — `OWNER_REPO` derived by sed from `REPO_URL` and interpolated into the `gh api` path (quoted; shape unconstrained) | INJ |
| #48 | `setup_worktree.sh:107,109` — `BASE_BRANCH` as a single argv element beginning `--` is parsed by git as an option (e.g. `--upload-pack=`), not a refspec | INJ |
| #45 | `issue_intake.py:41` — unconstrained `vulnhunt-results-dir` marker re-embedded in PR-body HTML comments (`deliver.md:406`); `-->` breaks out of the comment into rendered content | INJ |

---

## Mandatory post-trace audits

**Absent-input analysis (fail-open/fail-closed):**
- #45 markers absent/malformed → `MarkerExtractionError` → issue skipped with warning (`issue_intake.py:71-77`, `parse_issues.md:124-126`); zero usable issues → exit 1 (`parse_issues.md:137-139`). Fails closed. (An attacker with write access *removing* markers suppresses that finding from the run — but a write-access attacker can already close the issue outright, so no new capability; not emitted.)
- #46: `REPO_URL`/`TARGET_DIR` required (`clone_repo.sh:8-9`, `:?` fails closed); `VULNFIX_SKILL_DIR` absent → trusted script-relative default (`:15`); `VULNFIX_GH_HOST` absent → `github.com` (`:26`); fork flags absent → plain clone. Fails closed.
- #47: `REPO_URL` required (`:8`); `gh api` failure → error + exit 1 (`:15-18`); `HAS_PUSH` empty/None → not `"True"` → exit 1 (`:20-27`). Fails closed.
- #48: `KEY` required + 16-hex validated (`:26,32-35`); `SLUG` required, sanitized-to-empty rejected (`:47-50`); `BASE_BRANCH` absent → locally derived default chain (`:70-84`). Fails closed.
- #51: `HOME` absent → refuse to run (`install.sh:6-9`); `USERPROFILE` absent → refuse (`install.cmd:7-10`, `uninstall.cmd:7-10`). Fails closed.
- #52: no args + not in a repo → `mode=none` → caller prompts (`detect_mode.sh:131`); both signals present in a checkout → exit 2 ambiguous (`:116-119`). Fails closed.
- No CVB (CWE-306 conditional validation bypass) findings: every gate in the partition fails closed on absent input.

**Authentication branch enumeration:** no multi-auth endpoints exist (CLI/shell only, no network listeners). Single credential branch per dependency: the operator's `gh` token for all GitHub mutations; `git` for pushes. No alternate/weaker credential branch, no query-param auth, no unauthenticated fallback. The `GH_HOST` env override (VULN-SG7-003) is the only host/authority-selection branch, and it is unvalidated.

**Authorization helper coverage audit:** no route/controller layer exists. The authorization-helper analog is `check_repo_access.sh`, invoked before cloning in fork mode (`implement.md:149-156`) and backed by SKILL.md Step 1b (`gh auth status`, `gh api user`, `gh repo view`, SKILL.md:149-158) — sequencing is prompt-enforced, but every actual mutation (`gh repo fork`, `gh repo edit`, collaborator PUT, `git push`, `gh pr create`) is independently authorized server-side by the operator's credentials, so no sibling-handler gap exists. The one structural gap — `clone_repo.sh` granting collaborator access from an unvalidated policy file — is emitted as VULN-SG7-002. URL path conventions are not relied on for auth anywhere.

**Severity floors:** no network-exposed management/admin/debug endpoints exist in this partition (local CLI threat surface); the NAV unauthenticated-endpoint floor does not trigger.

**Inventory completeness:** all 6 assigned inputs (#45, #46, #47, #48, #51, #52) have dispositions recorded above.
