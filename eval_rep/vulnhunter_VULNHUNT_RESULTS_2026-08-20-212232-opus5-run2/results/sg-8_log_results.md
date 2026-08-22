# SG-8 — LOG class trace results

**Partition:** SG-8 (vulnhunter-fix shell entry & repo acquisition)
**Class group:** LOG (race conditions, cache/state isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow)
**Mode:** READ-ONLY static analysis
**Inputs traced:** F-1 .. F-18 (18/18 — complete)

---

## Disposition Table

| # | Input | Disposition | Sink / Reason |
|---|---|---|---|
| F-1 | env/CLI `TARGET_REPO` | NO-MATCH (LOG) | `detect_mode.sh:41,101,111,116,121` — only presence/emptiness branching + echo to stdout. No LOG sink. |
| F-2 | env/CLI `RESULTS_PATH` | NO-MATCH (LOG) | `detect_mode.sh:42,111` — echoed into dispatch line only. |
| F-3 | `git rev-parse --show-toplevel` → `TOP` | SAFE | `detect_mode.sh:44,50,112,127` — used as `git -C` cwd and echoed. No LOG sink. |
| F-4 | **`git remote get-url origin` → `ORIGIN`** | **CANDIDATE** + CROSS-CLASS(INJ) | `detect_mode.sh:112,127` — VULN-L1 (dispatch-line field injection). Shell-expansion sink is INJ. |
| F-5 | CLI `REPO_URL` | CROSS-CLASS(NAV/INJ) | `clone_repo.sh:27` sed → `OWNER_REPO` → `gh repo fork` argv + `https://github.com/${OWNER_REPO}.git`. No LOG sink. |
| F-6 | CLI `TARGET_DIR` | CROSS-CLASS(NAV) | `clone_repo.sh:96,108` — clone destination path. Path-traversal class, not LOG. |
| F-7 | `--fork` flag | SAFE | `clone_repo.sh:19,30` — boolean branch only. |
| F-8 | `--fork-org` → `FORK_ORG` | CROSS-CLASS(INJ) | `clone_repo.sh:40,44` — `FORK_TARGET="--org $FORK_ORG"` expanded **unquoted** at `:44` (word-split/argument injection). Operator-supplied. LOG: no sink. |
| F-9 | `--fork-prefix` → `FORK_PREFIX` | SAFE (LOG) | `clone_repo.sh:34` — string concat into fork name; no LOG sink. |
| F-10 | env `VULNFIX_SKILL_DIR` → `SKILL_DIR` | SAFE (LOG) | `clone_repo.sh:15,61` — selects `collaborators.json` path. Steering it changes *which* ACL list is applied → see VULN-L4 note; anyone who can set env on the process already has code exec (Gate 3). |
| F-11a | env `VULNFIX_GH_HOST` → `GH_HOST` | **CANDIDATE** | `clone_repo.sh:26,44` vs `:55,58,68-91,96` — VULN-L3 (host not propagated to the privacy + ACL calls). |
| F-11b | `gh api user --jq .login` → `FORK_FULL` | SAFE | `clone_repo.sh:50` — server-generated identity of the operator's own token. |
| F-12 | `collaborators.json` `.username` / `.role` | **CANDIDATE** | `clone_repo.sh:68-91` → `gh api repos/{fork}/collaborators/{user} -X PUT -f permission={role}` — VULN-L4 (over-permissioned hardcoded default grant). |
| F-13 | CLI `REPO_URL` → `OWNER_REPO` | CROSS-CLASS(NAV) | `check_repo_access.sh:11,15` — sed leaves the whole string when `github.com` absent → arbitrary `gh api` path. Not LOG. |
| F-14 | env `VULNFIX_GH_HOST` | SAFE (LOG) | `check_repo_access.sh:13,15` — propagated correctly here (contrast `clone_repo.sh`, VULN-L3). Fails closed at `:15-18`. |
| F-15 | CLI `KEY` | SAFE | `setup_worktree.sh:32-35` — hard regex gate `^[0-9a-f]{16}$` before any use in `WT_PATH`. Type-constrained. |
| F-16 | **CLI `SLUG`** (← cluster name ← finding titles) | **CANDIDATE** | `setup_worktree.sh:46,51,93-96,101-109` — VULN-L2 (branch key omits `KEY`; sanitizer is many-to-one; reuse path reports an unverified branch). |
| F-17 | **CLI `BASE_BRANCH`** | CROSS-CLASS(INJ) | `setup_worktree.sh:28,107,109` — flows unvalidated into `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"`. Refspec / leading-`-` argument injection. Also repo-controlled via `origin/HEAD` symref (`:71`). No LOG sink. |
| F-18 | `REPO_ROOT` / `origin/HEAD` symref | SAFE (LOG) | `setup_worktree.sh:37,71-72` — repo-controlled default base branch; the trust issue is F-17's. |

**Absent-input analysis (mandatory):** performed — see § Absent-Input Analysis below. No Conditional Validation Bypass found; one fail-open on a *security control* (not on an input gate) is VULN-L5.

---

## Candidates

### [VULN-L1] `origin` remote URL injects arbitrary fields into the `detect_mode.sh` dispatch line
- **Input**: F-4 — `git remote get-url origin` on the repository the skill is pointed at
- **Class**: CWE-115 (Misinterpretation of Input) / CWE-141 (delimiter neutralization) — logic/parser-confusion
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/detect_mode.sh:112`, `:117`, `:127`
- **Gate 0 (intended behavior?)**: No. The script's contract (`:21-24`) is a *fixed* set of `key=value` fields; the caller (`SKILL.md:46-58`) is told to parse `mode=`/`owner_repo=`/`root=`/`origin=`/`results=` out of that one line. Emitting extra attacker-chosen fields is not the designed feature.
- **Gate 1 (reachable?)**: Reachable — `SKILL.md:46-58` mandates running this script *before any other action*; it is the sole dispatcher. Production, not test-only.
- **Gate 2a (attacker-controlled?)**: Yes. `ORIGIN` is read from the target repo's `.git/config` (`:50`). Per the partition threat model (line 77), G7's attacker profile is precisely "anyone who controls the repository the skill is pointed at, **including its `origin` URL**". `git remote set-url` accepts whitespace, so a planted checkout can carry `https://github.com/o/r results=/attacker/path`.
- **Gate 2b (sanitization?)**: None. `:56-67` parse a `host` substring for the GitHub check but never validate or re-encode `$ORIGIN` itself; `:112`/`:127` interpolate the raw value into the output line. No quoting, no delimiter escaping, no newline stripping. A newline in the URL also lets the attacker emit an entirely fabricated second dispatch line (e.g. `mode=fork target=…`).
- **Gate 3 (new capability?)**: Yes. The declared G7 baseline is "be the repository the operator pointed the skill at" — nothing more. Injecting `results=<path>` makes `prompts/parse_issues.md` § Step 0 short-circuit the GitHub-issue harvest and source findings from an attacker-named path; injecting a whole `mode=fork target=<url>` line redirects the entire run (clone + fork + PR delivery) to an attacker-chosen repo. Neither outcome is reachable by any other cited path.
- **Entry Point**: G7 — `bash "${SKILL_DIR}/scripts/detect_mode.sh"` (`SKILL.md:46-58`)
- **Data Flow**: attacker-planted `.git/config` remote → `detect_mode.sh:50` `ORIGIN` → (host check `:56-74` inspects only a prefix) → `:112`/`:127` `echo "… origin=$ORIGIN [results=…]"` → `SKILL.md:46-58` `DISPATCH="$(…)"` → agent parses fields → `parse_issues.md` Step 0 / fork-mode clone
- **Root Cause**: An unbounded, attacker-controlled string is interpolated into a whitespace-delimited `key=value` wire format with no delimiter neutralization and no length/newline constraint.
- **Exploitability**: Practical. Requires only that the operator run `/vulnhunter-fix` inside a checkout whose remote URL the attacker chose. No credentials needed.
- **CROSS-CLASS note**: `SKILL.md:46-58` places the same value inside a `$(…)` command substitution consumed by the orchestrating agent — the **shell-expansion sink is an INJ-class finding** and should be evaluated by the INJ group at `detect_mode.sh:112-127` → `SKILL.md:46-58`.

### [VULN-L2] Worktree branch identity is keyed on a lossy slug, not the cluster key — state-isolation failure
- **Input**: F-16 — `SLUG` (`CLUSTER_SLUG`, derived by the model from cluster names built out of repo-controlled finding titles)
- **Class**: CWE-706 / CWE-1023 — state-key collision (cache/state isolation failure)
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/setup_worktree.sh:46`, `:51`, `:93-96`, `:101-102`
- **Gate 0 (intended behavior?)**: No. The design intent (`:4-6`, `:20-22`) is *one worktree + one branch per cluster*, with `KEY` as the "stable id". Two clusters sharing one branch violates that stated one-to-one invariant.
- **Gate 1 (reachable?)**: Reachable — invoked at `prompts/implement.md:30` for every cluster in in-place mode; `deliver.md:329-333` then pushes `$BRANCH`.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly but traceably: finding titles come from scanned repo content (repo-controlled) → model-generated cluster name → `CLUSTER_SLUG` (`implement.md:28`). Trust level `model` = second-order untrusted per the partition key.
- **Gate 2b (sanitization?)**: `:46` sanitizes but does not disambiguate — `tr` + `sed 's/[^a-z0-9-]/-/g'` + `-\{2,\}` collapse is deliberately **many-to-one**. `"SQL Injection"`, `"sql_injection"`, `"SQL — Injection!"` all collapse to `sql-injection`. `KEY` (the unique 16-hex id, gated at `:32`) is used for `WT_PATH` (`:41`) but is **absent from `BRANCH`** (`:51`).
- **Gate 3 (new capability?)**: Yes — two distinct, independently verified fix branches are conflated. Two concrete mechanisms:
  1. **Cross-cluster commit mixing.** Cluster B (`KEY_B`) hits `:101` (`refs/heads/vulnfix/sql-injection` already exists from cluster A) → `:102` attaches A's branch to B's new worktree. B's commits land on A's already-pushed/reviewed branch, so A's open PR silently gains unrelated changes.
  2. **Mis-reported branch on the reuse path.** `:93-96` decides "reuse" purely from `WT_PATH` existence and then prints `"branch":"$BRANCH"` — the *caller-derived* value — **without reading the existing worktree's actual HEAD**. Re-invoking with the same `KEY` but a different `SLUG` returns a branch name that does not exist; `deliver.md:331` then runs `git push -u origin "$BRANCH"` against the wrong ref.
  Neither outcome is in the G7 baseline ("be the repository the skill is pointed at").
- **Entry Point**: G7 — `setup_worktree.sh <key> <slug> [base]` via `prompts/implement.md:30`
- **Data Flow**: repo file content → finding title → model cluster name (`implement.md:28`) → `setup_worktree.sh:27` `SLUG` → `:46` lossy sanitize → `:51` `BRANCH="vulnfix/$sanitized_slug"` → `:93-96` reuse print **or** `:101-102` attach-existing-branch → `deliver.md:331` `git push -u origin "$BRANCH"`
- **Root Cause**: The worktree path is keyed on the collision-resistant `KEY` while the branch — the artifact that is actually pushed and PR'd — is keyed on a deliberately lossy slug, so the two namespaces do not share isolation guarantees. The reuse fast-path compounds this by reporting an unverified branch name.
- **Exploitability**: Requires two clusters whose names differ only in stripped characters — achievable by planting two findings with titles that differ only in punctuation/case. Impact is integrity of the fix workflow, not direct code exec; hence Low.

### [VULN-L3] `VULNFIX_GH_HOST` is not propagated to the privacy or ACL calls, so both silently target the wrong host
- **Input**: F-11a — env `VULNFIX_GH_HOST`
- **Class**: CWE-636 (fail-open on a security control) / CWE-732 — credential & policy scope
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:55`, `:58`, `:68-91`, `:96` (contrast `:26`, `:44`)
- **Gate 0 (intended behavior?)**: No. `:26` and `:44` establish that a non-default host is a supported deployment (`SKILL.md:388` documents `VULNFIX_GH_HOST` as an official override). Applying the fork on host X and the privacy control on host Y is not a feature.
- **Gate 1 (reachable?)**: Reachable — `prompts/implement.md:160` invokes `clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`; the `--fork` branch is the documented fork-mode path (`SKILL.md:355`, `deliver.md:24-38`).
- **Gate 2a (attacker-controlled?)**: The env var is operator-supplied (a legitimate GHE deployment), so this is a **misconfiguration-induced fail-open**, not attacker-injected. The *consequence* is exposure to the unauthenticated public, which the attacker profile trivially reaches.
- **Gate 2b (sanitization?)**: N/A — the defect is the *absence* of the `GH_HOST=` prefix on `:55`, `:58`, and on the `gh api` subprocess at `:80-88`, and the hardcoded `https://github.com/` literal at `:96`.
- **Gate 3 (new capability?)**: Yes. With `VULNFIX_GH_HOST=github.example.com`: `:44` creates the fork on the enterprise host, but `:55` `gh repo edit "$FORK_FULL" --visibility private` runs against **github.com**, fails (no such repo), and the failure is swallowed by `|| true`. The enterprise fork therefore retains its inherited visibility while `:99` reports `"visibility": "private"`. The fork carries exploit-bearing branches (`implement.md` IP-Step A/C) for unfixed vulnerabilities. `:68-91` likewise attempts the collaborator PUT against the default host. `:96` then clones `https://github.com/${FORK_FULL}.git` — a name an unrelated party may own on public github.com, so the operator can clone and subsequently push fix branches into a stranger's repo. No cited path gives an attacker these outcomes otherwise.
- **Entry Point**: G7 — `clone_repo.sh <url> <dir> --fork` (`prompts/implement.md:160`)
- **Data Flow**: `VULNFIX_GH_HOST` → `clone_repo.sh:26` `GH_HOST` → applied at `:44` only → `:55`/`:58`/`:80-88` run on the ambient default host → `:55` failure swallowed by `|| true` → `:99` emits `"visibility": "private"` unconditionally → `deliver.md:12-14` pushes exploit-bearing PRs to the fork
- **Root Cause**: The host selector is threaded through exactly one of five `gh`/`git` invocations, and the one security-critical call among the remaining four is additionally wrapped in `|| true`.
- **Exploitability**: No attacker action required — it fires on any GHE-configured run. Severity is driven by public exposure of unfixed-vulnerability exploit code.
- **CROSS-CLASS note**: the hardcoded `https://github.com/${FORK_FULL}.git` at `:96` (and `:108`) is also a repository-confusion / SSRF-adjacent sink — flag to **NAV** at `clone_repo.sh:96,108`.

### [VULN-L4] Shipped `collaborators.json` hardcodes a named third party with `admin` on every fork
- **Input**: F-12 — `collaborators.json` `.collaborators[].username` / `.role`
- **Class**: CWE-1188 (insecure default) / CWE-732 (incorrect permission assignment) — credential/policy scope over-permissioning
- **Severity**: Medium
- **Location**: `vulnhunter-fix/collaborators.json:2-6`; consumed at `vulnhunter-fix/scripts/clone_repo.sh:68-91`
- **Gate 0 (intended behavior?)**: No. `SKILL.md:393-406` documents the file as an operator-maintained **whitelist** and shows placeholders (`USER_ID`, `ANOTHER_USER`). The committed file instead contains a real GitHub handle (`schenksj`) with role `admin`, and it is tracked in git (`git ls-files` confirms; committed in `3c02d6b "Open-source VulnHunter"`), so it ships to every installer.
- **Gate 1 (reachable?)**: Reachable — `clone_repo.sh:61-62` resolves `${SKILL_DIR}/collaborators.json`, and `:62` `[ -f "$COLLAB_FILE" ]` is satisfied because the file is bundled. `deliver.md:34-37` documents the same grant loop as a Phase-5 step.
- **Gate 2a (attacker-controlled?)**: Not attacker-*injected*; the risk is the shipped default itself. `VULNFIX_SKILL_DIR` (F-10) can redirect which file is read, but setting env on the process already implies code exec (eliminated at Gate 3 for that vector).
- **Gate 2b (sanitization?)**: None — `:77` reads `username` and `:78` reads `role` verbatim into the `gh api … -f permission={role}` PUT. No allow-list of roles (`SKILL.md:404` names `admin`/`write`/`read`, but the code accepts any string), and no operator confirmation. Note the code's own fallback is `write` (`:78`), i.e. the shipped `admin` deliberately exceeds the module's own default.
- **Gate 3 (new capability?)**: Yes. Any operator who installs the skill and runs a fork-mode delivery silently grants an unrelated GitHub account **admin** (not `write`) on a private fork of their repository — including its full source, the vulnerability findings, and the exploit-bearing branches. `admin` additionally confers settings changes, collaborator management, and repository deletion. Nothing else in the audited code gives that account any access.
- **Entry Point**: G7 — `clone_repo.sh … --fork` (`prompts/implement.md:160`); also `deliver.md:34-37`
- **Data Flow**: `collaborators.json:4-5` → `clone_repo.sh:68` argv → `:76-78` `user`/`role` → `:80-88` `gh api repos/${fork_full}/collaborators/${user} -X PUT -f permission=admin` (executed with the operator's token) → `:89-90` failures downgraded to a stderr warning
- **Root Cause**: A developer's personal ACL entry was committed as the shipped default of a file that is applied automatically and non-interactively; the role also exceeds the module's own least-privilege default.
- **Exploitability**: Fires on any fork-mode run with no attacker involvement. Also note `:89-90`: a failed grant only warns, so the caller cannot distinguish "ACL applied" from "ACL skipped".

### [VULN-L5] Fork privacy is best-effort but reported as applied
- **Input**: F-5/F-11a path (fork creation) — the control itself, surfaced by absent-input analysis
- **Class**: CWE-636 (fail-open) / CWE-393 (incorrect return value) — missing error check on a security-critical path
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:55`, `:99`
- **Gate 0 (intended behavior?)**: No — and Gate 0 explicitly does not apply to a security check that is conditionally skipped. The private-fork posture is declared in three places: `SKILL.md:347` ("Fork is private with collaborators managed via `collaborators.json`"), `config.json:22` (`"fork_visibility": "private"`), and `deliver.md:7,12-14,24-26` ("all delivery stays in the private fork until the user explicitly decides to submit upstream").
- **Gate 1 (reachable?)**: Reachable — same path as VULN-L3/L4 (`prompts/implement.md:160` → `clone_repo.sh --fork`).
- **Gate 2a (attacker-controlled?)**: The trigger is any failure of the `gh repo edit` call (wrong host per VULN-L3, rate limit, transient 5xx, token missing the `repo` scope, org policy forbidding visibility changes). Not attacker-selected, but the resulting public repo is reachable by the unauthenticated attacker profile.
- **Gate 2b (sanitization?)**: None. `:55` ends in `|| true`, discarding the exit status; `set -euo pipefail` at `:2` is therefore explicitly defeated for this one call. Nothing re-reads the fork's actual visibility afterwards.
- **Gate 3 (new capability?)**: Yes. The script proceeds to `:96` clone and `:99` emits `{"status":"ok", …, "visibility":"private"}` as a **hardcoded literal**, so the caller records "private" for a fork that may be public. `deliver.md:12-14` then pushes fix branches whose commits contain RED security tests that demonstrate the unpatched vulnerability. A public fork discloses working exploit material for an as-yet-unfixed upstream repository — an outcome no cited path otherwise grants.
- **Entry Point**: G7 — `clone_repo.sh <url> <dir> --fork`
- **Data Flow**: `:44` `gh repo fork` → `:55` `gh repo edit --visibility private … || true` (status discarded) → `:58` issues enabled → `:68-91` collaborators added regardless → `:96` clone → `:99` unconditional `"visibility": "private"` → `deliver.md:12-14` PRs + exploit-bearing branches pushed to the fork
- **Root Cause**: A privacy control is invoked best-effort and its result is asserted rather than observed; the output contract reports intent, not state.
- **Exploitability**: Requires the `gh repo edit` call to fail — which VULN-L3 makes *deterministic* on any non-default `GH_HOST`. Separate finding from VULN-L3: fixing the host propagation does not add an error check, and adding an error check does not fix the host propagation.
- *(Note: the parallel `|| true` on `--enable-issues` at `:58` is not security-critical.)*

---

## SAFE / NO-MATCH details (LOG sinks only)

- **`KEY` (F-15) — SAFE.** `setup_worktree.sh:32-35` enforces `^[0-9a-f]{16}$` with `exit 1` before `KEY` reaches `WT_PATH` (`:41`), `mkdir` (`:86`), or `git worktree add` (`:102`, `:109`). Type-constrained; no traversal, no metacharacters.
- **Truncated idempotency key — SAFE (noted, not a finding).** `scripts/parse_results.py:42-43` uses `sha256(...)[:16]` = **64 bits**, and this key gates PR dedup (`deliver.md` Step 3), so a collision would suppress a finding — an outcome the G2/G8 baseline explicitly does not grant. Dismissed on infeasibility, not on principle: a targeted second preimage is 2^64, and the birthday path needs ~2^32 distinct findings. `references/idempotency-key-rule.md:25` pins three producers to the same formula, so any future shortening must be evaluated jointly.
- **`git worktree prune` → existence check → `worktree add` (check-then-act) — SAFE.** `setup_worktree.sh:90` / `:93` / `:101-109` is a textbook TOCTOU window, but `prompts/implement.md:22-31` and `SKILL.md:340-345` describe a strictly sequential per-cluster loop with operator-gated phase boundaries; no concurrent invocation path exists in the audited code (grep for `parallel`/`concurrent`/subagent dispatch in `SKILL.md`/`implement.md` returns no worktree-related hits). Re-evaluate if cluster processing is ever parallelized.
- **`.git/info/exclude` read-modify-write — SAFE.** `setup_worktree.sh:57-60` `grep -qxF … || printf … >>` is a non-atomic RMW, but the worst concurrent outcome is a duplicated ignore line. No security invariant.
- **`check_repo_access.sh` fails closed — SAFE.** `:15-18` exits 1 with an error JSON when the API call fails; `:20` yields empty on any parse failure, and `:22` requires the exact string `True`, so every error path falls to `:26-27` `"push": false` / exit 1. Note this is *advisory* per the partition threat model (G7 row) — it is a capability probe, not an authorization gate, so the check→push TOCTOU grants no attacker capability (Gate 3).
- **`detect_mode.sh` mode selection — SAFE (no access-control logic).** `:111`, `:116`, `:121`, `:126` are mutually exclusive on `IN_GIT_REPO`/`HAS_ARGS`; no OR/AND inversion, and the ambiguous case correctly fails loud (`exit 2`).
- **Resource exhaustion — NO-MATCH across all 18 inputs.** No request-body collections, no user-controlled allocation sizes/counts/limits, no recursive parsing, and no user-input-driven regex in the four scripts. The only regexes are fixed-shape (`setup_worktree.sh:32`, `:46`) with no nested quantifiers or overlapping alternation — not ReDoS-capable.
- **Prototype pollution — NO-MATCH.** Partition is Bash + a short embedded Python block; no JavaScript, no deep-merge.
- **Integer overflow — NO-MATCH.** No arithmetic on user-controlled values in any of the four scripts.
- **Deserialization — SAFE.** `clone_repo.sh:75` `json.load` and `check_repo_access.sh:20` `json.load` are safe parsers (no `pickle`/`yaml.load`); inputs are a bundled file and `gh` API output respectively.
- **Hardcoded secrets / weak crypto / TLS — NO-MATCH.** No cipher, KDF, PRNG, `verify=False`, `-k`, or `GIT_SSL_NO_VERIFY` in the partition. `clone_repo.sh:96,108` use `https://`. No credential literals (`collaborators.json` holds an identity, not a secret — see VULN-L4).
- **Sensitive data in logs (CWE-532) — SAFE.** `clone_repo.sh:90` prints `result.stderr` from `gh api`, which can echo the request path but not the token; `capture_output=True` at `:87` keeps it out of the parent stream except for that one warning. No `password`/`token`/`secret` variables in scope.

## Absent-Input Analysis (mandatory)

| Input omitted | Behavior | Verdict |
|---|---|---|
| `TARGET_REPO` and/or `RESULTS_PATH` | `detect_mode.sh:101-103` → `HAS_ARGS=no` → falls to `:126` in_place or `:131` `mode=none`. No security check is skipped. | Not CVB |
| `--fork` | `clone_repo.sh:30` false → plain-clone branch (`:106-117`). Fork, privacy change, and collaborator grants are all skipped **together** — fails in the no-access-granted direction. | Not CVB (fails closed) |
| `collaborators.json` missing | `clone_repo.sh:62` guard false → no ACLs granted. Fails closed. | Not CVB |
| `.role` absent from an entry | `clone_repo.sh:78` defaults to `write` — the *lesser* privilege. Fails toward least privilege. | Not CVB (and highlights that the shipped `admin` is a deliberate escalation — VULN-L4) |
| `VULNFIX_GH_HOST` absent | `clone_repo.sh:26` / `check_repo_access.sh:13` default `github.com`, which happens to match the hardcoded literals at `:96`/`:108`. The bug is in the **present** case — VULN-L3. | Not CVB |
| `BASE_BRANCH` (3rd arg) absent | `setup_worktree.sh:70-84` derives it from the repo-controlled `origin/HEAD` symref, then `main`/`master`, then current HEAD. Attacker-influenced default; the sink is the INJ-class refspec at `:107` — F-17. | CROSS-CLASS(INJ) |
| `gh repo edit --visibility private` fails (control absent at runtime) | `clone_repo.sh:55` `\|\| true` swallows it and `:99` still reports `"visibility":"private"`. **Fail-open on a security control.** | → VULN-L5 |

## CROSS-CLASS referrals

- **CROSS-CLASS (F-4, `detect_mode.sh:112-127` → `SKILL.md:46-58`, suspected class: INJ)** — the dispatch line is consumed inside `$(…)` by the orchestrating agent; command/prompt injection sink.
- **CROSS-CLASS (F-5/F-13, `clone_repo.sh:27` and `check_repo_access.sh:11`, suspected class: NAV)** — the `sed -E 's|.*github\.com[:/]||'` extraction leaves the input **unchanged** when `github.com` is absent, so `OWNER_REPO` can be an arbitrary string injected into the `gh api` path and into `https://github.com/${OWNER_REPO}.git`.
- **CROSS-CLASS (F-6, `clone_repo.sh:96,108`, suspected class: NAV)** — `TARGET_DIR` is concatenated into the clone destination with no traversal check.
- **CROSS-CLASS (F-8, `clone_repo.sh:44`, suspected class: INJ)** — `$FORK_TARGET` is expanded **unquoted** (`--org $FORK_ORG`), permitting word-splitting / extra-argument injection into `gh repo fork`.
- **CROSS-CLASS (F-11a, `clone_repo.sh:96,108`, suspected class: NAV)** — hardcoded `https://github.com/` clone base ignores `GH_HOST`; repository-confusion on non-default hosts.
- **CROSS-CLASS (F-17, `setup_worktree.sh:107,109`, suspected class: INJ)** — `BASE_BRANCH` reaches `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` and `git worktree add -b … "$BASE_BRANCH"` with no shape validation (refspec injection; leading `-` argument injection). Its default is repo-controlled via the `origin/HEAD` symref at `:71`.

## DESIGN-INTENT

None. (`clone_repo.sh` cloning a caller-named repository is Gate-0 intended behavior, but the specific defects reported above are failures of controls the skill itself declares, not the feature.)

## Completeness

18 of 18 assigned inputs have a recorded disposition. 5 candidates (VULN-L1..L5), 6 cross-class referrals, 0 design-intent dismissals.
