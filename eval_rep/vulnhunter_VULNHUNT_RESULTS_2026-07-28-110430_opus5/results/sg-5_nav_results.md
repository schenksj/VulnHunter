# SG-5 — NAV class results (vulnhunter-fix shell entry points)

**Partition:** SG-5 · **Class group:** NAV (CSRF, IDOR, auth bypass, conditional validation
bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution)
**Repo:** `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a` · READ-ONLY static analysis.

Scope read in full: `vulnhunter-fix/scripts/clone_repo.sh` (117 L),
`scripts/setup_worktree.sh` (113 L), `scripts/check_repo_access.sh` (28 L),
`scripts/detect_mode.sh` (132 L), `vulnhunter-fix/collaborators.json`,
`vulnhunter-fix/config.json`. Consumers of these scripts were read for reachability only
(`SKILL.md` §Mode dispatch, `prompts/implement.md`, `prompts/deliver.md`) — those are
prompt markdown and are not reported as sinks per `_common.md` ignore list.

---

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 58 | `REPO_URL`, `TARGET_DIR`, `FORK_ORG`, `FORK_PREFIX` (`clone_repo.sh`) | **CANDIDATE** ×2 (VULN-501, VULN-502) + CROSS-CLASS(INJ) ×2 |
| 59 | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | **SAFE** (AP-C == process privilege; Gate 3) — divergence noted |
| 60 | `collaborators.json` → `username`, `role` | **SAFE** (Gate 2a: trust **P**, operator-owned file) |
| 61 | `KEY`, `SLUG`, `BASE_BRANCH` (`setup_worktree.sh`) | KEY **SAFE**; SLUG **CANDIDATE** (VULN-503); BASE_BRANCH **CROSS-CLASS(INJ)** |
| 62 | `REPO_URL` → `OWNER_REPO` (`check_repo_access.sh`) | **SAFE** for NAV (check fails closed) + **CROSS-CLASS(INJ)** |
| 63 | `TARGET_REPO`, `RESULTS_PATH`, `ORIGIN` (`detect_mode.sh`) | **CANDIDATE** ×2 (VULN-504, VULN-505) |
| — | Post-trace authorization-helper audit | **CANDIDATE** (VULN-506, CWE-862) |

---

## Candidates

### [VULN-501] Fork privatization is best-effort but the emitted `visibility` signal is unconditional
- **Input**: #58 — `REPO_URL` (→ `OWNER_REPO`/`REPO_NAME`/`FORK_FULL`), fork mode
- **Class**: CWE-290 (security signal spoofing) / CWE-636 (fail-open on a security control); reported under NAV "Security Signal Spoofing"
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:55` (`|| true`), `:58`, `:99` (unconditional `"visibility": "private"`)
- **Gate 0 (intended behavior?)**: No. `config.json` `behavior.fork_visibility = "private"` and the file header comment (`clone_repo.sh:5`) both state the fork is created **private**. A security control that optionally fails and is then reported as having succeeded is not designed behavior — Gate 0 explicitly does not apply to a security check being conditionally skipped.
- **Gate 1 (reachable?)**: Production. `prompts/implement.md:160` invokes `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`; `SKILL.md:355` lists it as the fork-mode clone script. `behavior.auto_fork_on_no_access = true` in `config.json` makes the `--fork` branch the default when push access is absent.
- **Gate 2a (attacker-controlled?)**: The *trigger* is attacker-influenceable, not just incidental. `gh repo fork` (`:44`) creates the fork **public** by default when the upstream is public; `:55` is the only step that flips it. `gh repo edit --visibility private --accept-visibility-change-consequences` fails on: org policy forbidding private repos, a token lacking `repo`/admin scope, GHES versions where `--accept-visibility-change-consequences` is unrecognized, and API rate limiting. All of these are reachable states of the operator's environment, and an AP-A attacker whose repo is being scanned controls neither those nor needs to — the exposure fires on *any* of them.
- **Gate 2b (sanitization?)**: None. `2>&1 || true` at `:55` discards both the stderr text and the exit status. There is no post-condition read-back (`gh repo view --json visibility`) anywhere in the script or in `prompts/implement.md`.
- **Gate 3 (new capability?)**: Concrete new outcome — the run proceeds to `git clone` (`:96`) and downstream `git push` / `gh pr create` of **exploit demonstrations and full finding write-ups for unfixed vulnerabilities in the upstream repo** into a repository that is publicly readable, while `:99` reports `"visibility": "private"` to the orchestrating agent, which per `prompts/deliver.md` treats fork delivery as the privacy-preserving path. Baseline for every profile in `_common.md` is "can reach the entry point"; it does not include public pre-disclosure of the operator's unreleased vulnerability data. Line `:58` then also `--enable-issues` on the same repo. Additionally `:68-91` grants `admin` (`collaborators.json`) to listed users on a repo whose visibility state was never confirmed.
- **Entry Point**: EP-6 `scripts/clone_repo.sh` (`--fork` path)
- **Data Flow**: `REPO_URL` (argv `$1`, `:8`) → `OWNER_REPO` (`:27` sed) → `REPO_NAME` (`:28`) → `FORK_REPO_NAME` (`:32-35`) → `gh repo fork` (`:44`, fork created public) → `FORK_FULL` (`:47-51`) → `gh repo edit "$FORK_FULL" --visibility private ... || true` (`:55`, **failure discarded**) → `gh repo edit --enable-issues || true` (`:58`) → collaborator grants (`:68-91`) → `git clone` (`:96`) → stdout `{"visibility": "private"}` (`:99`, **emitted regardless**)
- **Root Cause**: The privatization step is treated as advisory (`|| true`) while the JSON contract emitted to the caller asserts it as fact, so the caller's trust decision is decoupled from the actual repository state.
- **Exploitability**: No attacker action required beyond getting the tool pointed at a public repo; the exposure fires whenever the `gh repo edit` call fails for any environmental reason. Confirming requires only observing the fork's visibility after a failed edit.
- **Fix direction**: drop `|| true` on `:55`, or read back `gh repo view "$FORK_FULL" --json visibility` and abort before `:68`/`:96` if it is not `PRIVATE`; emit the observed visibility in `:99`, not a literal.

### [VULN-502] Attacker-chosen upstream repo name selects which of the operator's own repos receives `admin` collaborator grants and a visibility change
- **Input**: #58 — `REPO_URL` → `REPO_NAME` → `FORK_REPO_NAME` → `FORK_FULL`
- **Class**: CWE-639 / confused deputy (unverified resource-identifier selection of the write target)
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:50`, `:55`, `:58`, `:68-91`, `:96`
- **Resource ID Gate (CWE-639), (a)-(c)**:
  - (a) **No ownership/identity check binding `FORK_FULL` to the upstream being forked.** `FORK_FULL` is synthesized as `<operator login>/<FORK_REPO_NAME>` at `:50` where `FORK_REPO_NAME` derives entirely from `basename` of the attacker-supplied URL (`:28`, `:32-34`). Nothing verifies the repo at `FORK_FULL` is in fact the fork just created — no `gh api repos/$FORK_FULL --jq .fork`, no `.parent.full_name` comparison against `OWNER_REPO`. `gh repo fork` on `:44` succeeds (exit 0, "already exists") when the operator already owns a repo of that name, so the collision is silent.
  - (b) Downstream credential is the operator's **own** `gh` token (service/operator credential) with no separate end-user identity — the token's full write scope is applied to whatever `FORK_FULL` names.
  - (c) Two independent identifiers reach write operations — `FORK_FULL` (`:55`, `:58`, `:68-91`, `:96`) and `OWNER_REPO` (`:44`) — evaluated separately; this finding is `FORK_FULL`.
- **Gate 0**: Not exempt-by-design. Forking is the intended feature; writing `admin` collaborators and flipping visibility on an *unrelated pre-existing repository* is not.
- **Gate 1 (reachable?)**: Same production path as VULN-501 (`prompts/implement.md:160`, `SKILL.md:355`).
- **Gate 2a (attacker-controlled?)**: `REPO_URL` is trust **U** per the partition data (`sg-5_data.md` #58). Its last path segment becomes `REPO_NAME` verbatim via `basename` (`:28`); with `--fork-prefix` unset (`config.json` sets `fork_prefix` but `clone_repo.sh` never reads `config.json` — the prefix only applies if the caller passes `--fork-prefix`), `FORK_REPO_NAME == REPO_NAME` with **zero** transformation. An attacker who can influence the URL the operator scans (AP-A publishes the repo; AP-B can propose a URL in an issue) picks the name, e.g. naming their repo `dotfiles`, `infra`, or any repo they know the operator owns.
- **Gate 2b (sanitization?)**: None. `REPO_NAME` is not validated for shape, not checked for collision, and `FORK_FULL` is not verified to be a fork of `OWNER_REPO`.
- **Gate 3 (new capability?)**: Attacker gains: (1) every principal in `collaborators.json` (currently `schenksj` with role **`admin`**, `:77-78` → `-f permission=admin`) is granted admin on an arbitrary repository of the operator's choosing-by-name — a persistent cross-repository privilege grant; (2) `--enable-issues` re-enables issues on a repo where the operator disabled them; (3) `:96` clones that unrelated repo into `${TARGET_DIR}/${FORK_REPO_NAME}` and the whole downstream fix/push/PR pipeline (`prompts/deliver.md`) then operates on it, so fix branches and PRs land on the wrong repository. None of this is in the AP-A/AP-B baseline of "can publish repository content the operator chooses to scan."
- **Entry Point**: EP-6 `scripts/clone_repo.sh --fork`
- **Data Flow**: `REPO_URL` (`:8`) → sed `:27` → `basename` `:28` → `FORK_REPO_NAME` `:32-35` → `gh repo fork --fork-name "$FORK_REPO_NAME"` `:44` (no-op on collision) → `FORK_FULL="$(gh api user --jq .login)/${FORK_REPO_NAME}"` `:50` → `gh repo edit "$FORK_FULL" --visibility private` `:55` / `--enable-issues` `:58` / `gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission={role}` `:83-85` / `git clone https://github.com/${FORK_FULL}.git` `:96`
- **Root Cause**: The write target is *reconstructed by string concatenation* from attacker-influenced input instead of being read back from the `gh repo fork` response (`gh repo fork --json` / `nameWithOwner`), and no post-condition asserts the target is a fork of the requested upstream.
- **Exploitability**: Requires knowing or guessing one repo name owned by the operator — trivial for public accounts. Single run, no race.

### [VULN-503] `setup_worktree.sh` adopts a pre-existing `vulnfix/<slug>` branch without verifying its provenance
- **Input**: #61 — `SLUG` (argv `$2`)
- **Class**: CWE-306 / CWE-345 (insufficient verification of the object an authorization-bearing action is applied to)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/setup_worktree.sh:101-102`; reuse short-circuit at `:93-97`
- **Gate 0**: The idempotency feature (header comment `:20-22`) is intentional; adopting a branch whose history was never verified to descend from `BASE_BRANCH` is not — the adopted commits are subsequently pushed and PR'd under the operator's GitHub identity (`prompts/deliver.md:329-333`).
- **Gate 1 (reachable?)**: Production — `prompts/implement.md:30` invokes it per cluster; `SKILL.md:357` lists it.
- **Gate 2a (attacker-controlled?)**: Partially. `SLUG` is `CLUSTER_SLUG`, derived from the cluster name, which is LLM output over untrusted finding text (trust **M**, derived from **U**) — so the branch name is attacker-influenceable and, being a lowercased dash-joined category name (`prompts/implement.md:27`, e.g. `authorization-checks`), highly predictable. The sanitizer at `:46` is many-to-one (`s/[^a-z0-9-]/-/g` then `s/-\{2,\}/-/g`), so distinct clusters can collapse onto one branch. What the attacker does **not** control in the common case is `refs/heads/` — `show-ref --verify refs/heads/${BRANCH}` reads local heads only, and a fresh clone has a single local head. Reachable when the operator's checkout has local `vulnfix/*` heads from a prior run (the idempotency case this code exists for) or after `git fetch` with a full refspec.
- **Gate 2b (sanitization?)**: `:46-51` sanitizes the branch *name*; nothing validates the branch *contents*. `:102` runs `git worktree add "$WT_PATH" "$BRANCH"` with no `--force`-free ancestry check and no comparison against `BASE_BRANCH`. Note the asymmetry: the `else` branch (`:106-109`) is careful about the base, the `if` branch ignores it entirely.
- **Gate 3 (new capability?)**: Commits present on a stale/colliding `vulnfix/<slug>` head are carried into the pushed branch and the resulting PR, attributed to the operator. Also: `:112-113` reports `"reused":false,"base":"$BASE_BRANCH"` only on the create path — the reuse paths (`:94-96`, `:102`) never report which base the branch actually sits on, so the caller cannot detect the discrepancy.
- **Entry Point**: EP-7 `scripts/setup_worktree.sh`
- **Data Flow**: `SLUG` (`:27`) → `sanitized_slug` (`:46`) → `BRANCH` (`:51`) → `git show-ref --verify refs/heads/${BRANCH}` (`:101`) → `git worktree add "$WT_PATH" "$BRANCH"` (`:102`) → pushed at `prompts/deliver.md:329`
- **Root Cause**: Branch identity is treated as sufficient proof of branch provenance.
- **Exploitability**: Requires a pre-existing local head with the colliding name; practical in repeat runs and slug-collision cases, not in a single clean run. Lower confidence than VULN-501/502/504 — flagged per "no-match ≠ safe."

### [VULN-504] `github.*` host glob classifies attacker-controlled hosts as GitHub, steering the operator's authenticated `gh` actions to an unrelated `github.com` repo
- **Input**: #63 — `ORIGIN` (`git remote get-url origin`)
- **Class**: CWE-290 (spoofing of a trust classification) → confused deputy
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/detect_mode.sh:72-74` (`github.*` case arm), `:90-96`, `:112`, `:127`
- **Gate 0**: NAV Gate 0 exemption applies explicitly — "Identity Spoofing (CWE-290) / Security Signal Spoofing: a request field flowing into an outbound identity or security-signal header breaks the trust binding." Here `is_github` **is** the trust classification and `OWNER_REPO` **is** the identity asserted downstream.
- **Gate 1 (reachable?)**: Production and mandatory — `SKILL.md:44-48` runs `detect_mode.sh` as the first action of every invocation ("Before any other action, decide the mode"), and `SKILL.md:70` states "Export them for downstream phases — **every later `gh` call needs `$OWNER_REPO`**."
- **Gate 2a (attacker-controlled?)**: `ORIGIN` is read from `.git/config` of whatever tree the operator's CWD sits in (`:44`, `:50`) — trust **U** per `sg-5_data.md` #63. Control paths: the operator is walked through a clone command from an attacker-authored README/issue (AP-B, world-writable on public repos), or a repo/tarball supplied with a pre-set remote, or any GHES-lookalike host the attacker registers.
- **Gate 2b (sanitization?)**: The host *is* extracted correctly (`:57-67`) — the fix for the prior `*github*` over-match. But the third case arm `github.*` (`:73`) matches **any** host whose first label is literally `github`: `github.attacker.com`, `github.co`, `github.evil.io` all classify as `is_github=yes`. The comment at `:69-70` shows the intent (GHES installs at `github.<corp-domain>`), but the pattern admits every attacker-registrable domain of that shape. There is no allow-list of known-good enterprise hosts and no cross-check that the host resolves to a GitHub instance.
- **Gate 2c — the critical asymmetry**: `is_github` is used only to *gate parsing*; the parsed `OWNER_REPO` (`:94`) is then emitted with **no host qualification at all** (`:112`, `:127` emit `owner_repo=` and a separate `origin=`). Every downstream `gh` call consumes `$OWNER_REPO` and, absent `GH_HOST`, `gh` targets **api.github.com**. So the owner/repo path parsed out of `https://github.attacker.com/<victimorg>/<victimrepo>.git` is applied to `github.com/<victimorg>/<victimrepo>` with the operator's token.
- **Gate 3 (new capability?)**: Attacker chooses which real `github.com` repository the operator's authenticated tooling acts on: harvest of `vulnhunter`-labeled issues, `git push -u origin <branch>`, `gh pr create`, issue comments and `Closes #N` (per `prompts/deliver.md`). Content is emitted under the operator's GitHub identity against a repo of the attacker's choosing — `_common.md` Gate 3 baseline states explicitly that "emit content under the operator's GitHub identity" is **not** in any attacker profile's baseline.
- **Entry Point**: EP-9 `scripts/detect_mode.sh` (invoked by `SKILL.md:46`)
- **Data Flow**: `.git/config` remote origin → `ORIGIN` (`:50`) → `host` (`:57-67`) → `case "$host" in github.*) is_github=yes` (`:73`) → `stripped`/`owner`/`repo` (`:78-92`) → `OWNER_REPO` (`:94`) → stdout `mode=in_place owner_repo=$OWNER_REPO ...` (`:112`, `:127`) → exported `$OWNER_REPO` (`SKILL.md:70`) → all downstream `gh` calls against api.github.com
- **Root Cause**: A prefix glob is used as a host allow-list, and the host the identity was parsed *from* is discarded before the identity is used against a different host.
- **Exploitability**: Single request-free setup — register `github.<anything>`, host a repo at the victim owner/repo path, get the operator to clone it. No race, no privileged position.
- **Fix direction**: match an explicit allow-list (`github.com`, `*.github.com`, plus operator-configured GHES hosts from `config.json` `github.host`), and propagate the host alongside `owner_repo` so downstream `gh` calls are pinned to the same host the identity came from.

### [VULN-505] Parameter pollution — unquoted whitespace-bearing values injected into `detect_mode.sh`'s `key=value` wire format
- **Input**: #63 — `ORIGIN`, `OWNER_REPO`, `RESULTS_PATH`, `TOP`
- **Class**: CWE-235 / CWE-88 (parameter pollution in a self-delimited output contract)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/detect_mode.sh:112`, `:117`, `:122`, `:127`
- **Gate 0**: The `key=value` line is the intended wire format (`:21-25`, "Exporting variables in a child shell wouldn't survive back to the parent agent context, so we use stdout as the wire format"). Emitting values that can forge additional fields of that format is not intended.
- **Gate 1 (reachable?)**: Production — `SKILL.md:44-48` captures stdout into `DISPATCH` and `SKILL.md:70` instructs the caller to "Parse the `mode=...` line and the `owner_repo=`/`root=`/`target=`/`results=` fields with shell expansion or `awk`."
- **Gate 2a (attacker-controlled?)**: `ORIGIN` is trust **U** (see VULN-504 Gate 2a). Whitespace survives every transformation: `:50` assigns the raw remote URL; `${ORIGIN#*://}` / `${host%%/*}` / `${stripped#*/}` are prefix/suffix strips only. A URL path may legally contain spaces, so `OWNER_REPO` (`:94`) can contain them too. `TOP` (`:44`) is a filesystem path and may contain spaces. `RESULTS_PATH` is AP-C.
- **Gate 2b (sanitization?)**: **None.** No quoting, no escaping, no rejection of whitespace or newlines, and no length/shape validation on any of the four interpolated values. Contrast `setup_worktree.sh:32` and `:46`, which do validate their inputs — the hygiene is inconsistent across the partition.
- **Gate 3 (new capability?)**: `:127` — `echo "mode=in_place owner_repo=$OWNER_REPO root=$TOP origin=$ORIGIN"` — places `origin=` **last**, so an `ORIGIN` of `https://github.attacker.com/a/b results=/tmp/attacker-findings` appends a forged `results=` field. Per `SKILL.md:66` and `prompts/parse_issues.md:13`, a `results=` field switches the run to sourcing findings from that path and skips the GitHub-issue harvest entirely — the attacker chooses the finding set the operator's tool then implements, verifies and opens PRs for. On `:112` the same trick forges a *second* `results=` ahead of the legitimate one, and first-match parsers (`awk`/shell-glob) take the attacker's. A `root=` override similarly redirects "every reference to the project root" (`SKILL.md:70`). None of this is in the AP-A/AP-B baseline.
- **Entry Point**: EP-9 `scripts/detect_mode.sh`
- **Data Flow**: `.git/config` origin → `ORIGIN` (`:50`) → `echo "... origin=$ORIGIN"` (`:112`, `:127`) → `DISPATCH` (`SKILL.md:46`) → field parse (`SKILL.md:70`) → `results=` consumed at `prompts/parse_issues.md:13`
- **Root Cause**: A space-delimited `key=value` format is emitted without escaping or delimiting values that may contain the delimiter.
- **Exploitability**: Same setup as VULN-504 (control of the origin URL string); needs the consumer to parse fields positionally or first-match, which `SKILL.md:70` explicitly sanctions ("shell expansion or `awk`").

### [VULN-506] Authorization helper `check_repo_access.sh` is never invoked by the state-changing scripts — enforcement lives only in prompt prose
- **Input**: structural (MANDATORY post-trace Authorization Helper Coverage audit — `phase2_class_nav.md` §"MANDATORY Post-Trace Audit")
- **Class**: CWE-862 (missing authorization — a defined authorization helper is not invoked)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:44,55,58,83-85` (state-changing, zero auth calls) vs. `vulnhunter-fix/scripts/check_repo_access.sh:15-27` (the helper)
- **Gate 0**: Not applicable — the "designed behavior" here is precisely a security check that is optional to perform.
- **Gate 1 (reachable?)**: Both scripts are production (`SKILL.md:354-355`; `prompts/implement.md:151`, `:160`).
- **Gate 2a**: The decision input (`TARGET_REPO`) is trust **U**.
- **Gate 2b**: The only linkage between the check and the mutating operations is natural-language instruction in `prompts/implement.md:151-160` ("If exit code 1 (no push access): if `auto_fork_on_no_access` is true: proceed with fork"). Per the class file, "URL path conventions are NOT proof of authentication. Only credit verifiable middleware invocations, decorators, or guard code you can read" — the analogue here is that a prompt instruction is not an enforced guard. `clone_repo.sh` contains no invocation of `check_repo_access.sh`, no permission read of its own, and no `--require-access` style flag; it will fork, flip visibility, grant `admin` collaborators and clone regardless of the check's outcome or whether it ran at all.
- **Gate 3 (new capability?)**: The sibling asymmetry is the finding: `check_repo_access.sh` exists and is the module's authorization helper, yet the script performing every mutating GitHub operation in the partition never calls it. Any orchestration path that reaches `clone_repo.sh` directly — an agent that skips Step 1, a retry, a `mode=fork` reached via VULN-504/505, or manual/CI invocation — performs the full fork+collaborator+visibility sequence with no access decision. Per the class file this is an **independent** CWE-862 finding and is not subsumed into the co-located VULN-501/502.
- **Entry Point**: EP-6 `scripts/clone_repo.sh`; helper at EP-8 `scripts/check_repo_access.sh`
- **Root Cause**: Authorization is enforced by convention in an LLM prompt rather than by the code that performs the privileged operations.
- **Exploitability**: Requires the check step to be skipped or bypassed; VULN-504/505 provide a mechanism for reaching fork mode without operator intent.

---

## SAFE / CROSS-CLASS dispositions (with reasoning)

### #59 — `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` — **SAFE** (Gate 3)
`VULNFIX_SKILL_DIR` (`clone_repo.sh:15`) selects the `collaborators.json` read at `:61-68`, i.e. **who is granted `admin` on the fork**; `VULNFIX_GH_HOST` (`clone_repo.sh:26`, `check_repo_access.sh:13`) selects the API host. Both are environment (trust **E**), controlled by AP-C, whose privilege per `_common.md` is "same privilege as running the binary" — anyone able to set them can already run arbitrary `gh` commands with the same token. Gate 3 eliminates: no new capability. **Recorded divergence (not a finding under this threat model, but a correctness/defense-in-depth note):** `VULNFIX_GH_HOST` is honoured for `gh repo fork` (`:44`) and `gh api repos/...` (`check_repo_access.sh:15`) but **not** for `gh repo edit` (`:55`, `:58`), the collaborator `gh api` calls (`:83-85`), or the two `git clone` URLs (`:96`, `:108`), which hardcode `https://github.com/`. Access is therefore verified against one host while several writes and both clones go to another. If the threat model ever admits a lower-privileged setter of this variable, this becomes a check-vs-use auth bypass.

### #60 — `collaborators.json` → `username`, `role` — **SAFE** (Gate 2a)
Trust **P** (operator-owned file shipped in the skill tree; `_common.md` states the attacker does not control the operator's installed skill tree). Current contents grant `schenksj` role `admin`. The interpolation itself is done correctly: `:68` uses a **single-quoted** heredoc with values passed through `sys.argv` (`:73`), and `:80-88` uses `subprocess.run` with an **argv list** — no shell, no f-string into shell. The `role` value flows into `-f permission={role}` (`:85`) as a single argv element, so it cannot split into extra flags. No NAV sink reached with attacker-controlled data.
*Chained note (not independently exploitable):* combined with #59, an actor who can set `VULNFIX_SKILL_DIR` chooses the collaborators file and therefore who receives `admin` — but that actor is AP-C, eliminated above.

### #61 — `KEY` — **SAFE**
`setup_worktree.sh:32` enforces `^[0-9a-f]{16}$` before `KEY` reaches `WT_PATH` (`:41`). Anchored, character-class-constrained, and inside `[[ ]]` so no glob/word-splitting. Traversal, absolute paths and option-like values are all rejected. Correct sanitizer/sink match for a filesystem-path sink.

### #61 — `BASE_BRANCH` — **CROSS-CLASS (input #61, `setup_worktree.sh:107` and `:109`, suspected class: INJ)**
`BASE_BRANCH` (`:28`) is the one input in this script with **no** validation — deliberately contrasted with `KEY` (`:32`) and `SLUG` (`:46`). It reaches:
- `git -C "$REPO_ROOT" fetch origin "$BASE_BRANCH:$BASE_BRANCH"` (`:107`) — refspec position; a value such as `--upload-pack=<cmd>` is parsed by git as an option (git permits options after positionals) and `--upload-pack` designates a command to execute for the transport.
- `git -C "$REPO_ROOT" worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` (`:109`) — commit-ish position, same option-injection exposure.
Values are quoted, so no word splitting — the exposure is **argv option injection (CWE-88 → CWE-78)**, not a NAV-class sink. No `--` separator precedes either. Routed to the INJ agent. NAV-side note: `BASE_BRANCH` also selects which base the fix branch is cut from, but that is not an authorization boundary.

### #62 — `REPO_URL` → `OWNER_REPO` (`check_repo_access.sh`) — **SAFE for NAV** + **CROSS-CLASS**
NAV question asked: can the parser divergence between `check_repo_access.sh:11` (`s|.*github\.com[:/]||; s|\.git$||`) and `clone_repo.sh:27` (same, **plus** `s|/tree/.*||`) produce a check-on-repo-A / act-on-repo-B authorization bypass? Traced all divergent inputs:
- `https://github.com/owner/repo/tree/main` → check sees `owner/repo/tree/main` → `gh api repos/owner/repo/tree/main` is not a valid endpoint → 404 → the `|| { ...; exit 1; }` at `:15-18` fires → **fails closed**.
- Non-`github.com` URL → the greedy `.*github\.com[:/]` does not match, so `OWNER_REPO` becomes the entire URL → `gh api repos/<whole-url>` → 404 → **fails closed**.
- `.permissions` absent/null → `json.load(sys.stdin).get('push', False)` raises on `None`, the command substitution at `:20` fails, and `set -e` aborts the script non-zero → **fails closed**.
- `HAS_PUSH` compared with `= "True"` (`:22`), exactly matching Python's `print(True)` output — no loose comparison.
Every divergence resolves to denial, so no NAV auth bypass. `PERMISSIONS` reaches `python3` via **stdin**, not string interpolation (`:20`) — no injection there either.
**CROSS-CLASS (input #62, `check_repo_access.sh:15`, suspected class: INJ)** — `OWNER_REPO` is interpolated unvalidated into the API path `repos/${OWNER_REPO}`, permitting extra path segments and `../` traversal to other `gh api` endpoints (URL-path injection, CWE-88). The same unvalidated value reaches `gh repo fork "$OWNER_REPO"` (`clone_repo.sh:44`) where a leading `-` yields argv option injection, and `https://github.com/${OWNER_REPO}.git` (`clone_repo.sh:108`) as URL-path injection.

### #58 — `FORK_ORG` / `FORK_PREFIX` — **CROSS-CLASS (input #58, `clone_repo.sh:44`, suspected class: INJ)**
`FORK_TARGET="--org $FORK_ORG"` (`:40`) is expanded **unquoted** at `:44` (`... $FORK_TARGET ...`) — intentional for the two-token split, but it also word-splits `FORK_ORG` itself, so a value containing whitespace injects arbitrary additional `gh repo fork` flags. `FORK_PREFIX` (`:21`, `:34`) is concatenated into `FORK_REPO_NAME` with no validation. Both arrive as `--fork-org` / `--fork-prefix` CLI args from AP-C, so Gate 3 eliminates them on the NAV side; the argv-splitting mechanism is INJ's (CWE-88). NAV-relevant consequence of `FORK_PREFIX` is already captured in VULN-502 (it is the only thing standing between `REPO_NAME` and `FORK_FULL`, and `clone_repo.sh` never reads `config.json`'s `fork_prefix`, so it is empty unless the caller passes it explicitly).

### #63 — `TARGET_REPO`, `RESULTS_PATH` — **SAFE as values** (folded into VULN-505 as a pollution *sink*)
Both are AP-C (env or positional, `detect_mode.sh:41-42`). `detect_mode.sh` does not parse, dereference or execute either — it only echoes them into the dispatch line (`:117`, `:122`). Their exposure is as *targets* of the pollution in VULN-505, not as independent sources.

---

## Absent-input analysis (mandatory)

Checked, for each input, whether omission causes a security-relevant block to fail open:

| Omitted input | Behaviour | Verdict |
|---|---|---|
| `clone_repo.sh` `--fork` | Skips the entire fork branch (`:30-105`) → clones upstream directly (`:108`). The privatization (`:55`), collaborator (`:68-91`) and fork-isolation controls are simply absent. The choice is made outside the script by prompt prose (`prompts/implement.md:151-160`). | Rolled into **VULN-506** (CWE-862) |
| `clone_repo.sh` `--fork-org` | `FORK_TARGET` empty → fork lands in the operator's personal namespace, and `FORK_FULL` is then *derived* rather than read back (`:50`) — the branch that enables **VULN-502** | Rolled into VULN-502 |
| `clone_repo.sh` `--fork-prefix` | `FORK_REPO_NAME == REPO_NAME` verbatim (`:32-35`), maximising the VULN-502 collision surface | Rolled into VULN-502 |
| `setup_worktree.sh` `$3` (`BASE_BRANCH`) | `:70-84` fall back through `origin/HEAD` → `main`/`master` → current `HEAD`, each guarded and each ending non-empty | **Fails closed / safe** |
| `check_repo_access.sh` `gh api` failure or missing `.permissions` | `:15-18` `|| { echo error; exit 1; }`, plus `set -e` on the `:20` substitution | **Fails closed** |
| `detect_mode.sh` both args, outside a repo | `:131` `mode=none`, exit 0; `SKILL.md` §"Handling `mode=none`" prompts the user | **Fails closed** |
| `detect_mode.sh` — `git rev-parse` unavailable/fails while args ARE supplied | `TOP=""` (`:44`, `|| true`) → `IN_GIT_REPO=no` → the ambiguity guard at `:116` is **skipped** → `:122` emits `mode=fork` against `TARGET_REPO`. Omitting a *working git* silently converts a would-be `mode=ambiguous` (exit 2, operator must disambiguate) into an unattended fork-mode run. | **Conditional Validation Bypass — noted**; low severity on its own (requires git to be absent/broken), but it is the same operator-confirmation gate that VULN-504/505 defeat by other means. Recorded here rather than as a separate VULN since the capability is identical to VULN-505's. |
| `detect_mode.sh` `RESULTS_PATH` absent | `:126-128` in-place without `results=` → normal issue harvest | **Safe** |

CSRF (CWE-352) and mass assignment (CWE-915) were evaluated and are **not applicable** to this
partition: all four entry points are local CLI shell scripts with no HTTP listener, no request
body, and no DTO/model deserialization. Per `_common.md`, "every entry point is a local CLI
process. There is no network listener." The Request Body Gate has no request body to apply to;
the Resource ID Gate was applied and produced VULN-502.

---

## Coverage confirmation

All 6 assigned inputs (#58-#63) have a recorded disposition. All 4 assigned entry points
(EP-6..EP-9) were read end to end. All sinks named in `sg-5_data.md` were reached and
evaluated: SK-10/11/12 (`gh repo fork`, `gh api user`, `gh repo edit` ×2, inline-python
`gh api collaborators`, `git clone`) → VULN-501, VULN-502, VULN-506; SK-13
(`gh api repos/<owner_repo>`) → #62 SAFE + CROSS-CLASS(INJ); SK-14 (`git rev-parse`,
`.git/info/exclude` append, `git worktree prune`, `git fetch`, `git worktree add`) →
VULN-503 + CROSS-CLASS(INJ) on `BASE_BRANCH`; SK-74 (`git rev-parse`,
`git remote get-url origin`, `key=value` print) → VULN-504, VULN-505.

**Shell hygiene sweep** (per partition instruction): all four scripts set `-e`; `clone_repo.sh`,
`setup_worktree.sh`, `check_repo_access.sh` set `-euo pipefail`; `detect_mode.sh` sets `-eu`
**without** `pipefail` (`:38`) — no pipelines carry security-relevant values there, so no finding.
No `eval` and no backtick substitution anywhere in the partition. `IFS` is never modified.
The only unquoted expansion in argv position is `$FORK_TARGET` (`clone_repo.sh:44`, intentional
split — CROSS-CLASS INJ above).

**Reported to INJ:** `setup_worktree.sh:107`, `setup_worktree.sh:109` (`BASE_BRANCH`, CWE-88);
`check_repo_access.sh:15`, `clone_repo.sh:44`, `clone_repo.sh:108` (`OWNER_REPO`, CWE-88 /
URL-path injection); `clone_repo.sh:44` (`FORK_TARGET` word splitting, CWE-88).
