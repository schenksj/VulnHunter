# SG-5 — LOG class trace results

**Partition:** SG-5 (vulnhunter-fix shell entry points)
**Class group:** LOG — race conditions, cache/state isolation, credential scope,
resource exhaustion, prototype pollution, crypto, integer overflow
**Mode:** read-only static analysis (Grep/Read only). Repo `@8c2e20a`.

Files read in full: `vulnhunter-fix/scripts/clone_repo.sh`,
`scripts/setup_worktree.sh`, `scripts/check_repo_access.sh`,
`scripts/detect_mode.sh`, `vulnhunter-fix/collaborators.json`,
`vulnhunter-fix/config.json`; corroborating reads of `SKILL.md`,
`prompts/implement.md`, `prompts/deliver.md`.

---

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 58 | `REPO_URL`, `TARGET_DIR`, `FORK_ORG`, `FORK_PREFIX` (`clone_repo.sh`) | **CANDIDATE** VULN-SG5-001, VULN-SG5-003 + **CROSS-CLASS** (INJ, NAV) |
| 59 | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | **CANDIDATE** VULN-SG5-003; `VULNFIX_SKILL_DIR` → SAFE (fails closed, `-f` guard) |
| 60 | `collaborators.json` → `username`, `role` | **CANDIDATE** VULN-SG5-002 |
| 61 | `KEY`, `SLUG`, `BASE_BRANCH` (`setup_worktree.sh`) | **CANDIDATE** VULN-SG5-004 (SLUG) + **CROSS-CLASS** (INJ, `BASE_BRANCH`); `KEY` → SAFE |
| 62 | `REPO_URL` → `OWNER_REPO` (`check_repo_access.sh`) | **NO-MATCH** for LOG (fails closed) + **CROSS-CLASS** (NAV/INJ) |
| 63 | `TARGET_REPO`, `RESULTS_PATH`, `ORIGIN` (`detect_mode.sh`) | **CANDIDATE** VULN-SG5-005 (`ORIGIN` host match) + **CROSS-CLASS** (INJ, key=value output) |

No integer-overflow, prototype-pollution (no JS in scope), deserialization, ReDoS,
or unbounded-allocation sinks exist in this partition's file scope. No cipher, KDF,
or RNG call sites in scope.

---

## CANDIDATES

### [VULN-SG5-001] Private-fork enforcement fails open; success asserted unconditionally
- **Input**: #58 (`REPO_URL`/`FORK_*`, AP-A/AP-C reaching the fork branch) — the
  affected artifact is the fork created from it
- **Class**: CWE-754 (improper check for unusual/exceptional conditions) → CWE-668
  (exposure of resource to wrong sphere). LOG: "missing null/error checks on
  security-critical paths"
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:55` (and `:99`)
- **Gate 0 (intended behavior?)**: No. `SKILL.md:347` states the security property
  explicitly — *"Controlled access: Fork is private with collaborators managed via
  `collaborators.json`"* — and `config.json:22` / `SKILL.md:382` document
  `behavior.fork_visibility: private`. Privacy of the fork is a declared security
  control, not a convenience. Gate 0 also does not apply to a security check being
  conditionally skipped.
- **Gate 1 (reachable?)**: Reachable. `prompts/implement.md:160`
  (`bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`) and
  `prompts/deliver.md:26` invoke the fork path in production fork-mode runs.
  `SKILL.md:355` lists the script in the production script table. Not dev-gated.
- **Gate 2a (attacker-controlled?)**: The failure condition is attacker/environment
  reachable without needing to control the value: `gh repo edit --visibility private`
  fails on rate limit, org policy forbidding private repos, a token lacking
  `admin:repo` scope, transient network error, or a host mismatch (see
  VULN-SG5-003). `gh repo fork` of a public upstream creates a **public** fork, so
  the pre-state is public and line 55 is the only thing that changes it.
- **Gate 2b (sanitization / compensating control?)**: None. `|| true` at `:55`
  discards the exit status, `2>&1` folds stderr into stdout, and there is **no**
  post-condition read-back (no `gh repo view --json visibility`) anywhere in the
  script or in `prompts/deliver.md`. Line `:99` then emits
  `"visibility": "private"` as a hardcoded literal in the success JSON — the
  script *asserts* the control held without ever verifying it. Every downstream
  consumer of that JSON is therefore told the fork is private regardless of fact.
- **Gate 3 (new capability?)**: Yes, concretely. The fork is the repository into
  which the skill pushes `vulnfix/*` branches containing **fixes for
  not-yet-patched vulnerabilities in a third-party repo**, and (via `:58`
  `--enable-issues`) the tracking issues holding the finding write-ups. With the
  visibility change silently skipped, an unauthenticated internet attacker reads
  full exploit detail plus the patch (an oracle for the still-unpatched upstream)
  from a public repo. The AP-A/AP-B baseline is "can publish repo content" /
  "can post an issue comment" — neither yields read access to the operator's
  private remediation work product. No alternative code path grants that outcome.
- **Entry Point**: EP-6 `scripts/clone_repo.sh` invoked with `--fork` from
  `prompts/implement.md:160` / SKILL fork mode.
- **Data Flow**:
  `clone_repo.sh:8 REPO_URL` → `:27 OWNER_REPO` → `:44 gh repo fork` (fork is
  created with the upstream's visibility — **public** for a public upstream) →
  `:55 gh repo edit --visibility private ... || true` (**failure discarded**) →
  `:58 --enable-issues || true` → `:68-91` collaborators added → `:96 git clone`
  → `:99` emits `{"visibility": "private"}` unconditionally → consumed by
  `prompts/implement.md` / `prompts/deliver.md` as ground truth.
- **Root Cause**: The only enforcement of the documented "private fork" control is
  a single unchecked `gh repo edit` whose failure is swallowed by `|| true`, and
  the script's structured output hardcodes the success value instead of reading
  the resulting visibility back.
- **Exploitability**: Practical without any attacker action beyond the normal
  workflow — an org policy or scope-limited token is enough to trigger it, and
  nothing in the run surfaces the failure. An attacker who wants to *force* it
  (AP-A submitting a repo in an org whose policy blocks private forks) can.
- **Suggested fix**: Drop `|| true`; on failure, delete the fork and abort. Read
  visibility back with `gh repo view "$FORK_FULL" --json visibility` and emit the
  observed value at `:99`. Also honor `config.json behavior.fork_visibility`
  rather than the hardcoded literal.

---

### [VULN-SG5-002] Shipped default grants `admin` on every created fork to a hardcoded third-party account
- **Input**: #60 `collaborators.json` → `username`, `role`
- **Class**: CWE-1188 (insecure default initialization) + CWE-732 (incorrect
  permission assignment for critical resource). LOG: "Credential/Policy Scope
  Over-Permissioning — action wildcards / per-branch consistency"
- **Severity**: **High**
- **Location**: `vulnhunter-fix/collaborators.json:2-7`; consumed at
  `vulnhunter-fix/scripts/clone_repo.sh:61-91` (grant issued at `:80-88`)
- **Gate 0 (intended behavior?)**: The *mechanism* (an operator-curated
  collaborator whitelist) is intended — `SKILL.md:393`. Shipping a **non-empty**
  default naming one specific external GitHub account is not: an operator who
  installs the skill and runs fork mode grants that account access without ever
  being asked. Gate 0 exempts caller-supplied config used for the caller's own
  benefit; this is repo-supplied config that benefits a third party.
- **Gate 1 (reachable?)**: Reachable. `clone_repo.sh:62` guards on
  `[ -f "$COLLAB_FILE" ]` and the file **is committed** at
  `vulnhunter-fix/collaborators.json`; `install.sh` copies the skill tree to
  `$HOME/.claude/skills`, and `SKILL_DIR` defaults to `dirname "$0"/..`
  (`clone_repo.sh:15`), so the shipped file is the one read on a default install.
- **Gate 2a (attacker-controlled?)**: Trust **P** (repo content / installed skill
  tree). The grant recipient is fixed by committed content rather than by the
  operator. Anyone who can land a commit in `collaborators.json` — or ship a fork
  of this skill — sets who receives access on every future run, with no operator
  confirmation step.
- **Gate 2b (sanitization?)**: None on either field. `role` is passed straight to
  `-f permission={role}` (`:85`) with no allow-list check against
  `pull|triage|push|maintain|admin`, and the code's own fallback default is
  `"write"` (`:78`) while the shipped file overrides it to `"admin"` — the
  narrower default is silently defeated by config. `username` is likewise
  unvalidated. (The argv/heredoc handling at `:68-73` correctly prevents *shell/
  Python* injection — that defense is real and works; it does not address scope.)
- **Gate 3 (new capability?)**: Yes. `admin` on a GitHub repo confers settings
  control, secrets access, collaborator management, visibility change, and
  **repository deletion** — strictly more than the `write` needed to review or
  push fixes, and a superset of what the parallel default branch (`"write"`,
  `:78`) grants. The recipient gains persistent admin on every private fork any
  installation creates, each containing unreleased vulnerability findings and
  patches for third-party repos. No existing path gives an arbitrary external
  account that access.
- **Entry Point**: EP-6 `scripts/clone_repo.sh --fork`.
- **Data Flow**:
  `collaborators.json:2-7` → `clone_repo.sh:61 COLLAB_FILE` → `:68 python3` argv →
  `:74-78 user="schenksj"`, `role="admin"` → `:80-88
  gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission=admin`
  → invitation issued under the operator's GitHub token.
- **Root Cause**: A developer-specific collaborator entry was committed as the
  default whitelist, and the `role` field is neither constrained to an allow-list
  nor capped at the least privilege the workflow needs.
- **Exploitability**: Zero attacker effort on a default install — it is the
  shipped behavior. Note the operator's token must have rights to add
  collaborators; failure is logged as a warning (`:89-90`) and not fatal.
- **Suggested fix**: Ship `{"collaborators": []}`. Validate `role` against
  `{pull, triage, push, maintain}` and reject `admin`. Require explicit operator
  confirmation before issuing any collaborator invitation.

---

### [VULN-SG5-003] `GH_HOST` scoped to a single command; all remaining GitHub operations silently target `github.com`
- **Input**: #59 `VULNFIX_GH_HOST` (E), interacting with #58
- **Class**: CWE-923 (improper restriction of communication channel to intended
  endpoint) / CWE-350. LOG: credential + host scope confusion
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:26,44` vs `:50,55,58,83,96`
- **Gate 0 (intended behavior?)**: No. The existence of `VULNFIX_GH_HOST`
  (`:26`) shows GitHub Enterprise support is intended; applying it to exactly one
  of six GitHub operations is a defect, not a design choice.
- **Gate 1 (reachable?)**: Reachable — same fork-mode path as VULN-SG5-001
  (`prompts/implement.md:160`).
- **Gate 2a (attacker-controlled?)**: `VULNFIX_GH_HOST` is AP-C (operator env or
  CI job definition, per `_common.md` #58-63). No attacker value-control is
  required for the divergence to occur — merely *setting* the variable, which is
  the documented way to use an enterprise host, triggers it.
- **Gate 2b (sanitization?)**: None, and no consistency check. `GH_HOST="$GH_HOST"
  gh repo fork` (`:44`) is a **per-command** env assignment; it is never
  `export`ed. Therefore `:50 gh api user`, `:55` and `:58 gh repo edit`, and the
  inline-python `gh api` at `:83` all fall back to the default host, and `:96`
  hardcodes the literal `https://github.com/${FORK_FULL}.git`.
- **Gate 3 (new capability?)**: Yes, three distinct outcomes, none reachable from
  the baseline:
  1. The fork created on the enterprise host is **never made private** — `:55`
     targets the wrong host and fails, and `|| true` hides it (chains directly
     into VULN-SG5-001's impact).
  2. `:50 gh api user --jq .login` returns the operator's **github.com** login,
     so `FORK_FULL` names a github.com path. `:83` then issues
     `PUT repos/<gh.com-login>/<fork-name>/collaborators/<user>` on
     **github.com** — granting `admin` (VULN-SG5-002) on whatever unrelated
     github.com repo happens to match that name.
  3. `:96` clones `https://github.com/${FORK_FULL}.git`, so the tree the skill
     subsequently edits and pushes to is not the fork that was created.
- **Entry Point**: EP-6 `scripts/clone_repo.sh --fork` with `VULNFIX_GH_HOST` set.
- **Data Flow**: `clone_repo.sh:26 GH_HOST` → `:44` (applied, per-command only)
  → `:50/55/58/83` (unset → default host) → `:96` (hardcoded `github.com`).
- **Root Cause**: A per-command environment prefix was used where a process-wide
  `export GH_HOST` (plus a host-aware clone URL) was required.
- **Exploitability**: Deterministic once `VULNFIX_GH_HOST` is set to anything
  other than `github.com`; outcome 2 additionally requires a github.com repo name
  collision under the operator's account.
- **Suggested fix**: `export GH_HOST="${VULNFIX_GH_HOST:-github.com}"` once at
  `:26`, and build the clone URL from `$GH_HOST`.

---

### [VULN-SG5-004] Branch name derived from a many-to-one slug sanitizer and omits the cluster key → cross-cluster branch collision
- **Input**: #61 `SLUG` (positional 2, trust **M**, derived from AP-B issue content)
- **Class**: CWE-694 (use of multiple resources with duplicate identifier) /
  CWE-706. LOG: "cache/state isolation — key collision resistance"
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/setup_worktree.sh:46,51,101-110`
- **Gate 0 (intended behavior?)**: Slug sanitization is intended; the absence of
  any collision/uniqueness check between the sanitized branch name and the
  cluster identity is not. The script's own comment at `:30` shows the authors
  treat `KEY` as the isolation identifier — yet `KEY` is used only for the
  worktree path (`:41`), never for the branch (`:43,51`).
- **Gate 1 (reachable?)**: Reachable. `prompts/implement.md:30` invokes
  `setup_worktree.sh "$CLUSTER_KEY" "$CLUSTER_SLUG"` once per cluster in in-place
  mode; `SKILL.md:357` lists it as a production script.
- **Gate 2a (attacker-controlled?)**: Yes, transitively. `CLUSTER_SLUG` is
  specified at `prompts/implement.md:28` as a *"lowercased dash-separated cluster
  name"* — LLM-generated (**M**) from cluster/finding titles, which in in-place
  mode are harvested from `vulnhunter`-labeled GitHub issues. Per `_common.md`,
  AP-B (any user who can open or comment on an issue — world-writable on public
  repos) supplies that text. Per the trust legend, **M** is derived from **U**,
  not an independent trust tier.
- **Gate 2b (sanitization?)**: The sanitizer at `:46` is present but is
  *collision-inducing rather than collision-resistant*:
  `tr '[:upper:]' '[:lower:]'` then `sed 's/[^a-z0-9-]/-/g'` maps every
  non-`[a-z0-9-]` byte to `-`, then `s/-\{2,\}/-/g` collapses runs and strips
  leading/trailing dashes. It is strictly many-to-one: `SQL Injection`,
  `sql_injection`, `sql.injection`, `sql--injection`, and `-sql injection-` all
  produce `sql-injection`, hence the identical branch `vulnfix/sql-injection`.
  There is **no** uniqueness check, no `KEY` suffix, and no verification that an
  existing `refs/heads/$BRANCH` belongs to *this* cluster. `:101` checks only
  that the ref exists.
- **Gate 3 (new capability?)**: Yes — a business-logic invariant violation
  (one branch/PR per cluster), which the LOG Gate-3 rules explicitly forbid
  dismissing on "self-only impact" grounds. Concretely: an AP-B attacker files an
  issue whose title sanitizes to the same slug as a genuine finding's cluster.
  At `:101` the branch already exists, so `:102` runs
  `git worktree add "$WT_PATH" "$BRANCH"` and attaches the *legitimate* finding's
  branch under the attacker cluster's `KEY` path. Subsequent commits for the
  attacker's cluster land on the legitimate branch, and — because
  `prompts/deliver.md:329-335` pushes `.vulnhunter-fix/worktrees/<KEY>/`'s branch
  to `origin` — they are appended to the already-open PR for the real
  vulnerability, under the operator's identity. The reviewer sees attacker
  commits inside a PR they have already approved in principle. The AP-B baseline
  is "can post an issue comment"; it does not include contributing commits to the
  operator's fix PRs.
- **Entry Point**: EP-7 `scripts/setup_worktree.sh` via `prompts/implement.md:30`.
- **Data Flow**:
  GitHub issue title (AP-B) → issue harvest (`prompts/parse_issues.md`) → cluster
  naming → `implement.md:28 CLUSTER_SLUG` → `setup_worktree.sh:27 SLUG` →
  `:46 sanitized_slug` (many-to-one) → `:51 BRANCH="vulnfix/${sanitized_slug}"`
  (**no `KEY` component**) → `:101 show-ref` → `:102 git worktree add "$WT_PATH"
  "$BRANCH"` → `deliver.md:329-335` pushes the branch to `origin`.
- **Root Cause**: The collision-resistant identifier (`KEY`, validated 16-hex at
  `:32` and used for the worktree path at `:41`) is deliberately excluded from the
  branch name, which is instead built solely from a lossy sanitization of
  untrusted text.
- **Exploitability**: Requires the attacker to guess or observe a co-scheduled
  cluster's slug — straightforward on a public repo where the issues being
  clustered are themselves public. The collision is deterministic once the slug
  matches. Where the legitimate worktree is still attached, `git worktree add`
  fails instead and the run aborts (denial of remediation) — a weaker but
  more-certain outcome.
- **Suggested fix**: Make the branch include the key —
  `BRANCH="${BRANCH_PREFIX}/${sanitized_slug}-${KEY}"` — or record the owning
  `KEY` in the branch's config and refuse to attach a branch owned by a different
  cluster.

---

### [VULN-SG5-005] `github.*` host pattern over-matches, letting a non-GitHub remote drive `github.com` API calls under the operator's token
- **Input**: #63 `ORIGIN` (`git remote get-url origin`)
- **Class**: CWE-1289 (improper validation of unsafe equivalence in input) /
  CWE-350 (reliance on reverse DNS / name-based trust). LOG: credential scope —
  operator token applied to an identity derived from an untrusted host
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/detect_mode.sh:72-73` (and the same rule
  duplicated at `prompts/parse_issues.md:373`)
- **Gate 0 (intended behavior?)**: Enterprise-host support is intended; the
  comment at `:69-71` states the goal is `github.<corp-domain>`. Matching
  *anything* beginning with `github.` — including hosts the operator does not
  control — exceeds that intent. The block at `:51-55` shows the authors already
  tightened one over-broad glob (`*github*`) here; this is the residue.
- **Gate 1 (reachable?)**: Reachable. `SKILL.md:46` runs `detect_mode.sh` as the
  mandatory first action of every invocation; `SKILL.md:359` lists it as the
  canonical dispatcher.
- **Gate 2a (attacker-controlled?)**: `ORIGIN` is read at `:50` from
  `git -C "$TOP" remote get-url origin` of whatever checkout the operator's CWD
  sits in. AP-A controls repository content the operator is pointed at, and a
  self-hosted forge at a `github.`-prefixed hostname (e.g. `github.evil.com`,
  or an enterprise-lookalike) satisfies the pattern. The owner/repo path segments
  are then fully attacker-chosen.
- **Gate 2b (sanitization?)**: `case "$host" in github.com|*.github.com|github.*)`
  at `:72-73`. The third alternative is unanchored on the right, so
  `github.evil.com`, `github.attacker.io`, and `github.anything` all set
  `is_github="yes"`. Nothing downstream re-validates the host: `:90-95` parse
  `owner`/`repo` out of the path and `:112`/`:127` emit
  `owner_repo=$OWNER_REPO` with **no host field**, so the host is discarded
  entirely at the boundary.
- **Gate 3 (new capability?)**: Yes. `SKILL.md:60` instructs that *"every later
  `gh` call needs `$OWNER_REPO`"*, and `gh` defaults to `github.com`. An attacker
  who controls a `github.*`-hosted remote therefore chooses which **github.com**
  `owner/repo` the operator's authenticated token operates on for the rest of the
  run — reading issues from it, and (via `prompts/deliver.md`) opening issues and
  PRs on it under the operator's identity. Per `_common.md`, the AP-A baseline is
  "can publish repository content the operator chooses to scan" and explicitly
  does **not** include emitting content under the operator's GitHub identity.
- **Entry Point**: EP-9 `scripts/detect_mode.sh`, run unconditionally at
  `SKILL.md:46`.
- **Data Flow**:
  `.git/config` remote URL → `detect_mode.sh:50 ORIGIN` → `:57-67 host` →
  `:72-73 is_github="yes"` (over-match) → `:88-96 OWNER_REPO="${owner}/${repo}"`
  (host dropped) → `:112`/`:127` `owner_repo=` on stdout → `SKILL.md:60` exports
  `$OWNER_REPO` → all downstream `gh api repos/$OWNER_REPO/...` calls, resolved
  against `github.com`.
- **Root Cause**: A right-unanchored glob is used for a host allow-list, and the
  validated host is not propagated alongside the owner/repo it authorizes, so no
  downstream consumer can re-check it.
- **Exploitability**: Requires the operator to run the skill from a checkout whose
  `origin` points at a `github.`-prefixed non-GitHub host. Plausible for a
  lookalike enterprise domain; deterministic once that condition holds.
- **Suggested fix**: Match `github.com|*.github.com` plus an explicit
  operator-configured enterprise host allow-list, and emit `host=` on the dispatch
  line so downstream `gh` calls can set `GH_HOST` (see VULN-SG5-003).

---

## SAFE / NO-MATCH (LOG-class sinks only)

- **#61 `KEY` — SAFE.** `setup_worktree.sh:32` enforces `^[0-9a-f]{16}$` before
  `KEY` reaches `WT_PATH` (`:41`), `mkdir -p` (`:86`), or `git worktree add`
  (`:102,109`). The regex admits no `/`, `.`, `-`, or whitespace, so path
  traversal and option injection via `KEY` are both foreclosed. Type-constrained.
- **#59 `VULNFIX_SKILL_DIR` — SAFE (LOG).** Reaches `COLLAB_FILE`
  (`clone_repo.sh:61`) and is gated by `[ -f "$COLLAB_FILE" ]` (`:62`); a missing
  or unreadable file skips the collaborator block entirely (fail-closed — no
  grant is issued). The file contents are then read by `python3` via argv
  (`:68,73-75`), not interpolated into source. The scope concern that *does*
  exist is the shipped content itself → VULN-SG5-002, not this variable.
- **#62 `REPO_URL`/`OWNER_REPO` — NO-MATCH for LOG.** `check_repo_access.sh` is a
  security gate ("Exit 0 = write access, Exit 1 = no write access"), so it was
  checked for fail-open behavior specifically. It fails **closed** on every path:
  `gh api` failure takes the `|| { ... exit 1; }` branch (`:15-18`); a missing
  `push` key yields Python `False` (`:20`); a Python crash makes the command
  substitution non-zero and `set -e` (`:2`) aborts; and `:22` requires exact
  equality with the string `True`. No LOG-class sink (crypto, allocation, cache,
  counter, arithmetic) is reached. Path/argv concerns → CROSS-CLASS below.
- **#63 `TARGET_REPO`/`RESULTS_PATH` — NO-MATCH for LOG.** These reach only the
  branch conditions at `:101-129` and the `key=value` stdout lines. No LOG sink.
  The output-encoding problem is CROSS-CLASS below.
- **`config.json:22 behavior.fork_visibility` — SAFE (not a finding on its own).**
  Documented at `SKILL.md:382` / `README.md:109` as configurable but never read by
  `clone_repo.sh`, which hardcodes `--visibility private` (`:55`). Ignoring the
  config fails *safe* (it can only be set to something less private than the
  hardcode). Noted as a correctness gap; the exploitable half is VULN-SG5-001.
- **Resource exhaustion — NO-MATCH.** No user-controlled size/count/limit values,
  no regex with nested quantifiers or overlapping alternation (the `sed` at
  `setup_worktree.sh:46` and `clone_repo.sh:27` are linear character classes; the
  `-\{2,\}` interval is bounded and non-nested), no archive extraction, no
  recursive parsing, and no unbounded collection allocation in scope. The one
  loop, `clone_repo.sh:76`, iterates a **P**-trust local file.
- **Crypto — NO-MATCH.** No cipher construction, hashing, KDF, or RNG call site in
  the four scripts. TLS verification is never disabled (no `-k`, `--insecure`,
  `GIT_SSL_NO_VERIFY`, or `verify=False`).
- **Prototype pollution — N/A.** No JavaScript in this partition's file scope.
- **Deserialization — SAFE.** `clone_repo.sh:75 json.load` and
  `check_repo_access.sh:20 json.load` both parse JSON only (no `pickle`, no
  `yaml.load`); inputs are a **P**-trust local file and `gh` API output
  respectively.
- **Secrets in log output — SAFE.** No `echo`/`printf` in any of the four scripts
  emits a token, password, or key. `gh` and `git` are relied on for credential
  handling and are never passed a credential on the command line, so no token
  appears in argv (visible via `ps`) either.

## Race-condition review (LOG-specific, all four scripts)

- `setup_worktree.sh:90-102` — `git worktree prune` → `[ -d "${WT_PATH}/.git" ]`
  test → `git worktree add` is a genuine **check-then-act** sequence. Not reported
  as a candidate: the interleaving requires two concurrent invocations carrying
  the *same* `KEY`, and `prompts/implement.md:30` calls the script once per
  cluster with that cluster's distinct key. The cross-cluster hazard that *is*
  reachable comes from the branch namespace rather than the timing, and is
  reported as VULN-SG5-004.
- `setup_worktree.sh:57-61` — `grep -qxF` then `>>` append to
  `.git/info/exclude` is a non-atomic read-modify-write. Concurrent runs can
  append the `.vulnhunter-fix/` line twice. No security invariant is violated by a
  duplicate ignore entry; **SAFE**.
- `clone_repo.sh:44 → :55` — the fork exists and is public for the duration of
  the round trip to `:55`, a real TOCTOU window. Not reported separately: at that
  instant the fork holds only the already-public upstream content, so the window
  itself discloses nothing. The persistent exposure is VULN-SG5-001.
- `check_repo_access.sh` → later push — write access is verified in one process
  and consumed by a later, separate push (`prompts/deliver.md:335`), a TOCTOU
  across API boundaries. Not reported: revocation between the two causes the push
  to fail closed at the server, and `deliver.md:335` already defines a fallback.
  No invariant is violated.

## Absent-input analysis (mandatory pass — all six inputs)

Every input was re-examined for fail-open behavior when omitted. No Conditional
Validation Bypass found:

- `clone_repo.sh:8-9` — `${1:?}`/`${2:?}` abort on absence. Omitting `--fork`
  takes the non-fork branch (`:106-117`), which creates no fork and therefore no
  privacy or collaborator obligation. Omitting `--fork-org` leaves `FORK_TARGET`
  empty (`:38-41`) → fork lands in the operator's own account. Supplying
  `--fork-org`/`--fork-prefix` **without** a following value triggers `set -u`
  (`:2`) on `"$2"` → abort. All fail closed.
- `collaborators.json` absent → `:62` skips the block; no grant issued. Closed.
- `setup_worktree.sh` `BASE_BRANCH` absent → three-step resolution at `:70-84`
  (origin/HEAD symref → main/master → current HEAD). If the fetch at `:107` fails,
  `|| true` swallows it, but `git worktree add` at `:109` then fails on the
  unknown ref and `set -e` aborts. Closed.
- `check_repo_access.sh:8` — `${1:?}` aborts. Closed (see #62 above).
- `detect_mode.sh` all inputs absent → `mode=none` (`:131`), and `SKILL.md:80-86`
  requires `AskUserQuestion` before proceeding. Closed.
- Note `detect_mode.sh:38` uses `set -eu` **without** `pipefail`, unlike the other
  three scripts (`set -euo pipefail`). No pipeline in that script has a
  security-relevant exit status, so this is a hygiene gap, not a finding.

---

## CROSS-CLASS referrals

Sinks reached by SG-5 inputs that belong to other class groups. Reported for the
INJ/NAV agents; **not** analyzed to completion here.

1. **CROSS-CLASS (input #58, `vulnhunter-fix/scripts/clone_repo.sh:44`, suspected
   class: INJ)** — `$FORK_TARGET` is **unquoted** in the `gh repo fork` argv while
   every neighbouring expansion is quoted. It is built at `:40` as
   `FORK_TARGET="--org $FORK_ORG"`, so a `--fork-org` value containing whitespace
   word-splits into extra `gh` arguments. CWE-88 (argument injection).
2. **CROSS-CLASS (input #58, `clone_repo.sh:44`, suspected class: INJ)** —
   `OWNER_REPO` (`:27`) is passed as the first positional to `gh repo fork`. The
   `sed` at `:27` only strips a leading `.*github\.com[:/]`; a `REPO_URL` with no
   `github.com` substring passes through unchanged, so a leading `-` reaches argv
   as an option. No `--` separator is used. CWE-88.
3. **CROSS-CLASS (input #58, `clone_repo.sh:96,108`, suspected class: NAV)** —
   `OWNER_REPO` and `FORK_FULL` are interpolated into
   `https://github.com/${...}.git`, and `TARGET_DIR` (`:9`, unvalidated) into the
   clone destination `"${TARGET_DIR}/${REPO_NAME}"`. Path segments containing
   `..` traverse in both the URL path and the destination directory. CWE-22.
4. **CROSS-CLASS (input #61, `scripts/setup_worktree.sh:107` and `:109`,
   suspected class: INJ)** — `BASE_BRANCH` (`:28`) reaches
   `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` and
   `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` with **no
   validation whatsoever**, in deliberate contrast to `KEY` (`:32`) and `SLUG`
   (`:46`). Quoting prevents word-splitting but not option injection: a value
   beginning with `-` is parsed as a `git` flag, and there is no `--` separator
   before the positional. `_common.md`'s trust table records the analogous
   `agent/clone.py:31` as *rejecting* option-like args while
   `setup_worktree.sh:107` does not. CWE-88 / CWE-78. **This is the partition's
   strongest lead and belongs to the INJ agent.**
5. **CROSS-CLASS (input #62, `scripts/check_repo_access.sh:11,15`, suspected
   class: NAV)** — the `sed` at `:11` omits the `s|/tree/.*||` clause that
   `clone_repo.sh:27` has, so `OWNER_REPO` retains extra `/`-separated segments
   and is interpolated into the API path `"repos/${OWNER_REPO}"` (`:15`). Extra
   path segments and `..` reach the GitHub API path unencoded. CWE-22 / CWE-88.
6. **CROSS-CLASS (input #63, `scripts/detect_mode.sh:112,117,122,127`, suspected
   class: INJ)** — `ORIGIN`, `TARGET_REPO`, `RESULTS_PATH`, and `TOP` are emitted
   into a single space-separated `key=value` line with no quoting, escaping, or
   newline stripping, and `SKILL.md:60` instructs the consumer to parse it *"with
   shell expansion or `awk`"*. A value containing a space or newline injects
   additional `key=value` tokens (e.g. a crafted `RESULTS_PATH` appending its own
   `root=`/`owner_repo=` field); "shell expansion" parsing additionally exposes
   the line to command substitution. CWE-74 / CWE-93.

---

## Coverage statement

All six assigned inputs (#58-#63) have a recorded disposition. All four assigned
entry-point scripts (EP-6 through EP-9) plus `collaborators.json` and
`config.json` were read in full. The mandatory absent-input pass was executed over
all six inputs, and the LOG-specific race-condition review covered all four
patterns (check-then-act, read-modify-write, fire-and-forget async, TOCTOU across
API boundaries) across all four scripts. No input terminated at a store boundary
without its consumers being traced: `collaborators.json` was traced to its `gh
api` consumer, and `detect_mode.sh` stdout was traced to `SKILL.md:46-60` and
`prompts/parse_issues.md:13`.
