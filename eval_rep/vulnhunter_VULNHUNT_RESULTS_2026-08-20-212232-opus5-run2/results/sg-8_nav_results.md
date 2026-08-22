# SG-8 — NAV class trace results

Partition: `vulnhunter-fix` shell entry & repo acquisition (`detect_mode.sh`,
`clone_repo.sh`, `check_repo_access.sh`, `setup_worktree.sh`, `collaborators.json`,
`SKILL.md:46-58`). Class group: CSRF, IDOR, auth bypass, conditional validation
bypass, identity spoofing, confused deputy, security-signal spoofing, mass
assignment, parameter pollution.

Threat-model row **G7** is all-NONE (app auth `NONE`, identity binding `NONE`,
per-resource authz `NONE`). Missing Auth Assessment applies: these are operator-run
CLI scripts, so "no inbound auth" is not itself a finding — but every **outbound**
credentialed operation whose target is selected by repo-controlled data IS
evaluated under the Resource ID Gate (CWE-639) and Confused Deputy rules.

---

## Disposition table

| # | Input | Disposition | Ref |
|---|---|---|---|
| F-1 | `TARGET_REPO` (env/positional, `detect_mode.sh:41`) | DESIGN-INTENT (NAV) + CROSS-CLASS | see F-1 note |
| F-2 | `RESULTS_PATH` (env/positional, `detect_mode.sh:42`) | DESIGN-INTENT (NAV) + CROSS-CLASS | see F-2 note |
| F-3 | `git remote get-url origin` / `git rev-parse --show-toplevel` (`detect_mode.sh:44,50`) | **CANDIDATE** | VULN-N1, VULN-N2 |
| F-4 | parsed `host`/`owner`/`repo`/`OWNER_REPO` (`detect_mode.sh:56-96`) | **CANDIDATE** | VULN-N1, VULN-N2 |
| F-5 | `REPO_URL` `$1` (`clone_repo.sh:8`) | **CANDIDATE** | VULN-N3, VULN-N4 |
| F-6 | `TARGET_DIR` `$2` (`clone_repo.sh:9`) | CROSS-CLASS | see F-6 note |
| F-7 | `--fork` / `--fork-org` / `--fork-prefix` (`clone_repo.sh:17-24`) | CROSS-CLASS | see F-7 note |
| F-8 | `VULNFIX_SKILL_DIR` (`clone_repo.sh:15,61`) | **CANDIDATE** | VULN-N6 |
| F-9 | `VULNFIX_GH_HOST` (`clone_repo.sh:26`) | **CANDIDATE** | VULN-N5 |
| F-10 | sed-derived `OWNER_REPO`/`REPO_NAME` (`clone_repo.sh:27-28`) | **CANDIDATE** | VULN-N3 |
| F-11 | `gh api user --jq .login` (`clone_repo.sh:50`) | **CANDIDATE** | VULN-N5 |
| F-12 | `collaborators.json` `.username`/`.role` (`clone_repo.sh:68-91`) | **CANDIDATE** | VULN-N6 |
| F-13 | `REPO_URL` `$1` (`check_repo_access.sh:8,11`) | **CANDIDATE** | VULN-N4 |
| F-14 | `VULNFIX_GH_HOST` (`check_repo_access.sh:13`) | **CANDIDATE** | VULN-N4 |
| F-15 | `KEY` `$1` (`setup_worktree.sh:26`) | SAFE | hex gate `setup_worktree.sh:32-35` |
| F-16 | `SLUG` `$2` (`setup_worktree.sh:27`) | SAFE (NAV) | sanitizer `setup_worktree.sh:46-51`; collision note below |
| F-17 | `BASE_BRANCH` `$3` (`setup_worktree.sh:28`) | CROSS-CLASS | see F-17 note |
| F-18 | `REPO_ROOT` / `origin/HEAD` symref (`setup_worktree.sh:37,71-72`) | CROSS-CLASS | see F-18 note |
| — | structural audit: `clone_repo.sh` vs sibling `check_repo_access.sh` | **CANDIDATE** | VULN-N7 |

---

## CANDIDATES

### [VULN-N1] `OWNER_REPO` for all credentialed `gh` operations is derived from the scanned repo's own `origin` remote with no ownership verification
- **Input**: F-3/F-4 — `git remote get-url origin` → `OWNER_REPO`
- **Class**: CWE-639 (IDOR / unverified resource identifier) + CWE-441 (confused deputy)
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/detect_mode.sh:50, 78-96, 112, 127`
- **Resource ID Gate (a)**: NO ownership check. `detect_mode.sh` parses `owner/repo`
  out of the remote URL and emits it; nothing anywhere verifies that the operator's
  authenticated `gh` identity owns, or is authorized for, that `owner/repo`.
  `check_repo_access.sh` is *not* invoked on this path — `prompts/implement.md:151`
  places it in the **fork-mode** section only, and in-place mode (the default,
  `SKILL.md:36`) never calls it.
- **Resource ID Gate (b)**: the downstream call carries the operator's **ambient
  `gh` credential** (a service/operator-level token, `SKILL.md` G7 row: "ambient
  `gh` login is a credential the tool presents, not an inbound check") and **no
  end-user identity through any channel**. Downstream cannot enforce per-caller
  authorization → confused deputy confirmed.
- **Gate 0**: NOT exempt. NAV Gate-0 exemption for CWE-639 in orchestrator/
  forwarding code applies explicitly ("do not dismiss with passthrough by design").
  The value is not an operator-chosen feature parameter — it is read out of
  untrusted repo state.
- **Gate 1 (reachable?)**: `SKILL.md:44-48` mandates the dispatcher "before any
  other action"; `SKILL.md:60` — "every later `gh` call needs `$OWNER_REPO`".
  Production consumers: `prompts/deliver.md:347` (`gh pr list --repo "$OWNER_REPO"`),
  `:378` (`gh pr create --repo "$OWNER_REPO"`), `:425` (issue comment).
  4+ production call sites. Not dead code.
- **Gate 2a (attacker-controlled?)**: YES. Per the partition trust key, repo content
  including "the `origin` remote URL" is **repo-controlled** — adversarial by
  definition. `git remote set-url origin <anything>` requires no privilege on the
  attacker's side; the value is also carried by a checkout the operator was handed.
- **Gate 2b (sanitization?)**: Only shape parsing (`:78-96`) — owner/repo split.
  Per shared rules, "format validator on an authorization sink → NO". There is no
  authorization control between `:50` and the `gh pr create --repo` sink.
- **Gate 3 (new capability?)**: The attacker gains the ability to make the
  operator's authenticated GitHub identity **open pull requests, list PRs, and
  post issue comments on a repository of the attacker's choosing**. The G7 baseline
  capability is exactly "be the repository the operator pointed the skill at" and
  explicitly NOT "execute commands in the operator's shell" or act as the operator
  on third-party repos. No cited path grants the same outcome.
- **Entry Point**: `/vulnhunter-fix` in-place mode → `SKILL.md:46-48`.
- **Data Flow**: attacker-set `origin` remote → `detect_mode.sh:50` `ORIGIN` →
  `:90-94` `OWNER_REPO` → `:112`/`:127` stdout → `SKILL.md:60` exported →
  `deliver.md:378` `gh pr create --repo "$OWNER_REPO"` with the operator's token.
- **Root Cause**: a resource identifier taken from untrusted repository metadata is
  used as the authorization scope for credentialed writes, with no check that the
  caller is entitled to that repo.
- **Exploitability**: Single-step; no race, no user interaction beyond running the
  skill in the supplied checkout.

### [VULN-N2] `github.*` host allow-list glob admits any attacker-registered `github.<tld>` domain
- **Input**: F-4 — parsed `host` from `ORIGIN`
- **Class**: CWE-290 (spoofing of a trust decision) / allow-list bypass feeding VULN-N1
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/detect_mode.sh:72-73`
- **Code**: `case "$host" in github.com|*.github.com|github.*) is_github="yes" ;; esac`
- **Gate 0**: NOT exempt — this is a security check (host trust classification)
  being circumvented, not a feature.
- **Gate 1**: `is_github` gates `:76-97`, the only producer of `OWNER_REPO`/
  `IN_GIT_REPO=yes`; consumed at `:111,116,126`. Reachable on every in-place run.
  The identical glob is duplicated at `prompts/parse_issues.md:386-393`, where it
  guards a `git clone` of `$PUBLISH_REPO` (`parse_issues.md:405-409`) — a **second,
  independent sink requiring its own fix**.
- **Gate 2a**: YES — `host` derives from the repo-controlled `origin` URL (F-3).
- **Gate 2b**: The glob IS the intended defense and it is broken. `github.*` is an
  unanchored shell glob matching any string beginning `github.`, so
  `github.attacker-owned.tld` and `github.com.attacker.net` both classify as
  GitHub. The comment at `:69-70` states the intent is GitHub Enterprise
  (`github.<corp-domain>`), which is exactly the shape an attacker can register.
- **Gate 3**: The attacker turns a non-GitHub, attacker-controlled DNS name into a
  "trusted GitHub host", which (i) unlocks the `OWNER_REPO` parse of VULN-N1 and
  (ii) at `parse_issues.md:405-409` causes a `git clone` of an attacker-hosted
  repository whose contents are then treated as the authoritative findings report
  driving remediation. Neither is in the G7 baseline.
- **Data Flow**: attacker `origin` → `:56-67` `host` → `:72-73` `is_github=yes` →
  `:76-97` `OWNER_REPO` → VULN-N1 sinks; parallel path `parse_issues.md:386-393` →
  `:405-409` `git clone "$PUBLISH_REPO"`.
- **Root Cause**: prefix glob used where a suffix/exact host match is required.
- **Exploitability**: requires registering a `github.<tld>` domain (cheap) or simply
  a `github.` -prefixed subdomain of a domain the attacker already owns.

### [VULN-N3] Unanchored `sed` lets any path segment named `github.com/` re-target the clone/fork
- **Input**: F-5/F-10 — `REPO_URL` `$1`
- **Class**: CWE-639 (unverified resource identifier) / repo-substitution
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:27-28`, sink `:44, :96, :108`
- **Code**: `OWNER_REPO=$(echo "$REPO_URL" | sed -E 's|.*github\.com[:/]||; s|\.git$||; s|/tree/.*||')`
- **Gate 0**: NOT exempt (Resource ID Gate; CWE-639 in acquisition code).
- **Gate 1**: `prompts/implement.md:160` — `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`. 1 production call site.
- **Gate 2a**: YES. `$TARGET_REPO` is operator- or model-supplied; per the trust key,
  **model** output is "second-order untrusted — the model reads unauth/repo-controlled
  text, so its output inherits that taint," and the URL commonly originates from
  attacker-controlled issue/report text.
- **Gate 2b**: none. The `sed` is greedy and unanchored to the URL authority, so
  `https://evil.example/github.com/attacker/payload` yields `OWNER_REPO=attacker/payload`,
  and `https://github.com/victim/repo?x=github.com/attacker/payload` yields the same.
  Conversely a URL containing no `github.com` at all leaves `OWNER_REPO` set to the
  entire URL string, which is then interpolated into `https://github.com/${OWNER_REPO}.git`.
  No ownership/authorization check binds the resulting `owner/repo` to the caller.
- **Gate 3**: The operator forks (`:44`), privatizes, grants collaborators on
  (`:68-91`), and clones (`:96`/`:108`) a repository **different from the URL they
  supplied**, and every downstream fix/PR is applied to that substituted repo. The
  G7/G8 baseline does not include "choose which repository the operator's token acts on."
- **Data Flow**: `$1` → `:27` `OWNER_REPO` → `:44` `gh repo fork "$OWNER_REPO"` →
  `:99` reported `"upstream"` → `:108` `git clone https://github.com/${OWNER_REPO}.git`.
- **Root Cause**: host extraction by unanchored substring rewrite instead of URL parsing.
- **Exploitability**: one crafted URL; no interaction.

### [VULN-N4] Push-access authorization is evaluated against a different repository (and a different host) than the one acted on
- **Input**: F-13/F-14 — `REPO_URL`, `VULNFIX_GH_HOST` in `check_repo_access.sh`
- **Class**: CWE-863 (incorrect authorization) / authorization-scope selection
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/check_repo_access.sh:11,13,15` vs
  `vulnhunter-fix/scripts/clone_repo.sh:26-27,96,108`
- **Gate 0**: NOT exempt — this is the authorization check itself being applied to
  the wrong subject.
- **Gate 1**: `prompts/implement.md:151` (check) then `:160` (act). Both production.
- **Gate 2a**: YES — both scripts consume the same tainted `$TARGET_REPO` (see VULN-N3
  Gate 2a) plus operator env.
- **Gate 2b**: The two parsers **diverge**:
  - `check_repo_access.sh:11` — `s|.*github\.com[:/]||; s|\.git$||` (no `/tree/` strip)
  - `clone_repo.sh:27` — same **plus** `s|/tree/.*||`
  and the hosts **diverge**:
  - `check_repo_access.sh:15` honours `GH_HOST="${VULNFIX_GH_HOST:-github.com}"`
  - `clone_repo.sh:96,108` hardcode `https://github.com/...` regardless of `VULNFIX_GH_HOST`
  So with `VULNFIX_GH_HOST=ghe.corp.example`, the "do I have push?" decision is made
  against `ghe.corp.example/<A>` while the clone (and every subsequent push/PR) targets
  `github.com/<B>`. The check never validates the resource that is actually written to.
- **Gate 3**: A "push access confirmed" verdict is obtained for a repo the operator
  controls, while the acted-on repository is a different one — the authorization
  decision is decoupled from the authorized object. Combined with
  `implement.md:152-155` (exit 1 → fork fallback), a *false positive* on the check
  suppresses the fork fallback and drives writes at the unchecked target.
- **Data Flow**: `$TARGET_REPO` → `check_repo_access.sh:11` `OWNER_REPO_A` →
  `:15` `gh api repos/${OWNER_REPO_A}` on `$GH_HOST` → exit 0 → `implement.md:160` →
  `clone_repo.sh:27` `OWNER_REPO_B` → `:108` `git clone https://github.com/${OWNER_REPO_B}.git`.
- **Root Cause**: two independent, non-identical parsers and two independent host
  resolutions for what must be a single canonical resource identity.
- **Note (fail-closed parts are fine)**: `check_repo_access.sh:15-18` (`gh api`
  failure → exit 1) and `:20-27` (`HAS_PUSH` empty on parse failure → not `"True"`
  → exit 1) both **fail closed**. Those specific paths are SAFE.

### [VULN-N5] Fork privatization is fail-open and the emitted JSON spoofs a `"visibility": "private"` attestation
- **Input**: F-9/F-11 — `VULNFIX_GH_HOST`, `gh api user --jq .login`
- **Class**: CWE-290 / security-signal spoofing + fail-open security control (CWE-636/754)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:50, 55, 58, 96, 99`
- **Gate 0**: NOT exempt — shared rules: "Gate 0 does NOT apply when the designed
  behavior is a security check being conditionally skipped."
- **Gate 1**: `prompts/implement.md:160` with `--fork`. Production.
- **Gate 2a**: YES (indirect). `VULNFIX_GH_HOST` is operator env, but the *failure*
  it induces is deterministic, and the false `"private"` signal is consumed by the
  orchestrating LLM/operator as the basis for publishing exploit code.
- **Gate 2b**: none — the failure is explicitly discarded.
  - `:26,44` apply `GH_HOST`; `:50` (`gh api user`), `:55` and `:58` (`gh repo edit`)
    do **not**. On a GHE deployment the fork is created on GHE while `gh repo edit`
    addresses `github.com/<login>/<name>`, which does not exist → 404.
  - `:55` `gh repo edit "$FORK_FULL" --visibility private ... 2>&1 || true` —
    the `|| true` swallows the 404 under `set -euo pipefail`.
  - `:96` then clones `https://github.com/${FORK_FULL}.git` — again ignoring `GH_HOST`.
  - `:99` unconditionally prints `"visibility": "private"` as a **hardcoded literal**,
    never read back from the API.
- **Gate 3**: The consumer of this JSON is told the fork is private when it
  demonstrably is not. Working exploit demos and fixes for **unremediated**
  vulnerabilities in the target are then pushed to a repository that is
  internet-readable. That outcome is not reachable via any other cited path; no
  active attacker is even required.
- **Data Flow**: `:44` fork created → `:55` privatization fails, discarded →
  `:58` issues-enable fails, discarded → `:96` clone → `:99` JSON asserts
  `"visibility":"private"` → consumed by `implement.md`/`deliver.md`.
- **Root Cause**: a security-state change is best-effort, its failure is masked, and
  the success signal is a constant rather than a verified read-back.

### [VULN-N6] Collaborator ACL grant loop applies an unvalidated `role` from an env-selected file
- **Input**: F-8 (`VULNFIX_SKILL_DIR`), F-12 (`collaborators.json` `.username` / `.role`)
- **Class**: CWE-915 (unfiltered field → privilege assignment) / CWE-863
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:15, 61-92`; `vulnhunter-fix/collaborators.json:2-7`
- **Request Body Gate (applied to the ACL document)**:
  - (b) fields: `username` (principal) and `role` (**privilege level** — role/permission
    field, the archetypal restricted field). Shipped default is `"role": "admin"`.
  - (d) the mapper is `:80-88`: it copies `role` **unconditionally** into
    `-f permission={role}` with no whitelist (`admin|maintain|write|triage|read`),
    no enum check, and no cap. Every value the file supplies becomes the granted
    permission on the operator's fork.
  - (e) no higher-trust endpoint overrides it — there is no filtering anywhere.
- **Gate 0**: NOT exempt. Adding collaborators is intended; *not validating the
  privilege level, and letting the file's location be chosen by an env var* is not.
- **Gate 1**: `:61-92`, reached whenever `--fork` is used (`implement.md:160`) and
  `$COLLAB_FILE` exists. `clone_repo.sh:15` is the sole reader of `VULNFIX_SKILL_DIR`.
- **Gate 2a**: `VULNFIX_SKILL_DIR` defaults to `$(dirname "$0")/..`, but any value in
  the invoking environment redirects `COLLAB_FILE` to an arbitrary JSON file —
  including one **inside the repository under scan**. The only channel that sets it
  is the skill LLM's Bash invocation, and LLM output is **model** trust = second-order
  untrusted per this partition's trust key.
- **Gate 2b**: none on `role`; none on `SKILL_DIR` (no containment check against the
  script's install root). Note `:64-91` *is* correctly hardened against shell/Python
  string escape (argv + quoted heredoc) — that defense is real but orthogonal.
- **Gate 3 (contested — flag for Phase 2b)**: outcome = attacker-named principals
  receive `admin` on the operator's fork of the target. Counter-argument: an LLM
  steerable into setting `VULNFIX_SKILL_DIR` could equally be steered into running
  `gh api ... -X PUT -f permission=admin` directly, which is the same outcome via the
  same credential and channel. Recorded as CANDIDATE because the ACL sink itself
  performs no role validation; Phase 2b should adjudicate the capability-equivalence
  argument. Minimum defensible outcome: hardening (constrain `SKILL_DIR` to the
  install root, whitelist roles).

### [VULN-N7] `clone_repo.sh` performs credentialed, state-changing GitHub operations without invoking the module's own authorization helper
- **Input**: structural (MANDATORY Post-Trace Audit: Authorization Helper Coverage)
- **Class**: CWE-862 (missing authorization)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:44, 55, 58, 68-91, 96, 108`
- **Finding**: `scripts/check_repo_access.sh` is the sibling authorization helper in
  this module — it exists solely to answer "is the caller authorized on this repo?".
  `clone_repo.sh` creates a fork, mutates repository visibility, enables issues, and
  **grants collaborator ACLs** on an `OWNER_REPO`/`FORK_FULL` derived from untrusted
  input (VULN-N3), and never calls it. `setup_worktree.sh` and `detect_mode.sh` are
  local-only and are not comparable siblings; `clone_repo.sh` is.
- Ordering ("Step 1: check access, Step 2: clone") is enforced **only by prose** in
  `prompts/implement.md:148-160`, not by code. `clone_repo.sh` is directly invocable
  and has no internal guard. Per the NAV class file, prose/naming/convention is not
  proof of enforcement.
- This is emitted as an **independent** finding per the class file's explicit
  instruction not to subsume CWE-862 into co-located CWE-639 findings (VULN-N3/N4).
- **Gate 1**: 1 production call site (`implement.md:160`); the script is production code.
- **Gate 3**: `NAV Gate 3 exemption applies` — CWE-306/862 findings whose baseline
  derives from all-NONE auth fields (G7) are immune to Gate 3 elimination. Missing
  authorization cannot pre-authorize the operations it fails to protect.

---

## SAFE

- **F-15 `KEY`** — `setup_worktree.sh:32-35` enforces `^[0-9a-f]{16}$` and exits 1
  otherwise, *before* `KEY` reaches `WT_PATH` (`:41`). Type-constrained; the gate
  fails closed. SAFE.
- **F-16 `SLUG` (NAV)** — `setup_worktree.sh:46-51` lowercases and reduces to
  `[a-z0-9-]`, collapses runs, trims, and exits 1 on empty. No authorization or
  identity decision rides on `SLUG`. SAFE for NAV.
  *Non-NAV note (integrity, not authz):* the sanitizer is lossy, so two distinct
  cluster names can collapse to the same `sanitized_slug`; `:101-102` then attaches
  the **pre-existing** branch, merging two unrelated findings' fixes onto one branch.
  Flagged for the LOG group as an integrity/collision concern, not claimed here.
- **`check_repo_access.sh:15-18`** — `gh api` failure → error JSON + `exit 1`.
  **Fails closed.** SAFE.
- **`check_repo_access.sh:20-27`** — `HAS_PUSH` compared with `= "True"`; any parse
  failure yields empty → falls to the `else` → `exit 1`. **Fails closed.** SAFE.
- **`clone_repo.sh:64-91`** — values passed via `argv` into a single-quoted heredoc;
  no shell/Python string-context escape. SAFE (as a sanitizer for *that* context;
  the missing `role` whitelist is VULN-N6 and is a different concern).
- **`detect_mode.sh:62-66`** — userinfo stripping (`host="${host#*@}"`) correctly
  defeats `https://github.com@evil.example/o/r` (host resolves to `evil.example`,
  which then fails the glob). SAFE for that specific vector.

---

## CROSS-CLASS

- **CROSS-CLASS (F-1, `detect_mode.sh:112,117,122` → SKILL.md:46-48, suspected INJ)** —
  `TARGET_REPO` is echoed verbatim into the `mode=... target=$TARGET_REPO` stdout line,
  which `SKILL.md:60` instructs the agent to parse "with shell expansion". Per the
  partition threat model (G7 attacker note), that line is shell-expanded by the
  orchestrating agent → command injection. NAV disposition: DESIGN-INTENT (an
  operator naming their own target repo is the feature); the expansion is INJ.
- **CROSS-CLASS (F-2, `detect_mode.sh:112,117` → SKILL.md:46-48, suspected INJ)** —
  same shell-expansion sink for `RESULTS_PATH`; additionally unquoted/unvalidated as
  a filesystem path in `parse_issues.md` Step 0. NAV disposition: DESIGN-INTENT.
- **CROSS-CLASS (F-3, `detect_mode.sh:112,127`, suspected INJ)** — `origin=$ORIGIN` is
  the *repo-controlled* field on the same shell-expanded line. This is the strongest
  variant of the above (no operator involvement at all) and should be prioritized by
  the INJ group. Its NAV consequences are VULN-N1/N2, filed above.
- **CROSS-CLASS (F-6, `clone_repo.sh:96,108`, suspected INJ / path)** — `TARGET_DIR`
  `$2` is interpolated into the clone destination `"${TARGET_DIR}/${REPO_NAME}"` with
  no containment check. No NAV sink.
- **CROSS-CLASS (F-7, `clone_repo.sh:40,44`, suspected INJ)** —
  `FORK_TARGET="--org $FORK_ORG"` is expanded **unquoted** at `:44`, so `--fork-org`
  content word-splits into `gh repo fork` argv (argument injection, CWE-88).
  NAV disposition: choosing the fork org is an operator feature → DESIGN-INTENT for NAV.
- **CROSS-CLASS (F-17, `setup_worktree.sh:107` and `:109`, suspected INJ / CWE-88)** —
  `BASE_BRANCH` `$3` has **no validation** between `:28` and the sinks
  `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` (`:107`) and
  `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` (`:109`), in stark
  contrast to `KEY` (`:32`) and `SLUG` (`:46`) which are both gated. A value such as
  `--upload-pack=<cmd>` lands in git option position. Note `:107` also ends in
  `|| true`, masking the failure of the sink it feeds. NAV disposition: NO-MATCH
  (base-branch selection carries no authorization decision).
- **CROSS-CLASS (F-18, `setup_worktree.sh:71-72` → `:107`/`:109`, suspected INJ / CWE-88)** —
  **materially strengthens F-17's reachability.** When `$3` is omitted, `BASE_BRANCH`
  is auto-derived from `git symbolic-ref --short refs/remotes/origin/HEAD | sed 's|^origin/||'`.
  Git ref path components permit `-` and `=`, so a **planted ref in the scanned repo**
  (e.g. `refs/remotes/origin/--upload-pack=…`) reaches the same unvalidated git-option
  sinks with **no LLM steering and no operator argument** — pure repo-controlled input.
  The INJ group should evaluate this path, not only the `$3` path.
  `REPO_ROOT` (`:37`) is also unvalidated and flows into `WT_PATH` (`:41`) and the
  `.git/info/exclude` write (`:56-60`); no NAV sink.

---

## NO-MATCH

None. Every assigned input resolved to CANDIDATE, SAFE, DESIGN-INTENT, or CROSS-CLASS.

---

## Absent-input analysis (mandatory)

| Omitted input | Behavior when absent | Verdict |
|---|---|---|
| `TARGET_REPO` + `RESULTS_PATH` (`detect_mode.sh:100-103`) | `HAS_ARGS=no` → falls through to `:126` `mode=in_place` using `OWNER_REPO` derived **entirely from the untrusted `origin` remote**. Omitting the trusted operator-supplied target is what *activates* the untrusted path. | Fail-to-untrusted — folded into **VULN-N1** |
| `TARGET_REPO` only | `:111` in-place + `results=` field; still repo-derived `OWNER_REPO` | folded into VULN-N1 |
| `--fork` (`clone_repo.sh:30`) | else-branch `:106-116`: direct clone; no fork, no privatization, no ACL grant. No security check skipped. | SAFE |
| `VULNFIX_GH_HOST` (`clone_repo.sh:26`, `check_repo_access.sh:13`) | defaults to `github.com`, which makes check and clone *agree*. The divergence appears only when it IS set. | see VULN-N4/N5 |
| `collaborators.json` missing (`clone_repo.sh:62`) | `[ -f ]` false → block skipped. A **grant** is skipped, not a check. | SAFE |
| `$3` base branch (`setup_worktree.sh:70-84`) | resolved from repo-controlled `origin/HEAD`, then `main`/`master`, then current HEAD | CROSS-CLASS(INJ) F-18 |
| `check_repo_access.sh` never invoked in in-place mode | `implement.md:151` sits in the fork-mode section; in-place mode pushes directly and relies on `deliver.md:335` to handle a permission-denied at push time. That is a genuine fail-closed backstop for *push*, but it does **not** run before `gh pr create --repo "$OWNER_REPO"` (`deliver.md:378`). | Supports **VULN-N1** and **VULN-N7**; not a standalone CVB |
| `.git/info/exclude` absent (`setup_worktree.sh:57`) | `[ -f ]` false → work dir never excluded → `.vulnhunter-fix/` (containing worktrees and PoCs) becomes committable. Hygiene, not authz. | Noted, not claimed |

**Companion-input pattern**: none found in this partition — no security block here is
gated on the presence of a *different* input than the one it validates. The nearest
analogue (`VULNFIX_GH_HOST` present → check and action target different hosts) is
captured as VULN-N4.

---

## Completeness

18/18 assigned inputs dispositioned. 7 CANDIDATEs (VULN-N1..N7), 6 SAFE
determinations, 7 CROSS-CLASS referrals (6 INJ, 1 LOG note), 2 DESIGN-INTENT
(F-1, F-2, both with INJ referrals). Absent-input analysis completed.
MANDATORY Post-Trace Audit (Authorization Helper Coverage) completed → VULN-N7.
