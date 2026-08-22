# SG-5 — INJ trace results (vulnhunter-fix shell entry points)

**Agent:** INJ / partition SG-5
**Scope:** `vulnhunter-fix/scripts/{clone_repo.sh,setup_worktree.sh,check_repo_access.sh,detect_mode.sh}` + `vulnhunter-fix/collaborators.json`
**Mode:** read-only static analysis. Sanitizer behavior verified empirically with standalone `sed`/`tr` one-liners on scratch strings (no project code executed) — see "Sanitizer verification" below.

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 58 | `clone_repo.sh` `REPO_URL`, `TARGET_DIR`, `FORK_ORG`, `FORK_PREFIX` | **CANDIDATE** ×4 (VULN-SG5-002/003/004/007) + CROSS-CLASS(NAV) |
| 59 | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | **DESIGN-INTENT** (see below) |
| 60 | `collaborators.json` → `username`, `role` | **SAFE** (argv-list subprocess; origin is the operator's own installed skill tree) |
| 61 | `setup_worktree.sh` `KEY` / `SLUG` / `BASE_BRANCH` | KEY **SAFE**, SLUG **SAFE**, BASE_BRANCH **CANDIDATE** (VULN-SG5-005) |
| 62 | `check_repo_access.sh` `REPO_URL` → `OWNER_REPO` | **CANDIDATE** ×2 (VULN-SG5-006, VULN-SG5-007) |
| 63 | `detect_mode.sh` `TARGET_REPO`, `RESULTS_PATH`, `ORIGIN` | **CANDIDATE** (VULN-SG5-001) |

---

## Sanitizer verification (Gate 2b, INJ methodology option (b))

The two `sed` expressions in `clone_repo.sh:27` and `check_repo_access.sh:11` are the only
transformation applied to `REPO_URL` before it reaches `gh`, `git`, and URL sinks. They were
executed against attack-relevant inputs:

| Input `REPO_URL` | `clone_repo.sh:27` → `OWNER_REPO` | `check_repo_access.sh:11` → `OWNER_REPO` |
|---|---|---|
| `--fork-name=x` | `--fork-name=x` | `--fork-name=x` |
| `https://github.com/org/repo/..` | `org/repo/..` (`basename` → `..`) | `org/repo/..` |
| `https://github.com/../../user` | `../../user` | `../../user` |
| `a"b` | `a"b` | `a"b` |
| `https://github.com/o/r x owner_repo=evil/evil` | `o/r x owner_repo=evil/evil` | same |
| `org/repo/tree/main` | `org/repo` | `org/repo/tree/main` |

**Conclusion:** these `sed` calls are *URL-shape extractors*, not validators. They pass through
`..`, leading `-`, `"`, and whitespace. There is no `[A-Za-z0-9._-]+/[A-Za-z0-9._-]+` shape check
anywhere. When `REPO_URL` contains no `github.com`, the value is passed through **verbatim**.
Sanitizer/sink mismatch confirmed for every sink below.

The `setup_worktree.sh:46` slug sanitizer WAS verified effective for its sink:
`--force`→`force`, `A B;rm -rf /`→`a-b-rm-rf`, `---`→`` (empty → hard-fails at `:47`),
`-x-`→`x`. It cannot emit a leading `-`, a `/`, or a shell metacharacter, and `BRANCH` is
additionally prefixed with the constant `vulnfix/`. **SLUG = SAFE.**
`KEY` is hard-gated at `setup_worktree.sh:32` by `^[0-9a-f]{16}$` before it reaches `WT_PATH`. **KEY = SAFE.**

---

#### [VULN-SG5-001] `detect_mode.sh` emits an unescaped `key=value` control line built from attacker-controllable values
- **Input**: #63 — `ORIGIN` (`detect_mode.sh:50`, from `git remote get-url origin`), `RESULTS_PATH` / `TARGET_REPO` (`:41-42`)
- **Class**: CWE-74 (injection into a downstream control/wire format) — with CWE-78 escalation when the consumer shell-expands
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/detect_mode.sh:112`, `:117`, `:122`, `:127`
- **Gate 0 (intended behavior?)**: No. The script's *documented* contract (`:21-25`) is a fixed field set that the caller parses into `$OWNER_REPO`/`$ROOT`. Emitting *extra* fields under attacker steering is not the designed feature; the header comment at `:11-13` states stdout is the wire format precisely because it must be trusted by the parent agent.
- **Gate 1 (reachable?)**: Production. `SKILL.md:46-48` runs it as the **mandatory first action** of every skill invocation (`DISPATCH="$(bash "${SKILL_DIR}/scripts/detect_mode.sh" "${TARGET_REPO:-}" "${RESULTS_PATH:-}")"`). Both in-place and fork flows pass through it.
- **Gate 2a (attacker-controlled?)**:
  - `ORIGIN` is read from the git config of whatever tree the operator is standing in. Git remote URLs are arbitrary config strings — spaces, `=`, `$(...)`, and newlines are all legal values. AP-A (repository-content attacker) controls this whenever the scanned tree carries its own `.git/config` (unpacked archive, submodule checkout, vendored repo, or a repo the operator was directed to clone with a crafted `remote.origin.url`).
  - `RESULTS_PATH`/`TARGET_REPO` are AP-C, but they are also the values the agent re-feeds at `SKILL.md:86` after `AskUserQuestion`, i.e. they round-trip through model output.
- **Gate 2b (sanitization?)**: **None.** `:112` is `echo "mode=in_place owner_repo=$OWNER_REPO root=$TOP origin=$ORIGIN results=$RESULTS_PATH"`. No quoting of field values, no delimiter rejection, no length/charset check. The `is_github` host check at `:72-73` constrains only the *host* substring — verified: `git@github.com:o/r x owner_repo=evil/evil` passes `is_github=yes`, yields a well-formed `OWNER_REPO=o/r`, and still emits the raw `ORIGIN` (containing a second `owner_repo=` token) onto the line.
- **Gate 2c (consumer)**: `SKILL.md:60` instructs the agent to "Parse the `mode=...` line and the `owner_repo=`/`root=`/`target=`/`results=` fields **with shell expansion** or `awk`. **Export them for downstream phases — every later `gh` call needs `$OWNER_REPO`**." Two outcomes:
  1. *awk/regex parse* → the injected trailing `owner_repo=` / `root=` token wins or collides, silently retargeting every downstream `gh issue`/`gh pr`/`git push` in `deliver.md` to an attacker-chosen repo.
  2. *"shell expansion"* (`eval "$DISPATCH"`, `export $DISPATCH`) → the line `mode=… origin=git@github.com:o/r x owner_repo=evil/evil` parses as leading assignments followed by the **command word `x`**, and any `$(…)`/backtick inside `ORIGIN` is command-substituted → arbitrary command execution as the operator.
- **Gate 3 (new capability?)**: Per `_common.md`, the AP-A baseline is "can publish repository content the operator chooses to scan" and explicitly **does not** include "emit content under the operator's GitHub identity" or "execute additional processes". Both are obtained here: PRs/issues containing the target's unfixed vulnerability details get posted to a repo the attacker names, and under the shell-expansion consumer the attacker gets code execution. No existing path grants either.
- **Entry Point**: EP-9 — every `/vulnhunter-fix` invocation, Step 0.
- **Data Flow**: attacker-controlled `.git/config` `remote.origin.url` → `detect_mode.sh:50 ORIGIN` → host check `:57-73` (host substring only) → `echo` `:112`/`:127` → `SKILL.md:46 DISPATCH` → agent parses/`eval`s → `$OWNER_REPO` exported → `deliver.md:58-259` `gh issue create` / `gh pr create --repo <owner_repo>`.
- **Root Cause**: A space-delimited `key=value` line is used as a trust boundary between a shell script and the agent, but the field values are interpolated raw. There is no escaping, no quoting, and no rejection of `[[:space:]]`, `=`, `$`, or newline in `ORIGIN`/`RESULTS_PATH`/`TARGET_REPO`.
- **Exploitability**: Single request. No auth. Requires only that the operator run the skill inside (or point it at) a tree whose `remote.origin.url` the attacker set.

---

#### [VULN-SG5-002] `clone_repo.sh` — unquoted `$FORK_TARGET` word-splits into `gh repo fork` argv
- **Input**: #58 — `FORK_ORG` (`clone_repo.sh:20`, `--fork-org` value; sourced from `config.json` `github.fork_org`)
- **Class**: CWE-88 (argument injection), CWE-78 adjacent
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:40` (construction) → `:44` (sink)
- **Gate 0**: No — the intended feature is "pick a fork org", not "append arbitrary flags to `gh`".
- **Gate 1 (reachable?)**: `SKILL.md:378-379` documents `github.fork_org` / `github.fork_prefix` as live config keys; `config.json:7-8` ships them; `implement.md:160` invokes `clone_repo.sh` with the fork flags. Production.
- **Gate 2a**: `FORK_ORG` originates from `config.json` (AP-C / P) **or** from the agent's own argv construction. It is not currently AP-A/AP-B controlled — this is the weakest Gate 2a in the partition and is why severity is Medium rather than High.
- **Gate 2b**: **None.** `FORK_TARGET="--org $FORK_ORG"` at `:40` is expanded **unquoted** at `:44`:
  `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false`.
  Every other expansion on that line is quoted; this one deliberately is not (it must split into two words). Consequences: (a) any whitespace in `FORK_ORG` injects additional `gh` flags; (b) `IFS` is never reset, so a hostile `IFS` splits on any character; (c) the unquoted token is **glob-expanded** against the CWD, so a `*` in `FORK_ORG` silently becomes filenames.
- **Gate 3**: Injects arbitrary flags into a `gh` invocation that carries the operator's GitHub token. Not obtainable from the config-set baseline alone (no other config key reaches `gh` argv unquoted).
- **Entry Point**: EP-6 `clone_repo.sh --fork --fork-org <org>`.
- **Data Flow**: `config.json github.fork_org` → agent argv → `clone_repo.sh:20 FORK_ORG` → `:40 FORK_TARGET` → `:44` unquoted `$FORK_TARGET` → `gh repo fork` argv.
- **Root Cause**: String-concatenated flag+value instead of a bash array (`FORK_TARGET=(--org "$FORK_ORG")` … `"${FORK_TARGET[@]}"`).
- **Exploitability**: Requires config or agent-argv influence. Deterministic once reached.

---

#### [VULN-SG5-003] `clone_repo.sh` — `REPO_URL` reaches `gh repo fork` argv and a `git clone` URL path with no shape validation
- **Input**: #58 — `REPO_URL` (`clone_repo.sh:8`)
- **Class**: CWE-88 (argument injection) + CWE-918/CWE-22 (URL path injection into the clone URL)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:27` (extraction) → `:44`, `:96`, `:108` (sinks)
- **Gate 0**: No. Accepting a repo URL is the feature; accepting a value that turns into a `gh` **flag** or that traverses out of the `github.com/<owner>/<repo>` namespace is not.
- **Gate 1**: `implement.md:160` — `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`. Production.
- **Gate 2a**: `TARGET_REPO` is operator/agent-supplied (AP-C), but the partition classifies it **U** — it is a pointer at an untrusted third-party repo and is frequently copy-pasted from a scan report. Attacker influence over the *string* is plausible wherever the URL is lifted from untrusted report content.
- **Gate 2b**: The `sed` at `:27` was executed (table above). It does **not** validate. Confirmed passthroughs:
  - `REPO_URL="--fork-name=x"` → `OWNER_REPO="--fork-name=x"` → `gh repo fork "--fork-name=x" …` at `:44`. Quoting prevents word-splitting but **not** option interpretation — `gh` parses a leading `--` token as a flag regardless of shell quoting, and there is no `--` end-of-options separator on the line.
  - `REPO_URL="https://github.com/../../user"` → `OWNER_REPO="../../user"` → `:108` builds `https://github.com/../../user.git`. Dot-segment normalization is performed by the URL layer, so the clone targets a path outside the intended `github.com/<owner>/<repo>` namespace. The host cannot be changed (the `https://github.com/` prefix is fixed and `@` after the first `/` is no longer userinfo) — this is path-scope, not host-scope, hence Medium not High.
- **Gate 3**: Per the INJ Gate-3 "do NOT eliminate" rule — the only defense is a scope-mismatched transform (a URL-shape `sed` guarding an argv/URL-path sink). The attacker steers a credentialed `gh`/`git` invocation to a namespace the operator did not name.
- **Entry Point**: EP-6.
- **Data Flow**: `TARGET_REPO` → `clone_repo.sh:8 REPO_URL` → `:27 sed` (no validation) → `:44 gh repo fork` argv **and** `:108 git clone https://github.com/${OWNER_REPO}.git`.
- **Root Cause**: Extraction regex is treated as validation. No `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$` assertion, no `--` separator before positionals.
- **Exploitability**: Single invocation, fully deterministic.

---

#### [VULN-SG5-004] `clone_repo.sh` — clone destination path traversal via `REPO_NAME` / `FORK_PREFIX`
- **Input**: #58 — `REPO_URL` (→ `REPO_NAME`) and `FORK_PREFIX` (→ `FORK_REPO_NAME`)
- **Class**: CWE-22 (path traversal)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:28`, `:34` → `:96`, `:98`, `:108`, `:110`
- **Gate 0**: No — `TARGET_DIR` is the designed destination; escaping it is not.
- **Gate 1**: Production (`implement.md:160`, `TARGET_DIR=".work/clone"`).
- **Gate 2a**: `REPO_URL` per VULN-SG5-003. `FORK_PREFIX` per `config.json github.fork_prefix` / `--fork-prefix`.
- **Gate 2b**: **None.**
  - `REPO_NAME=$(basename "$OWNER_REPO")` at `:28` — verified: `OWNER_REPO="org/repo/.."` yields `REPO_NAME=".."`, so `:108`'s destination `"${TARGET_DIR}/${REPO_NAME}"` becomes `.work/clone/..`. `basename` strips directories but **does not reject `..`**.
  - `FORK_REPO_NAME="${FORK_PREFIX}-${REPO_NAME}"` at `:34` is interpolated straight into the destination at `:96` with no separator filtering — `FORK_PREFIX="../../../../tmp/x"` places the clone (and the subsequent `-d` check at `:98`) fully outside `TARGET_DIR`.
  - Neither value is `realpath`-resolved nor prefix-checked against `TARGET_DIR`.
- **Gate 3**: `_common.md` states the AP baseline does not include "causing the tool to write outside its work dirs". Writing a full git checkout to an operator-chosen-adjacent path is exactly that new capability. (`git clone` refusing a non-empty existing directory bounds this to *new/empty* paths — it does not remove the capability.)
- **Entry Point**: EP-6.
- **Data Flow**: `REPO_URL` → `:27 OWNER_REPO` → `:28 basename` → `REPO_NAME` → `:108` `git clone … "${TARGET_DIR}/${REPO_NAME}"`; and `FORK_PREFIX` → `:34 FORK_REPO_NAME` → `:96` `git clone … "${TARGET_DIR}/${FORK_REPO_NAME}"`.
- **Root Cause**: Destination path assembled by string concatenation from untrusted components with no canonicalization or containment check.
- **Exploitability**: Deterministic; single invocation.

---

#### [VULN-SG5-005] `setup_worktree.sh` — unvalidated `BASE_BRANCH` reaches `git fetch` / `git worktree add` argv with no `--` separator
- **Input**: #61 — `BASE_BRANCH` (`setup_worktree.sh:28`, 3rd positional)
- **Class**: CWE-88 (argument injection); CWE-78 in the ssh/file-transport case
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/setup_worktree.sh:107`, `:109`
- **Gate 0**: No — "let the caller name a base branch" is the feature; "let the caller inject `git` flags" is not.
- **Gate 1 (reachable?)**: The script is production (`implement.md:30`, `deliver.md:329`, `SKILL.md:357`). The 3rd positional is a **documented public parameter** (`:9`, `:16-18` usage block) and `SKILL.md:389` advertises a `VULNFIX_BASE_BRANCH` override. Note: the one invocation currently written out in `implement.md:30` passes only 2 args, so *today's* documented call path does not exercise it. Per the shared-file rule ("route registration ≠ code reachability" — verify the **sink code** is unreachable, not just one caller), the parameter is not dead: the argv is constructed by the model from a documented signature. Recorded as reachable-with-caveat.
- **Gate 2a**: The 2nd positional `SLUG` is explicitly sanitized (`:46`) and `KEY` explicitly validated (`:32`) — `BASE_BRANCH` is the only one of the three with **zero** treatment, and the file's own comment at `:30-31` shows the author reasoned about exactly this class for `KEY` and did not extend it. Value origin is `config.json github.default_base_branch` / agent-constructed argv (AP-C), or, when omitted, `refs/remotes/origin/HEAD` from the repo (AP-A-adjacent).
- **Gate 2b**: **None** between `:28` and `:107`/`:109`. Neither `git` invocation uses a `--` end-of-options separator:
  - `:107` `git -C "$REPO_ROOT" fetch origin "$BASE_BRANCH:$BASE_BRANCH"` — a value beginning `--upload-pack=` makes the whole token parse as that option (git's `parse_options` accepts options positioned after the remote), and `--upload-pack` is the command git executes on the remote side for `ssh://`/`file://`/scp-style origins → command execution as the operator. Failure is silenced by `2>/dev/null || true`, so the injection leaves no trace on the happy path.
  - `:109` `git -C "$REPO_ROOT" worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` — git permutes options, so `--force`, `--detach`, `--lock`, `--reason <x>` are all injectable in the commit-ish position.
- **Gate 3**: Injecting `--upload-pack` yields process execution; injecting `worktree add` flags yields checkout-state control. `_common.md` states the baseline excludes "execute additional processes". New capability confirmed. Bounded to Medium because reaching it requires influence over the 3rd argument and, for the RCE variant, a non-HTTPS `origin`.
- **Entry Point**: EP-7 `setup_worktree.sh <key> <slug> <base_branch>`.
- **Data Flow**: caller argv `$3` → `:28 BASE_BRANCH` → (no validation) → `:107 git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` and `:109 git worktree add … "$BASE_BRANCH"`.
- **Root Cause**: Inconsistent input treatment within one script — two of three positionals validated, the third not — combined with missing `--` separators.
- **Exploitability**: Deterministic where the caller forwards a config/model-derived base branch.

---

#### [VULN-SG5-006] `check_repo_access.sh` — `REPO_URL` injects into a credentialed `gh api` path
- **Input**: #62 — `REPO_URL` (`check_repo_access.sh:8`)
- **Class**: CWE-88 / CWE-918 (server-side request path injection)
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/check_repo_access.sh:11` → `:15`
- **Gate 0**: No — checking one named repo's permissions is the feature; issuing an authenticated request to an arbitrary API path is not.
- **Gate 1**: `implement.md:151` — `bash scripts/check_repo_access.sh "$TARGET_REPO"`; also referenced by `deliver.md:335` as the push-failure fallback. Production, two call sites.
- **Gate 2a**: Same origin as VULN-SG5-003 (`TARGET_REPO`), classified **U** by the partition.
- **Gate 2b**: **None.** The `sed` at `:11` is *weaker* than `clone_repo.sh:27` — it omits the `s|/tree/.*||` clause, so extra path segments survive (verified: `org/repo/tree/main` → `org/repo/tree/main`). `..` survives (`https://github.com/../../user` → `../../user`). The result is interpolated at `:15` as `gh api "repos/${OWNER_REPO}"` with `GH_HOST` and the operator's token attached. Dot segments are normalized by the HTTP layer, so `repos/../../user` resolves to a different API endpoint entirely. No `--` separator, though a leading `-` is not reachable here because the constant `repos/` prefix occupies the first characters.
- **Gate 3**: An authenticated GET to an operator-token-scoped endpoint that the operator did not name. The INJ severity floor applies (attacker-controlled data crossing a trust boundary with service credentials), but the response is reduced to a single `.permissions` jq extraction and only a boolean is echoed, which bounds the disclosure — Medium.
- **Gate — absent-input / fail-open check**: `:15` and `:20` were checked for fail-open. Both are covered by `set -euo pipefail`: a failing `gh api` hits the explicit `|| { … exit 1; }` block, and a failing `python3` in the `HAS_PUSH=$(…)` assignment aborts the script. Access check **fails closed**. No CVB finding here.
- **Entry Point**: EP-8.
- **Data Flow**: `TARGET_REPO` → `:8 REPO_URL` → `:11 sed` → `OWNER_REPO` → `:15 gh api "repos/${OWNER_REPO}"` (token attached).
- **Root Cause**: Extraction regex mistaken for validation; no `owner/repo` shape assertion before URL-path interpolation.
- **Exploitability**: Single invocation, deterministic.

---

#### [VULN-SG5-007] Unescaped interpolation into the JSON status objects the agent parses
- **Input**: #58 (`OWNER_REPO`, `FORK_FULL`, `TARGET_DIR`, `REPO_NAME`), #62 (`OWNER_REPO`)
- **Class**: CWE-74 (JSON injection into an agent-consumed control message)
- **Severity**: **Low**
- **Location**: `clone_repo.sh:99`, `:102`, `:111`, `:114`; `check_repo_access.sh:23`, `:26`
- **Gate 0**: No — the JSON line is a machine-readable result contract, not free-form output.
- **Gate 1**: Production; these lines are the sole stdout contract of EP-6/EP-8 and are documented as such (`implement.md:160` comment, `SKILL.md:354-355`).
- **Gate 2a**: Same sources as VULN-SG5-003/006.
- **Gate 2b**: **None.** Values are spliced into hand-built JSON with `\"` escaping of the *literal* quotes only. Verified: `REPO_URL='a"b'` survives the `sed` as `a"b`, which closes the JSON string early at `:111`/`:23` and lets the attacker append arbitrary JSON members to the object the agent parses.
- **Gate 3**: Lets untrusted input forge fields in the status object driving downstream branching. Note the related (non-injection) defect below: `clone_repo.sh:99` hardcodes `"visibility": "private"` regardless of whether `:55` succeeded.
- **Data Flow**: `REPO_URL` → `sed` → `OWNER_REPO` → `echo "{\"repo\": \"${OWNER_REPO}\", …}"`.
- **Root Cause**: JSON assembled by string concatenation in shell instead of via `jq -n --arg`.
- **Exploitability**: Requires the surrounding operation to succeed first (`set -e` aborts on clone failure), which limits reach.

---

## CROSS-CLASS referrals

- **CROSS-CLASS (input #58, `vulnhunter-fix/scripts/clone_repo.sh:55`, suspected class: NAV)** —
  `gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true`.
  The `|| true` makes the private-visibility step **fail open**: if the call fails (permissions, GHE
  differences, network), the script proceeds to add collaborators, clone, and report success —
  and `:99` unconditionally asserts `"visibility": "private"` in its JSON result. `config.json`
  `behavior.fork_visibility: "private"` / `deliver_to_fork_only: true` and `deliver.md` then publish
  PRs and issues describing the target's **unfixed** vulnerabilities to what may be a public fork.
  This is an exposure/authorization defect, not an injection defect — routing to NAV.
  (`:58 --enable-issues || true` shares the same fail-open shape but is not security-relevant.)

- **CROSS-CLASS (input #59, `vulnhunter-fix/scripts/check_repo_access.sh:15` and `clone_repo.sh:44`, suspected class: NAV)** —
  `GH_HOST="${VULNFIX_GH_HOST:-github.com}"` is prefixed onto `gh` invocations, so the env var
  selects the host the operator's GitHub credential is presented to. There is no allow-list. This
  is credential-destination control rather than input injection. It is *also* covered by Gate 0
  below (GHE support is the documented feature), so it is referred, not claimed.

## SAFE / DESIGN-INTENT dispositions

- **#59 `VULNFIX_SKILL_DIR` — DESIGN-INTENT.** `clone_repo.sh:15` → `:61 COLLAB_FILE` → `:68` python
  `open()`. This is an arbitrary-path read of a JSON file, but the variable exists specifically so the
  operator can relocate the installed skill tree, and the reader is AP-C — the same privilege as
  running the binary, which already implies full read access. Removing the input would remove an
  intentional feature (generic Gate 0). No traversal *beyond* the operator's own privilege is gained.
- **#59 `VULNFIX_GH_HOST` — DESIGN-INTENT (referred to NAV above).** Documented at `SKILL.md:389`
  and `README.md:111` as the GitHub Enterprise host override. Caller-supplied endpoint for the
  caller's own use → generic Gate 0. Flagged to NAV only because no allow-list bounds it.
- **#60 `collaborators.json` `username` / `role` — SAFE.** `clone_repo.sh:68-91`. Two reasons:
  (a) **the shell-injection vector is closed by construction** — the heredoc is single-quoted
  (`<<'PY'`), so the shell performs no expansion into the Python source, and `COLLAB_FILE`/`FORK_FULL`
  arrive via `sys.argv`; the `gh` call uses `subprocess.run` with an **argv list** and no `shell=True`,
  so `user`/`role` cannot reach a shell. The in-file comment at `:64-67` documents this deliberately.
  (b) Gate 2a fails: the file lives in the operator's own installed skill tree (`vulnhunter-fix/collaborators.json`,
  a single hardcoded entry), is not written by any AP-A/AP-B path, and is not read from the scanned
  repository. *Residual note for the orchestrator:* `f"repos/{fork_full}/collaborators/{user}"` at
  `:83` is an unvalidated API-path interpolation — `..` in `username` would retarget the authenticated
  `PUT`. It is SAFE only because the source is trusted; it would become a finding if that file ever
  became writable from scanned content.
- **#61 `KEY` — SAFE.** Hard-gated `^[0-9a-f]{16}$` at `setup_worktree.sh:32` before flowing to
  `WT_PATH` (`:41`) and thus to `mkdir -p`/`worktree add`. Fails closed with `exit 1`.
- **#61 `SLUG` — SAFE.** Sanitized at `:46` to `[a-z0-9-]` with dash-collapse and leading/trailing-dash
  strip; empty result hard-fails at `:47-50`; the result is always prefixed with the constant
  `vulnfix/` at `:51`. Sanitizer behavior verified empirically (table above) — cannot produce a
  leading `-`, `/`, `..`, or any shell metacharacter, and the sink (a git branch name) is matched by
  this character class. Note the transient `BRANCH` assignment at `:43` uses the **unsanitized** slug,
  but it is unconditionally overwritten at `:51` with no intervening use — not exploitable.
- **`TARGET_DIR` (#58) — DESIGN-INTENT** as a standalone input. It is the caller's explicitly chosen
  destination directory (generic Gate 0: removing it removes the feature). It is reported above only
  as the *prefix* that VULN-SG5-004's traversal escapes.

## Absent-input analysis (mandatory pass)

Checked every assigned input for fail-open behavior when omitted:

- `setup_worktree.sh` `BASE_BRANCH` absent (`:70-84`) — falls back through `origin/HEAD` → `main`/`master`
  → current `HEAD` → literal `main`. Deterministic, no security check skipped. Not a CVB.
- `clone_repo.sh` `--fork` absent (`:30`) — takes the direct-clone branch; the private-visibility and
  collaborator steps are simply not applicable. Not a CVB (the fail-open is in the *present*-input
  path, reported as the NAV cross-class above).
- `clone_repo.sh` `--fork-org` absent (`:38-41`) — `FORK_TARGET` stays empty and `FORK_FULL` is derived
  from `gh api user --jq '.login'` (`:50`). Safe default.
- `check_repo_access.sh` — `set -euo pipefail` plus the explicit `|| { … exit 1; }` at `:15-18` make
  every failure path deny. Fails closed. Not a CVB.
- `detect_mode.sh` all inputs absent (`:126-132`) — falls to `mode=none`, which `SKILL.md:58` routes to
  a user prompt. Fails closed. Not a CVB.
- `clone_repo.sh` / `check_repo_access.sh` `$1`/`$2` absent — `${1:?…}` aborts. Fails closed.

## Hygiene observations (no finding claimed)

- `clone_repo.sh`, `setup_worktree.sh`, `check_repo_access.sh` all set `set -euo pipefail`;
  `detect_mode.sh` sets only `set -eu` (no `pipefail`) — no pipeline in that script masks an error today.
- **No `eval`, no backticks, no `$(…)` over untrusted data, and no `shell=True`** anywhere in the four
  scripts. Every untrusted expansion is double-quoted **except** `clone_repo.sh:44 $FORK_TARGET`
  (VULN-SG5-002).
- `IFS` is never explicitly set in any of the four scripts, which widens VULN-SG5-002's splitting behavior.
- `git clone` invocations at `clone_repo.sh:96,108` correctly use `-c init.templateDir= --template=`
  to neutralize template-directory hook execution — a good existing control worth preserving.
