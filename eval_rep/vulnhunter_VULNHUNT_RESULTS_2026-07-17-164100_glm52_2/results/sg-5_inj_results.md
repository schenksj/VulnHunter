# SG-5 (INJ) Trace Results — operator-run shell scripts

**Class group**: Injection (SQL, command, path traversal, SSRF/URL, XSS, open
redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
**Scope**: `install.sh`, `uninstall.sh`, `vulnhunter-fix/scripts/{clone_repo,
setup_worktree,detect_mode,check_repo_access}.sh`, `preflight.py:285-296`.
**Trust model**: operator-run local scripts. App-layer auth = NONE. Attacker =
operator supplying CLI args (#37-40) / config env (#41). Per threat model these
*may* derive from PR metadata in CI (outside audited codebase — not speculated
about).

A key mechanical point confirmed for every shell sink below: bash variable
expansion — even **unquoted** — does NOT re-evaluate command substitution
(`$(...)`, backticks) or operators (`;`, `|`, `&`). Quoted expansion passes the
value literally; unquoted expansion performs only word-splitting + globbing.
Therefore double-quoted `${VAR}` interpolation into `git`/`gh`/`echo` cannot
yield OS command execution (CWE-78). The only quoting defect is the unquoted
`$FORK_TARGET` (word-splitting → argument injection, not command execution).

---

## Input #37 — `clone_repo.sh:8-9` REPO_URL / TARGET_DIR / --fork-org / --fork-prefix

### CANDIDATE (input #37, clone_repo.sh:44, CWE-78/88 — argument injection via unquoted expansion)
- **Class**: CWE-78 (command/argument injection — unquoted variable in process-spawn context)
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:44`
- **Gate 0 (intended behavior?)**: NOT intended — unquoted `$FORK_TARGET` is a
  quoting bug, not a designed feature. (Forking the repo is by design; expanding
  the org value unquoted is not.)
- **Gate 1 (reachable?)**: Production-reachable. `clone_repo.sh` invoked from
  `vulnhunter-fix/prompts/implement.md:160` (`bash scripts/clone_repo.sh
  "$TARGET_REPO" ".work/clone" [--fork]`) and listed in `SKILL.md:355`. Shipped
  production skill.
- **Gate 2a (attacker-controlled?)**: `FORK_ORG` comes from `--fork-org` argv
  (clone_repo.sh:21 `FORK_ORG="$2"`). Operator-supplied; threat model notes
  CI/automation may derive from PR metadata. Tainted.
- **Gate 2b (sanitization?)**: None. `FORK_TARGET="--org $FORK_ORG"` (line 40,
  single expansion at assignment) then used **unquoted** at line 44:
  `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET
  --clone=false`. No quoting/validation on FORK_ORG.
- **Gate 3 (new capability?)**: WEAK. Unquoted expansion yields word-splitting
  + globbing only — `FORK_ORG="x;rm -rf /"` becomes words `--org` `x;rm` `-rf`
  `/` (the `;` is literal, NOT a separator). So this is **argument injection to
  `gh repo fork`** (override `--fork-name`/`--clone`/`--org`), NOT arbitrary OS
  command execution. `gh repo fork` has no code-exec flag. With trust=local the
  operator already has shell. Likely Code Smell; retained as Low candidate for
  Phase 2b given CI-derivation possibility.
- **Entry Point**: `clone_repo.sh` (fork mode) via `prompts/implement.md` Step 2.
- **Data Flow**: argv `--fork-org VALUE` (clone_repo.sh:21 `FORK_ORG="$2"`) →
  line 40 `FORK_TARGET="--org $FORK_ORG"` → line 44 `... $FORK_TARGET ...`
  (UNQUOTED) → `gh repo fork` argv.
- **Root Cause**: `$FORK_TARGET` expanded without quotes, allowing the
  operator-influenced org string to word-split into extra `gh` arguments.
- **Exploitability**: Low. Realizable impact is `gh repo fork` flag manipulation
  (e.g. override fork name / `--clone`). No path to arbitrary command execution
  because bash does not re-evaluate the expanded value. Operator-run trust model
  means no privilege boundary in the audited codebase.

### SAFE (input #37, git clone URL interpolation — clone_repo.sh:96,108)
- Reason: `OWNER_REPO`/`FORK_FULL` derived from `REPO_URL` via `sed` (line 27)
  then interpolated into `git clone "https://github.com/${VAR}.git"` inside
  **double quotes**. Bash does not re-evaluate `$()`/backticks/`;` in variable
  values during expansion, so a crafted `REPO_URL` carrying `$(cmd)` becomes
  literal text in the git URL (clone fails) — no OS command execution. The
  hardcoded `https://github.com/` prefix + `.git` suffix and double-quote context
  prevent breaking out of the URL framing.

### SAFE (input #37, `gh repo fork` / `gh repo edit` quoted args — lines 44,55,58)
- `"$OWNER_REPO"`, `"$FORK_REPO_NAME"` are double-quoted → single literal argv
  to `gh`. No metacharacter re-evaluation. (The unquoted `$FORK_TARGET` in the
  same line is the candidate above.)

### DESIGN-INTENT (input #37, TARGET_DIR as clone destination — lines 96,98,99,108)
- `TARGET_DIR` reaches `git clone <url> "${TARGET_DIR}/..."` (double-quoted) and
  JSON `echo`. Cloning into the operator-specified directory is the script's
  entire purpose (Gate 0: removing the input removes an intentional feature).
  Operator chooses install location; no privilege boundary. Not an injection sink.

### SAFE (input #37, `--fork-prefix` → FORK_REPO_NAME — lines 34,44,96,98,99)
- `FORK_PREFIX` flows into `FORK_REPO_NAME` then double-quoted `gh --fork-name`
  and `git clone` dest. Quoted throughout; no re-evaluation.

---

## Input #38 — `setup_worktree.sh:26-28` KEY / SLUG / BASE_BRANCH

### SAFE (input #38, KEY — lines 41,93,102,109,112)
- Type-constrained: `[[ "$KEY" =~ ^[0-9a-f]{16}$ ]]` (line 32) rejects anything
  other than 16 lowercase hex before any sink. No `..`/`/` possible → no path
  traversal in `WT_PATH`; no metacharacters for `git worktree`. Fails closed
  (exit 1) on mismatch.

### SAFE (input #38, SLUG — lines 46,51,101,109,112)
- Sanitized: line 46 `tr` + `sed` collapses SLUG to `[a-z0-9-]` only
  (`sanitized_slug`); empty result exits 1. Branch name `vulnhfix/<sanitized>`
  is double-quoted at every `git worktree add -b "$BRANCH"` use (lines 102,109).
  Sanitizer matches the sink context (no shell/git metacharacters survive).

### SAFE (input #38, BASE_BRANCH — lines 107,109,112)
- `BASE_BRANCH` used **double-quoted** in `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"`
  (107) and `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` (109) and
  `printf %s` (112). Double-quote context ⇒ no command-substitution re-evaluation
  ⇒ no OS command execution (CWE-78). Refspec form `<b>:<b>` (contains `:`) is
  parsed by git as a refspec, not a flag. Operator-supplied ref; no shell
  metacharacter interpretation reaches a subprocess. (If BASE_BRANCH began with
  `-`, git *could* misread it as a flag — argument-injection flavor — but
  `git worktree`/`git fetch` have no code-exec flags and trust=local; not a
  CWE-78 command-injection path.)

---

## Input #39 — `check_repo_access.sh:8` REPO_URL

### SAFE (input #39, command injection — clone_repo.sh:15,23,26)
- `OWNER_REPO` derived via `sed` (line 11) then used **double-quoted** in
  `gh api "repos/${OWNER_REPO}"` (line 15) and `echo` (23,26). Double-quoted ⇒
  no `$()`/`;` re-evaluation ⇒ no CWE-78.

### SAFE (input #39, SSRF/URL-injection — check_repo_access.sh:15)
- `gh api "repos/${OWNER_REPO}"` fixes the host to `GH_HOST` (default
  `github.com`, clone_repo.sh:26 / check_repo_access.sh:13). OWNER_REPO can
  inject `?`/`&`/`=` into the GitHub API *path/query*, but the host is fixed to
  GitHub (not an internal service) and the call uses the **operator's own `gh`
  token**, which can only access repos the operator is already authorized for.
  Gate 0: the script's purpose is to verify access to the operator-supplied repo.
  Gate 3: no new capability — injected path reaches GitHub API under the
  operator's own token scope. Trust=local ⇒ operator self-attack, no privilege
  boundary. (If `GH_HOST`/`VULNFIX_GH_HOST` were attacker-set it would be SSRF
  to an attacker host with the token — but that env var is config trust, see #41.)

---

## Input #40 — `detect_mode.sh:41-42` TARGET_REPO / RESULTS_PATH

### NO-MATCH (input #40)
- Both values are consumed only by `echo`/stdout key=value wire format
  (detect_mode.sh:112,117,122). They reach **no** SQL / command / file /
  URL-fetch / HTML / redirect / eval sink in this script. (Whether a downstream
  prompt `eval`s the printed line is a consumer concern outside this script's
  code and outside the partition's file scope.) No INJ-class sink reached.

---

## Input #41 — env vars: HOME, VULNFIX_GH_HOST, VULNFIX_SKILL_DIR, cloud LLM env vars

### DESIGN-INTENT (input #41, HOME — install.sh:6,12; uninstall.sh:7,12)
- `HOME` builds `SKILLS_PARENT="$HOME/.claude/skills"` (install.sh:12,
  uninstall.sh:12) used double-quoted in `mkdir -p`, `cp -R`, `rm -rf`, and
  `git rev-parse > "$dst/.installed-from"`. **Fail-closed guard** present
  (install.sh:6-9 / uninstall.sh:7-10: empty HOME ⇒ exit 1), so the classic
  `rm -rf /.claude/...` empty-prefix bug is closed. Choosing the install
  destination from the operator's own `HOME` is the script's designed purpose
  (Gate 0). Double-quoted throughout ⇒ no CWE-78. Path-traversal in `HOME` is
  the operator selecting their own install dir — no privilege boundary.

### SAFE (input #41, VULNFIX_GH_HOST — clone_repo.sh:26,44; check_repo_access.sh:13,15)
- Config-trust env var (operator/deployment-set). Used as `GH_HOST="$GH_HOST" gh
  ...` — passed as an **environment variable** to the `gh` subprocess, not
  interpolated into a shell command string. Designed purpose: point `gh` at a
  GitHub Enterprise host (`github.<corp-domain>`, per detect_mode.sh comments).
  Gate 0 design-intent. Not attacker-controlled in the audited system ⇒ Gate 2a
  fails. (If an external attacker could set it, `gh` would call an attacker host
  with the operator token — but that requires compromising the operator env,
  outside the codebase.)

### SAFE (input #41, VULNFIX_SKILL_DIR — clone_repo.sh:15,61,62,68)
- Config-trust. Builds `COLLAB_FILE="${SKILL_DIR}/collaborators.json"` (61),
  checked with `[ -f ]` (62), then passed as **argv** to a **quoted heredoc**
  Python invocation: `python3 - "$COLLAB_FILE" "$FORK_FULL" <<'PY'` (68). The
  `<<'PY'` heredoc is quoted (no shell expansion inside) and the values are read
  via `sys.argv` in the Python (lines 73-76), never interpolated into Python
  source — the code comment explicitly notes this prevents quote/backslash
  escape. No code-eval/SSTI sink. Config-trust ⇒ not attacker-controlled.

### SAFE (input #41, cloud LLM env vars — preflight.py:287)
- `check_backend_isolation()` only *reads* `os.environ.get(name)` (287) to list
  which cloud-LLM env vars are set and fail a preflight check. No env value is
  interpolated into a command, URL, or eval. No INJ sink.

---

## Absent-input / CVB analysis

No security-critical gating block in this partition is fail-open on missing
input:
- `install.sh:6` / `uninstall.sh:7` — empty `HOME` ⇒ **exit 1 (fail-closed)**.
- `setup_worktree.sh:32` — bad KEY ⇒ exit 1 (fail-closed).
- `setup_worktree.sh:47` — empty sanitized slug ⇒ exit 1 (fail-closed).
- `clone_repo.sh:8-9` — missing positional args ⇒ `${1:?}` aborts (fail-closed).
- `clone_repo.sh:39` `if [ -n "$FORK_ORG" ]` is a non-security presence gate;
  when FORK_ORG is absent `FORK_TARGET=""` and the unquoted expansion is empty —
  `gh repo fork` runs without `--org` (no bypass).
No Conditional Validation Bypass findings.

## Completeness

All 5 inventory rows (#37-#41) resolved. Summary:
- CANDIDATE: #37 (clone_repo.sh:44, CWE-78/88 argument injection, Low — likely
  Code Smell under operator-trust model; retained for Phase 2b).
- SAFE: #37 (git-clone URL interpolation, quoted gh args, fork-prefix, TARGET_DIR
  design-intent), #38 (KEY/SLUG/BASE_BRANCH), #39 (command + SSRF), #41
  (VULNFIX_GH_HOST, VULNFIX_SKILL_DIR, cloud LLM vars).
- DESIGN-INTENT: #41 HOME (install destination).
- NO-MATCH: #40 (echo-only wire format, no INJ sink).

## CROSS-CLASS
- None. #37 TARGET_DIR reaching `git clone` destination and #41 HOME reaching
  `rm -rf`/`cp` are path-construction sinks (NAV/path-traversal flavor) but are
  operator-configured install/clone destinations (design-intent, fail-closed) —
  not flagged as NAV candidates. If the NAV agent wants the `rm -rf "$dst"`
  (install.sh:118, uninstall.sh:24) and `git clone <dst>` (clone_repo.sh:96,108)
  destinations reviewed for path traversal under a CI-derivation threat model,
  they are at those lines.
