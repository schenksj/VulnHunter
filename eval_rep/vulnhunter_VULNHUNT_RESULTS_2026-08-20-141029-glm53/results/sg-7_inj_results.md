# SG-7 INJ Trace Results — fix shell helpers + installers

Agent: INJ class group (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
Partition inputs: #45, #46, #47, #48, #51, #52
Empirical tests run: `git fetch` option-after-operand parsing (confirmed); `git fetch --upload-pack=<cmd>` local-origin command execution (confirmed — marker file created); https-origin variant (option accepted, inert warning).

---

## Dispositions

### Input #45 — issue body markers (`vulnhunter-fix/scripts/issue_intake.py:41-47`) → **SAFE** (INJ classes)

Traced all three marker captures forward through every consumer:

- `vulnfix-key` — regex-constrained to `[0-9a-f]{16}` (issue_intake.py:35), `.lower()` at :80. Flows to: `intake.json` (json.dump, :158 of parse_issues.md Step 2), `setup_worktree.sh` `$1` where it is **re-validated** `^[0-9a-f]{16}$` (setup_worktree.sh:32) before entering `WT_PATH` path construction (:41), and `deliver.md:346` unquoted `$(jq ...)` word-split loop (hex-only values cannot split into multiple words or inject operators). Type-constrained at both ends; SAFE for path/command/URL sinks.
- `vulnhunt-finding-id` — regex-constrained to `VULN-\d{3}` (:39), `.upper()` at :81. Flows to markdown tables, `gh pr list --search "$VULNFIX_KEY in:body"` style searches (deliver.md) — constrained shape, no metacharacters possible. SAFE.
- `vulnhunt-results-dir` — weakest capture: `[^\s<>]+` (:41) permits `/`, `..`, `&`, `=`, `%`, quotes. Traced every consumer: (a) `enforce_homogeneity` tuple comparison (issue_intake.py:152-157) — comparison only, no sink; (b) written to `intake.json`/`work.json` via `json.dump` (properly escaped); (c) cache key in `publish_repo_aliases.json` passed as **argv** to `python3 -` (parse_issues.md:431 — no shell); (d) `print(f"{owner}/{repo}::{results_dir}")` (parse_issues.md:159) — stdout consumed by the skill LLM, but the `\s` exclusion in the capture regex means the value cannot contain spaces/newlines, so it cannot inject forged key=value fields into the consumed line. The filesystem path actually used for the report (`REPORT_PATH`) is derived from the `Full report:` URL — a different input, with its own host allowlist (parse_issues.md:374-393) — not from this marker. **No INJ-class sink is reached by any marker value.**

Design-intent note: markers are read from issue bodies (remote content, issue editors), but the two values that reach operational sinks (worktree path, searches) are format-constrained by anchored regexes; the third never reaches a sink.

### Input #46 — `clone_repo.sh` args/env (#46) → **SAFE** (INJ classes) + CROSS-CLASS notes

Sinks examined (command execution / URL construction / file paths):

- `gh repo fork "$OWNER_REPO" ...` (:44) — `OWNER_REPO` is sed-derived from `REPO_URL` (:27) and is **quoted** (single argv). A `REPO_URL` without `github.com` passes through sed unchanged, so a leading-dash value (e.g. `--version`) is parsed by gh as an option — but `gh repo fork`'s option space (`--org`, `--fork-name`, `--clone`, `--remote`, `--remote-name`, `--default-branch-only`) contains no code-executing, credential-exfiltrating, or auth-altering flag. Mechanism exists; no outcome (Gate 3: the caller — skill LLM acting for the operator — can invoke `gh` directly with any flags; nothing new is gained).
- `$FORK_TARGET` unquoted at :44 — bash word-splitting/globbing only; **no command substitution or operator re-parsing** occurs in unquoted parameter expansion, so no command injection. It can inject extra `gh repo fork` flags (same inert flag space as above). Latent quoting defect, mechanism-only.
- `git clone "https://github.com/${FORK_FULL}.git"` (:96, :108) — scheme and host pinned to `https://github.com/`; path components (`FORK_ORG`, prefix-derived `FORK_REPO_NAME`) cannot change the host or scheme. `git -c init.templateDir= clone --template=` neutralizes template-hook injection. No SSRF/URL-injection capability.
- Clone destination `"${TARGET_DIR}/${REPO_NAME}"` — `TARGET_DIR` is caller-chosen by design (where to clone); `REPO_NAME=basename(OWNER_REPO)` could be `..`, but a caller who can pass `TARGET_DIR` already controls the destination outright. No new capability.
- Collaborators heredoc (:68-91) — values passed via **argv** to a single-quoted heredoc; inner `subprocess.run([...])` uses a **list** (no shell). `repos/{fork_full}/collaborators/{user}` API-path construction could be steered via `FORK_ORG` (caller-supplied) — but the caller can run `gh api -X PUT` on any endpoint itself (Gate 3: no new capability); `user` comes from the skill's own trusted `collaborators.json`.
- `VULNFIX_GH_HOST` env → `GH_HOST` (:26) — documented GHE-support override; git clone URLs are hardcoded to github.com regardless.

**CROSS-CLASS (LOG)**: #46 → `clone_repo.sh:99,102,111,114` — `TARGET_DIR`/`REPO_NAME`/`FORK_FULL`/`OWNER_REPO` echoed into hand-built JSON (`echo "{\"status\": \"ok\", ...}"`) with no escaping; a value containing `"` produces malformed JSON that the skill LLM parses as the script's structured output. Output/prompt-injection surface for the LOG group to assess (2nd-order: scanned-repo/issue content influencing LLM-supplied args).

### Input #47 — `check_repo_access.sh` args/env (#47) → **SAFE** (INJ classes) + CROSS-CLASS note

- `gh api "repos/${OWNER_REPO}"` (:15) — the path is always prefixed `repos/`, so it can never begin with `-` and cannot be parsed as a gh option. `REPO_URL` sed-passthrough can yield `../` traversal or `?`-injected query strings in the API path, but: the response is piped to `--jq '.permissions'` (only a repo object yields `.permissions`), the result only gates in-place-vs-fork mode selection, and the caller (skill LLM/operator with live gh credentials) can query any endpoint directly — no new capability (Gate 3). GET-only; no `-X` flag present.
- `python3 -c` at :20 is static; `PERMISSIONS` is data, not code.
- `GH_HOST` env (:13) — same GHE design override as #46; no token is sent to unknown hosts (gh resolves credentials per-host).
- Fail-closed checks: `gh api` failure → exit 1 (:15-18); `.permissions` parse failure → `HAS_PUSH != "True"` → exit 1 (:22-27).

**CROSS-CLASS (LOG)**: #47 → `check_repo_access.sh:23,26` — `OWNER_REPO` echoed into unescaped JSON consumed by the skill LLM (same output-injection shape as #46).

### Input #48 — `setup_worktree.sh` args (#48) → **CANDIDATE** (BASE_BRANCH) + SAFE (KEY, SLUG)

- `KEY` — validated `^[0-9a-f]{16}$` at :32 before flowing into `WT_PATH` (:41), `git worktree add` (:102, :109), and `printf` JSON (:94, :112). Type-constrained; SAFE (path traversal / argument injection).
- `SLUG` — sanitized to `[a-z0-9-]` at :46 (upper→lower, non-alnum-dash→dash, collapse/trim) before `BRANCH` construction (:51) and git ref usage (:101, :109). Sanitizer matches the ref-name sink context; SAFE.
- `BASE_BRANCH` ($3) — **no validation anywhere in the script**. Flows to `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` (:107) and `git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` (:109) as standalone quoted argv. → **VULN-SG7-001** below.

### Input #51 — `install.sh` env/script path (#51) → **SAFE / DESIGN-INTENT**

- `HOME` → `SKILLS_PARENT` → `rm -rf "$dst"` (:55, :118) and `cp -R` (:122): the installer/uninstaller is operator-run local tooling; `HOME` is operator-controlled environment. An operator pointing `HOME` at arbitrary paths deletes directories they themselves named — self-inflicted, no trust boundary crossed (threat model: local CLI user = full trust). Empty-`HOME` guard present (:6-9) exactly to prevent the `rm -rf /.claude/...` degenerate case. Same for `uninstall.sh:7-10`, `install.cmd:7-10`, `uninstall.cmd:7-10` (USERPROFILE guard).
- Latent quoting weakness (not exploitable in-threat-model): `install.sh:67` interpolates `$skill_dir` into a single-quoted Python string inside `python3 -c "..."` — a `HOME` containing `'` would break the Python string. Requires operator self-harm to trigger; Gate 2a eliminates (not attacker-controlled).
- `pip install` from PyPI (:58-60) uses hardcoded pinned specs (`jsonschema>=4.18`, `graphifyy>=0.8.14,<0.9.0`) — no attacker-controlled input reaches the pip command line; supply-chain posture is out of scope for input #51's flow.
- No path traversal beyond operator-chosen destinations; no command sinks driven by repo content.

### Input #52 — `detect_mode.sh` env/args (#52) → **NO-MATCH** (INJ classes)

`TARGET_REPO`/`RESULTS_PATH` (env :41-42 or positional) are only: tested for emptiness (:101, :111, :116, :121, :126) and echoed into the one-line dispatch output (:112, :117, :122, :127). No file operations, no command execution, no URL construction, no eval within the script. The values' downstream use (fork-mode clone target, results source) is covered under #46 and other partitions.

**CROSS-CLASS (LOG)**: #52 → `detect_mode.sh:112,117,122` — untrusted-supplied values echoed into `key=value` output that SKILL.md instructs the calling agent to parse with shell expansion/awk; a value containing spaces can inject/overwrite downstream fields (`root=`, `results=`) that steer the run. LOG group to assess (2nd-order channel per partition note).

---

## Candidates

#### [VULN-SG7-001] Unvalidated BASE_BRANCH argument injection into `git fetch` → OS command execution via `--upload-pack`
- **Input**: #48 — `setup_worktree.sh` positional arg 3 (`BASE_BRANCH`), supplied by the fix-skill LLM (2nd-order influenced by scanned-repo/issue content per partition threat model)
- **Class**: CWE-88 (Argument Injection) escalating to CWE-78 (OS Command Injection) via `git fetch --upload-pack`
- **Severity**: Medium (arbitrary command execution in the operator's environment when preconditions hold; downgraded from High due to chained preconditions — see Gate 3/Exploitability)
- **Location**: `vulnhunter-fix/scripts/setup_worktree.sh:107` (primary sink); `:109` (secondary, inert — `git worktree add` has no exec-capable options)
- **Gate 0 (intended behavior?)**: No. Naming the base branch is the design; escaping the ref-name parameter slot into git's option space is not. The script's own header (:30-31, :45) shows the author validates `KEY` (:32) and sanitizes `SLUG` (:46) precisely to prevent this class of escape — `BASE_BRANCH` was missed.
- **Gate 1 (reachable?)**: `setup_worktree.sh` is invoked by the production skill flow (`vulnhunter-fix/prompts/implement.md:30`, referenced from `SKILL.md:357`). Caveat documented honestly: the documented invocation passes only two args; the tainted `$3` path activates only when the calling LLM supplies the optional base-branch argument (e.g., steered by issue/repo content saying "base the fix on branch X"). The sink code itself is live production code with no dev-only guard.
- **Gate 2a (attacker-controlled?)**: Yes, in-practice: shell args are driven by the skill LLM whose output is 2nd-order influenced by scanned-repo/issue content (partition threat model attacker (c)). The value arrives unsanitized from the LLM's Bash invocation.
- **Gate 2b (sanitization?)**: None. `KEY` is regex-validated (:32) and `SLUG` is character-sanitized (:46); `BASE_BRANCH` has no validation of any kind between entry (:28) and both git sinks (:107, :109). **Empirically verified** (executable tests, this machine):
  1. `git fetch origin "--upload-pack=echo hi"` — git parses an option appearing **after** the `origin` operand (accepted; no "unknown option"/refspec error; emitted the upload-pack protocol warning). Confirms option-after-operand injection.
  2. `git fetch origin "--upload-pack=touch /tmp/gt-pwned-marker"` against a local-path `origin` — **the marker file was created**: git's local transport runs the upload-pack command through a shell, executing the attacker string. Confirms command execution for local-path origins.
  3. https-origin variant: option parsed but inert (`warning: setting remote service path not supported by protocol`) — GitHub-https remotes do not exec; ssh remotes execute on the remote host, not locally.
  The script's exact refspec shape (`"$BASE_BRANCH:$BASE_BRANCH"`) makes the option value `<cmd>:<cmd>`; git parse-options consumes everything after `=` as the value and the shell-invoked command still executes `touch`-style prefixes (derived from confirmed parse-options + local-transport behavior; the no-colon form was empirically executed).
- **Gate 3 (new capability?)**: When preconditions hold (LLM steered to pass a crafted `$3` + `origin` is a local path, e.g. an operator working against a local mirror), the 2nd-order attacker gains **arbitrary command execution in the operator's environment with the operator's credentials** — a capability the content-injection channel does not otherwise guarantee, because the scripts exist precisely to be the constrained execution surface the LLM is trusted to call with "data" arguments (evidenced by the KEY/SLUG guards). Against a standard https origin the finding degrades to mechanism-only (inert option) — the reason severity is Medium rather than High.
- **Entry Point**: `/vulnhunter-fix` skill, in-place mode, Phase 3 (implement.md) Bash invocation of `setup_worktree.sh`.
- **Data Flow**: issue/repo content → skill LLM → `bash setup_worktree.sh <key> <slug> "--upload-pack=<cmd>"` → `BASE_BRANCH="${3:-}"` (setup_worktree.sh:28, no validation) → `git -C "$REPO_ROOT" fetch origin "$BASE_BRANCH:$BASE_BRANCH"` (setup_worktree.sh:107) → git parse-options consumes it as `--upload-pack` → local transport spawns `sh -c '<cmd> <repo-path>'` → attacker command executes.
- **Root Cause**: The script validates two of its three positional inputs (KEY 16-hex at :32, SLUG charset at :46) but performs no ref-name validation on `BASE_BRANCH` before passing it as a standalone argv element to `git fetch`/`git worktree add`, where a leading `-` is parsed as an option.
- **Exploitability**: Requires (a) the 2nd-order channel to steer the LLM into passing a third argument (not part of the documented invocation) and (b) a non-https `origin` (local path for local exec). Both are edge conditions; the mechanism (option parsing) and the execution primitive (upload-pack via shell) are both confirmed empirically.
- **Suggested fix**: Validate `BASE_BRANCH` like KEY: reject unless it matches `^[A-Za-z0-9._/-]+$` and does not start with `-`; or pass it as `--` separated / resolved via `git rev-parse --verify` before use.

---

## Absent-input analysis (mandatory)

Checked every inventory input that gates a security-critical block for fail-open behavior:

- #45 markers: missing/malformed marker → `MarkerExtractionError` → issue **skipped** (parse_issues.md Step 2 warns and continues without it); all markers missing → "no usable issues" exit 1. **Fails closed.**
- #47 access check: missing `REPO_URL` → usage error exit (non-zero); `gh api` failure → exit 1 with error JSON; `.permissions` unparseable → `HAS_PUSH != "True"` → exit 1. **Fails closed.**
- #48: missing KEY/SLUG → usage errors; invalid KEY → exit 1 (:32-35); SLUG sanitizing to empty → exit 1 (:47-50). **Fails closed.**
- #51 installers: empty `HOME`/`USERPROFILE` → refuse and exit 1 (install.sh:6-9, uninstall.sh:7-10, install.cmd:7-10, uninstall.cmd:7-10). **Fails closed.**
- #46, #52: no security-critical gating blocks.

No Conditional Validation Bypass findings.

## Authentication branch enumeration

N/A — no multi-auth endpoints; every entry point is a local CLI script invoked by the operator or the fix-skill agent (no network listeners per partition threat model).

## Completeness check

| # | Disposition |
|---|---|
| 45 | SAFE (INJ) — all marker consumers traced; constrained or sink-free |
| 46 | SAFE (INJ) + CROSS-CLASS (LOG) at clone_repo.sh:99,102,111,114 |
| 47 | SAFE (INJ) + CROSS-CLASS (LOG) at check_repo_access.sh:23,26 |
| 48 | CANDIDATE (VULN-SG7-001, BASE_BRANCH) + SAFE (KEY, SLUG) |
| 51 | SAFE / DESIGN-INTENT (operator-run installer; HOME guards present) |
| 52 | NO-MATCH (INJ) + CROSS-CLASS (LOG) at detect_mode.sh:112,117,122 |

All six assigned inputs have dispositions. Hardening notes (mechanism-only, Gate 3-eliminated, recorded for the fix skill): quote `$FORK_TARGET` at clone_repo.sh:44; validate `OWNER_REPO` as `^[\w.-]+/[\w.-]+$` after the sed at clone_repo.sh:27 / check_repo_access.sh:11; escape values in echoed JSON.
