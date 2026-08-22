# SG-9 — LOG class trace results

**Partition:** SG-9 (installer / uninstaller, EP-12)
**Class group:** LOG (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow)
**Files audited (read in full):** `/Users/schenksj/tmp/x/vulnhunter/install.sh` (146 lines), `/Users/schenksj/tmp/x/vulnhunter/uninstall.sh` (39 lines)
**Mode:** read-only static analysis (Grep/Glob/Read only). No project code executed.

> Note: `.vulnhunter-fix/worktrees/*/install.sh` and `.../uninstall.sh` are byte-duplicate worktree copies of the root scripts, not separate entry points. Not separately traced.

---

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 80 | `$HOME` (`install.sh:4-12`, `uninstall.sh:7-10`) | **SAFE** — fail-closed guard, fully quoted, same-privilege origin |
| 81 | `$src` skill dirs / `SKILL.md` presence (`install.sh:93-126`) | **SAFE** — loop variables are hardcoded constants; destructive step is gated behind the source check |
| 82 | `VULNFIX_DEPS` → `pip install` (`install.sh:58-60`) | **SAFE** — fixed constant, no env override (see caveat) |

**CANDIDATES: none.**
**CROSS-CLASS: none.**

All three inventory rows have a disposition. Absent-input analysis completed (below).

---

## Input #80 — `$HOME` — SAFE

**Trust:** E (environment). Per `_common.md`, set by **AP-C (local operator / CI job definition)** — "same privilege as running the binary".

**Forward trace:**
- `install.sh:6` `[ -z "${HOME:-}" ]` → `exit 1` (fail-closed; `${HOME:-}` also neutralizes the missing `set -u`)
- `install.sh:12` `SKILLS_PARENT="$HOME/.claude/skills"` (quoted)
- `install.sh:96` `dst="$SKILLS_PARENT/$name"` where `$name` comes from the hardcoded `SKILLS` array (`install.sh:80-84`)
- sinks: `install.sh:89` `mkdir -p "$SKILLS_PARENT"`; `:115` `rm "$dst"`; `:118` `rm -rf "$dst"`; `:122` `cp -R "$src" "$dst"`; `:126` `> "$dst/.installed-from"`; `:133`→`:55` `rm -rf "$venv"`, `:57` `python -m venv "$venv"`
- `uninstall.sh:12` → `:19` `dst="$SKILLS_PARENT/$name"` → `:21` `rm "$dst"`, `:25` `rm -rf "$dst"`

**Why SAFE:**
1. **Every expansion is double-quoted** at every use in both scripts. No word splitting, no glob expansion, no `eval`, no unquoted command substitution. `HOME` containing spaces, `*`, `?`, `;`, `$(...)`, or newlines does not split or re-evaluate.
2. **Path is always prefix-anchored to `$HOME/`.** The `rm -rf` target cannot be redirected to an unrelated absolute path — `$name` is a hardcoded literal, never derived from `basename` of a repo directory, so a repo directory named `..`, `-rf`, or containing spaces cannot influence the delete or the copy target. (The recon lead's hypothesis about a basename-derived loop variable does **not** hold for this code.)
3. **Missing `--` before `rm -rf` is not exploitable.** A leading `-` requires `HOME` itself to start with `-`; the resulting arg (`-rf/.claude/skills/vulnhunt`) is parsed as invalid options, `rm` errors, and `set -e` aborts — it does not delete anything else.
4. `HOME=/` yields `//.claude/skills/<name>` — still bounded to the skills subtree, not `/`.
5. **Gate 2a fails:** the principal that can set `HOME` is the principal that invokes the script and already has arbitrary execution at that privilege. No trust boundary is crossed. **Gate 3:** no new capability.

**Symlink / TOCTOU handling — correct:**
- `install.sh:113-119` and `uninstall.sh:20-27` test `-L` **before** `-d`. A pre-existing symlink at `$dst` is removed with plain `rm` (which never follows the link), so a symlink planted at `$HOME/.claude/skills/vulnhunt` pointing at, say, `$HOME/Documents` does **not** cause `rm -rf` of the target. This is the ordering that avoids the classic symlink-redirected-delete bug.
- `install.sh:55` `if [ -d "$venv" ]; then rm -rf "$venv"; fi` — `-d` follows a symlink but `rm -rf` does not, so worst case the symlink itself is removed.
- A residual local TOCTOU exists between the `[ -L ]`/`[ -d ]` test and the `rm` (a concurrent local process could swap `$dst` for a symlink in that window). **Eliminated at Gate 3:** any process able to win that race already has write access to `$HOME/.claude/skills`, i.e. to the exact directory being modified, and is running as the same UID. No new capability. Not reported.

**Noted, not a finding — quote interpolation into an embedded Python program (`install.sh:65-70`):**
```
sys.path.insert(0, '$skill_dir/scripts')
```
`$skill_dir` is `$dst`, i.e. derived from `$HOME`. A `HOME` containing a single quote breaks out of the Python string literal, and a crafted value could inject Python executed by the smoke test. **Eliminated at Gate 2a/Gate 3:** `HOME` is set by the same principal that executes `install.sh`; that principal already has arbitrary code execution at identical privilege (and `install.sh:68` already imports repo-supplied `_skill_bootstrap`, which per `_common.md` performs `os.execv` on import). No privilege boundary is crossed and no new capability is gained. Recorded as a robustness/code-quality observation only.

---

## Input #81 — `$src` skill dirs / `SKILL.md` presence — SAFE

**Trust:** P (privileged local operator's own checkout).

**Forward trace:** `install.sh:11` `SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"` (both substitutions quoted; a failing `cd` aborts under `set -e`) → `:80-84` `SKILLS` array with **three hardcoded** `name:path` pairs → `:94-95` `name="${entry%%:*}"`, `src="${entry#*:}"` → `:101` `[ ! -f "$src/SKILL.md" ]` → `:122` `cp -R "$src" "$dst"`.

**Why SAFE:**
1. **`name` and the source subdirectory are literals**, not enumerated from the filesystem. There is no `for d in */` or `basename` step, so untrusted directory names in the tree cannot enter the loop at all. This is the key reason the `rm -rf`/`cp -R` target derivation is sound.
2. **Ordering is fail-safe:** the `SKILL.md` presence check (`:101-110`) runs *before* the destructive `rm -rf "$dst"` (`:118`). A missing/renamed source therefore never leaves the operator with a deleted-but-not-reinstalled skill. For `vulnhunt` it hard-exits; for the other two it `continue`s past the destructive block entirely.
3. **`cp -R` symlink handling is bounded.** `cp -R` writes only beneath the destination operand; a symlink inside the source tree either is recreated inside `$dst` or has its target's *contents* copied into `$dst`. Neither writes outside `$HOME/.claude/skills/<name>`. Content amplification from a symlink in the source tree requires control of the vulnhunter checkout being installed — i.e. the operator already chose to execute that repo's installer (Gate 0: intended behavior; Gate 3: the installer already runs repo-supplied Python at `:65-70`).
4. `git -C "$SCRIPT_DIR" rev-parse HEAD > "$dst/.installed-from"` (`:126`) — redirect target derives from the hardcoded `$name`; content is a git SHA from the local checkout. `|| true` means a non-git checkout leaves a zero-byte `.installed-from` rather than aborting: cosmetic, no security effect.

**LOG-class sinks checked and absent in this scope:** no crypto/hash/KDF/RNG calls, no deserialization (`pickle`/`yaml.load`/`unserialize`), no regex matching of user data (no ReDoS surface), no arithmetic on user-controlled values (no CWE-190 surface), no JS/deep-merge (no CWE-1321 surface), no cache or authorization-decision memoization, no generated IAM/OAuth/capability artifacts (no credential-scope surface), no secrets or tokens logged (`echo`s emit only paths and package names — no CWE-532).

---

## Input #82 — `VULNFIX_DEPS` → `pip install` — SAFE

**Per the partition recon lead's own criterion:** the package list **is a fixed constant with no override**, so this is marked SAFE with that reasoning.

**Verified:**
- `install.sh:19` `VULNFIX_DEPS=("jsonschema>=4.18" "graphifyy>=0.8.14,<0.9.0")` — an unconditional array assignment, **not** `${VULNFIX_DEPS:-...}`. An exported environment variable of the same name is overwritten, not honored. Repo-wide grep confirms the only three occurrences are the definition (`:19`) and its two consumers (`:59` echo, `:60` `pip install`).
- Expanded as `"${VULNFIX_DEPS[@]}"` (`:60`) — per-element quoting, so no word splitting or glob expansion of specifiers.
- **No index URL is configured** anywhere in the repo: grep for `PIP_INDEX_URL`, `--index-url`, `--extra-index-url`, `--trusted-host` returns zero hits. pip uses its default (PyPI over TLS). Nothing in the scripts disables certificate verification — no `--trusted-host`, no `PYTHONHTTPSVERIFY`, no `NODE_TLS_REJECT_UNAUTHORIZED`/`verify=False` equivalents. **No CWE-295.**
- No hardcoded secrets, tokens, or credentials in either script.

**Observations recorded, not findings** (no attacker-controlled input; Gate 0 — installing declared runtime deps from PyPI is the installer's designed function; Gate 2a — the version specifiers are not attacker-influenced from within this codebase):
- No hash pinning (`--require-hashes`) and no lockfile; `jsonschema>=4.18` has **no upper bound**, so the resolved version drifts and a future major release is installed unreviewed. `graphifyy` is range-bounded (`>=0.8.14,<0.9.0`) but not pinned to an exact version.
- `pip` honors `PIP_INDEX_URL` / `PIP_CONFIG_FILE` from the ambient environment, which is not cleared before the call. That redirection is available only to the principal already executing the script (AP-C, same privilege) — no boundary crossed.

---

## Absent-input analysis (mandatory)

Checked what happens when each input is **omitted**, per the shared iteration rules:

| Input omitted | Behavior | Fail-open? |
|---|---|---|
| `HOME` unset or empty | `install.sh:6-9` / `uninstall.sh:7-10` print an error and `exit 1` **before** `SKILLS_PARENT` is computed and before any `rm`/`mkdir`. | **Fail-closed.** No CVB. |
| `$src/SKILL.md` absent | `install.sh:101-110`: hard `exit 1` for `vulnhunt`; `continue` for the other two — in both cases control never reaches `rm -rf "$dst"` (`:118`). | **Fail-closed.** No CVB. |
| `$dst` absent | `install.sh:113/116` both false → skips removal, proceeds to `cp -R`. `uninstall.sh:28-30` prints "not installed". | Correct no-op. |
| `git` unavailable / not a checkout | `install.sh:126` `|| true` → empty `.installed-from`. Downstream staleness check degrades; no security control skipped. | N/A. |
| `python3.11+` absent | `install.sh:49-53` hard `exit 1` — but note the skill was already copied at `:122`, leaving a venv-less install. Availability/robustness only, not a security control being skipped. | N/A. |

No security-critical block in either script is gated on an optional input. **No Conditional Validation Bypass candidates.**

## Shell-hardening review (per partition instruction)

- `set -e` present in both scripts (`install.sh:2`, `uninstall.sh:2`). **`set -u` and `set -o pipefail` are absent.** Assessed and found non-exploitable here: the only environment-sourced variable is `HOME`, which is read via the `${HOME:-}` default-expansion guard; every other variable is assigned unconditionally earlier in the script, so no unset variable can expand to empty inside a `rm -rf`/`cp` path. There are no pipelines whose non-final component's exit status is load-bearing, so `pipefail` changes nothing. Recommended as defense-in-depth, not reported as a finding.
- No `eval`, no unquoted command substitution, no backticks, no `source`/`.` of a variable path, no unquoted array expansion, no `IFS` manipulation.
- No failure path continues into a destructive step: under `set -e` the only commands preceding `rm -rf` that could fail (`mkdir -p`, `[ -f ]` test) either abort or are explicit conditionals.

---

## Cross-class referrals

None. No input in this partition reaches an INJ or NAV sink: no argv is built from untrusted data (all `git`/`pip`/`python` argv components are hardcoded constants or `$HOME`-anchored quoted paths), no URL is constructed, no untrusted path segment is interpolated into a filesystem path.
