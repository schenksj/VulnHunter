# SG-9 — INJ trace results (installer / uninstaller)

**Entry point:** EP-12 — `install.sh`, `uninstall.sh` (repo root)
**Class group:** INJ (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
**Mode:** read-only static analysis (Grep/Glob/Read); no project code executed.

Both files read in full (`install.sh` 1-145, `uninstall.sh` 1-38). No other files in scope.

---

## Summary of dispositions

| # | Input | Disposition |
|---|---|---|
| 80 | `$HOME` (`install.sh:4-12`, `uninstall.sh:7-10`) | **SAFE** — quoted at every use; empty guard present; residual `-`-prefix / quote-injection paths are operator-privileged (Gate 2a + Gate 3 eliminate) |
| 81 | `$src` skill dirs / `SKILL.md` check (`install.sh:93-126`) | **SAFE** — `name`/`src` are hardcoded literals, not derived from `basename`/glob of repo dirs; no attacker-controlled component in `rm -rf` or `cp -R` targets |
| 82 | `VULNFIX_DEPS` → `pip install` (`install.sh:58-60`) | **SAFE** — fixed constant array, no env override anywhere in the repo; no attacker-controlled input reaches the argv |

No CANDIDATEs. No CROSS-CLASS referrals.

---

## Input #80 — `$HOME` → destination paths and `rm -rf` targets — SAFE

**Trace.** `HOME` → `SKILLS_PARENT="$HOME/.claude/skills"` (`install.sh:12`, `uninstall.sh:12`) →
`dst="$SKILLS_PARENT/$name"` (`install.sh:96`, `uninstall.sh:19`) → sinks:
- `mkdir -p "$SKILLS_PARENT"` (`install.sh:89`)
- `rm "$dst"` (`install.sh:114`, `uninstall.sh:21`)
- `rm -rf "$dst"` (`install.sh:118`, `uninstall.sh:25`)
- `cp -R "$src" "$dst"` (`install.sh:122`)
- `git -C "$SCRIPT_DIR" rev-parse HEAD > "$dst/.installed-from"` (`install.sh:126`)
- `rm -rf "$venv"` / `"$py" -m venv "$venv"` where `venv="$skill_dir/.venv"` (`install.sh:54-57`)

**Verified properties.**
- Empty-`HOME` guard fires before any destructive step (`install.sh:6-9`, `uninstall.sh:7-10`), using `${HOME:-}` so it is correct even without `set -u`.
- `$HOME`, `$SKILLS_PARENT`, `$dst`, `$src`, `$venv`, `$SCRIPT_DIR` are **double-quoted at every expansion** — no word splitting, no glob expansion. A `HOME` containing spaces, `*`, or `?` does not widen any delete.
- `$dst` has no attacker-controlled suffix: `name` comes from a 3-element hardcoded array (`install.sh:80-84`, `uninstall.sh:15`), so no `..` can be appended to escape `$HOME/.claude/skills`.
- `HOME=/` yields `//.claude/skills/<name>` — still a bounded, non-root delete target.
- `SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"` (`install.sh:11`) is normalized via `pwd`, and only used for `git -C` and to build `src`.

**Residual issues examined and eliminated (documented, not reported):**
1. **No `--` separator before path operands** in `rm "$dst"` / `rm -rf "$dst"` / `cp -R "$src" "$dst"`. A `HOME` value beginning with `-` (e.g. `HOME=-rf`) would make `dst` start with `-` and be parsed as an option bundle. Eliminated at **Gate 2a/Gate 3**: `HOME` is trust tier **E**, reachable only by AP-C (local operator / CI job definition), whose baseline privilege per `_common.md` is "same privilege as running the binary" — the operator already executes `pip install` and arbitrary Python via this same script (`install.sh:57-70`). No new capability. Neither AP-A (repo-content) nor AP-B (issue participant) can influence `HOME`.
2. **`$skill_dir` interpolated into a `python -c` source string** at `install.sh:65-70`:
   `sys.path.insert(0, '$skill_dir/scripts')` — a single quote in `HOME` breaks out of the Python string literal (CWE-94 shape). Same elimination: input is operator-controlled env only, and the very next line already imports and executes `_skill_bootstrap` from an operator-writable path. Gate 3 gives no new capability. Recorded as a hardening nit (use `python - <<'EOF'` with `sys.argv`, or `--`-terminate the `rm`/`cp` calls), not a finding.
3. **`set -e` without `-u`/`-o pipefail`** (`install.sh:2`, `uninstall.sh:2`). Checked every destructive step for a fail-open path: the only variables feeding destructive sinks (`HOME`, `SKILLS_PARENT`, `name`, `src`, `dst`) are either explicitly guarded or hardcoded, and there are no pipelines on the destructive paths, so the missing `-u`/`pipefail` does not create an unset-expands-to-empty delete. `rm -rf "$dst"` (`install.sh:118`) executes only after the `SKILL.md` presence check passes (`install.sh:101-110`), so a missing/failed source cannot leave the destination deleted.

**Disposition: SAFE** (no INJ-class sink reached with attacker-controlled data).

## Input #81 — `$src` skill source dirs / `SKILL.md` presence check — SAFE

**Trace.** `SKILLS=("vulnhunt:$SCRIPT_DIR/vulnhunt" "vulnhunt-fix-verify:..." "vulnhunter-fix:...")` (`install.sh:80-84`)
→ `name="${entry%%:*}"`, `src="${entry#*:}"` (`install.sh:94-95`) → `[ ! -f "$src/SKILL.md" ]` (`install.sh:101`)
→ `cp -R "$src" "$dst"` (`install.sh:122`) → `build_vulnfix_venv "$dst"` (`install.sh:133`).

**Verified properties.**
- The recon lead's hypothesis ("is the loop variable derived from `basename` of a repo directory?") is **false**. There is no `basename`, no `for d in */`, no glob over the repo tree. `name` is one of three literals; `src` is `$SCRIPT_DIR` + one of three literals. A directory in the repo named `..`, `-rf`, or `a b` is never enumerated, so it cannot redirect the `rm -rf` or the `cp -R`. Path traversal (CWE-22) does not apply.
- `dst` is therefore always exactly `$HOME/.claude/skills/{vulnhunt,vulnhunt-fix-verify,vulnhunter-fix}`.
- **Symlink handling in `cp -R`:** checked the three shipped skill trees for symlinks — `find vulnhunt vulnhunt-fix-verify vulnhunter-fix -type l` returns **zero** entries. Additionally, `cp -R` (both BSD and GNU) copies symlinks *as* symlinks rather than dereferencing/following them for writes, so a symlink planted inside a source dir would be reproduced inside `$dst`, not written through to a location outside it. No write-outside-destination path.
- Source-tree contents are trust **P** (the operator's own checkout of this repo — the tool being installed), not the untrusted scanned repository (AP-A). AP-A repo content never reaches `install.sh`.
- `.installed-from` (`install.sh:126`): path is `"$dst/.installed-from"` (fixed prefix, fixed literal basename — no user component); content is `git rev-parse HEAD` output from the install checkout, a 40-hex SHA from a trusted local git invocation. `2>/dev/null || true` suppresses failure outside a checkout without continuing into a destructive step.

**Disposition: SAFE** (no attacker-controlled component in any path-construction or file-write sink).

## Input #82 — `VULNFIX_DEPS` → `pip install` — SAFE

**Trace.** `VULNFIX_DEPS=("jsonschema>=4.18" "graphifyy>=0.8.14,<0.9.0")` (`install.sh:19`)
→ `"$venv/bin/pip" install --quiet --disable-pip-version-check "${VULNFIX_DEPS[@]}"` (`install.sh:60`).

**Verified properties.**
- Repo-wide grep for `VULNFIX_DEPS` returns exactly three hits, all in `install.sh` (lines 19, 59, 60). The assignment is **unconditional** — it is not `${VULNFIX_DEPS:-...}` and has no `export`/config/CLI override path. **The list is a fixed constant with no override**, so no attacker-controlled data reaches the `pip` argv. Command injection (CWE-78/88) does not apply: array expansion `"${VULNFIX_DEPS[@]}"` is properly quoted, there is no `eval`, no `sh -c`, no unquoted expansion, and no shell metacharacter reaches a shell parser.
- No `--index-url` / `--extra-index-url` is passed, so the index is whatever `pip` resolves from the operator's own environment/`pip.conf`. That is AP-C-controlled (same privilege as running the script) — Gate 2a eliminates.
- Hardening note (not a finding, no attacker-controlled input): versions are range-pinned, not exact-pinned, and there are no `--require-hashes` / hash pins, so a compromised or typosquatted upstream release inside `graphifyy>=0.8.14,<0.9.0` or `jsonschema>=4.18` would be installed and later executed by `_skill_bootstrap.py`. This is a supply-chain hardening gap in the operator's own trust domain, not an injection reachable by AP-A or AP-B.

**Disposition: SAFE** (fixed constant, no override, properly quoted argv).

---

## Absent-input analysis (mandatory)

Per shared-file requirement, checked the missing-input behavior of each assigned input:

- **`HOME` absent/empty** → both scripts **fail closed** and `exit 1` before any destructive step (`install.sh:6-9`, `uninstall.sh:7-10`). Not a Conditional Validation Bypass.
- **`SKILL.md` absent** → `vulnhunt` hard-fails `exit 1` (`install.sh:102-105`); the other two `continue` **before** reaching `rm -rf "$dst"` (`install.sh:118`), so a missing source never deletes an installed copy. Fails closed.
- **`python3.11+` absent** → `build_vulnfix_venv` `exit 1` (`install.sh:49-53`), and the smoke test at `install.sh:65-74` also `exit 1` on failure. No path continues past a failed venv build into a destructive or execution step.
- **`VULNFIX_DEPS` cannot be absent** (unconditional literal assignment).
- **`git` absent / not a checkout** → `.installed-from` write is `|| true` (`install.sh:126`); it is a best-effort metadata write, not a security check, so skipping it is not a validation bypass.

No fail-open security block found in either script.

## Completeness

All 3 assigned inputs (#80, #81, #82) have a disposition. No candidates promoted; no gates 0-3 needed to be run because no input reached an INJ-class sink with attacker-controlled data. No CROSS-CLASS (NAV/LOG) referrals: neither script constructs URLs, outbound request headers, HTML, redirects, or log records from any input, and neither handles resource IDs or request bodies.
