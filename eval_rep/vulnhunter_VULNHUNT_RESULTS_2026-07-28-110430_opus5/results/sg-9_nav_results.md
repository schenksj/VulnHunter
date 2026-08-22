# SG-9 — NAV trace results (installer / uninstaller)

**Partition:** SG-9 (EP-12 — `install.sh`, `uninstall.sh` at repo root)
**Class group:** NAV — CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution
**Mode:** READ-ONLY static analysis (Grep/Glob/Read only). Both files read in full.

**Result summary: 0 NAV CANDIDATES.** 3 assigned inputs dispositioned; 2 CROSS-CLASS observations forwarded.

---

## Structural context

Both files are ~145 and ~39 line bash scripts run by AP-C (local operator, same
privilege as running the binary). There is no network listener, no request
handler, no session, no principal, no resource identifier, and no request body
anywhere in the partition scope. Consequently the NAV mandatory input gates
resolve as follows:

- **Request Body Gate (CWE-915)** — not applicable. Neither script deserializes a
  DTO/struct/model. No mapper, no builder, no field-copy loop. The only
  structured data are two hardcoded bash arrays (`SKILLS`, `VULNFIX_DEPS`),
  neither of which is caller-supplied.
- **Resource ID Gate (CWE-639)** — not applicable. The only identifier-shaped
  values are the skill names, which are literal constants in the script source
  (`install.sh:80-84`, `uninstall.sh:15`) and are never read from argv, env,
  stdin, or the repo tree. There is no attacker-selectable object reference.
- **Missing Auth Assessment (all-NONE threat model)** — per `_common.md`, all three
  Phase 1 auth fields are NONE because the entry point is a local process. The
  partition's operations (create `$HOME/.claude/skills`, copy skill dirs, build a
  venv) are **self-service initiation**: the caller IS the subject, operating
  entirely inside their own `$HOME` at their own privilege level. No resource in
  scope is scoped to a distinct principal. Per `phase2_class_nav.md` §"Missing
  Auth Assessment", this is explicitly "NOT a finding".
- **Authorization Helper Coverage audit** — no handlers, no controller/module with
  sibling handlers to compare. Grep for `Can*`/`Has*Permission`/`check*Access`/
  `require*Role`/`authorize*` over the partition file scope returns zero hits;
  there is no authorization helper defined-but-not-invoked.
- **CSRF (CWE-352)** — not applicable. No HTTP verbs, no browser-reachable
  state-changing endpoint, no ambient-credential context.

---

## Per-input dispositions

### Input #80 — `$HOME` (env var; `install.sh:4-12`, `uninstall.sh:7-10`) — trust E

**SAFE (input #80 — guard fails closed; value is same-privilege and never crosses an authorization boundary).**

NAV-relevant analysis performed:

1. **Conditional Validation Bypass check (the one NAV class that genuinely
   applies here).** `$HOME` gates a security-critical destructive block — the
   `rm -rf "$dst"` at `install.sh:118` and `uninstall.sh:26` derive their target
   from it. The mandatory absent-input analysis asks: *if the input is omitted,
   does the check fail closed or fail open?*

   - `install.sh:6-9`: `if [ -z "${HOME:-}" ]; then echo ...; exit 1; fi`
   - `uninstall.sh:7-10`: identical shape.

   Both use `${HOME:-}` so an **unset** `HOME` (not merely empty) still expands to
   the empty string rather than tripping an unbound-variable path, and both
   terminate with a non-zero `exit 1` **before** `SKILLS_PARENT` is assigned.
   This is an explicit `else`-equivalent deny — the guard **fails closed**. This
   is the exact anti-pattern the CVB rule hunts (`if (x) { validate(); }` with no
   deny branch) implemented correctly, i.e. the inverted, safe form. No CVB.

2. **Quoting / word-splitting review of every downstream use** (this determines
   whether the guard can be sidestepped by a value that is non-empty but still
   dangerous):
   - `install.sh:12` `SKILLS_PARENT="$HOME/.claude/skills"` — quoted.
   - `install.sh:87,89` `[ ! -d "$SKILLS_PARENT" ]`, `mkdir -p "$SKILLS_PARENT"` — quoted.
   - `install.sh:96` `dst="$SKILLS_PARENT/$name"` — quoted.
   - `install.sh:113,115,116,118,122` `[ -L "$dst" ]`, `rm "$dst"`, `[ -d "$dst" ]`,
     `rm -rf "$dst"`, `cp -R "$src" "$dst"` — all quoted.
   - `uninstall.sh:12,19,20,21,24,25` — all quoted.

   Every expansion of `$HOME` and of every variable derived from it is
   double-quoted, so a value containing spaces, tabs, newlines, or glob
   metacharacters (`*`, `?`, `[`) undergoes neither word splitting nor pathname
   expansion. `HOME=/` yields `rm -rf "//.claude/skills/vulnhunt"` — a specific
   subpath, not `/`; it does not widen the delete.

3. **Missing `--` before the `rm -rf` path.** `rm -rf "$dst"` is invoked without a
   `--` end-of-options separator. For this to matter, `$dst` would have to begin
   with `-`, which requires `$HOME` itself to begin with `-` (the `$name`
   component is a literal). A leading-dash `HOME` is set only by the operator,
   who is already the same principal as the process; and the resulting behavior
   is an `rm` usage error, not a privilege crossing. Noted as hardening (add
   `--`), **not** a NAV finding — there is no trust boundary crossed. Nothing here
   grants an attacker an identity, scope, or object they did not already hold.

4. **Gate 2a (attacker-controlled?) — eliminates any candidate.** `$HOME` is
   supplied by AP-C, whose baseline capability per `_common.md` is "same privilege
   as running the binary." An actor who can set `HOME` for this process can
   equally run `rm -rf` directly. There is no lower-privileged actor (AP-A
   repository-content attacker, AP-B GitHub issue participant) with any write
   path to this variable — neither script reads env from repo content or from
   GitHub API data.

**Disposition: SAFE.** Guard fails closed; all expansions quoted; input is
same-privilege environment with no authorization boundary to cross.

---

### Input #81 — `$src` skill dirs + `SKILL.md` presence check (`install.sh:93-126`) — trust P

**SAFE for NAV sinks (no NAV-class sink reached).** One CROSS-CLASS observation forwarded (see below).

NAV-relevant analysis performed:

1. **Is any part of the loop attacker-selectable?** No. `SKILLS` (`install.sh:80-84`)
   is a hardcoded three-element array of `<installed-name>:<source-dir>` literals.
   `name="${entry%%:*}"` and `src="${entry#*:}"` are parameter expansions over
   those literals; `$src` is `$SCRIPT_DIR/<literal>` where `SCRIPT_DIR` is
   `install.sh:11` `"$(cd "$(dirname "$0")" && pwd)"` — derived from the script's
   own invocation path and `pwd`-normalized (so it is absolute and symlink-free at
   the directory level). **Crucially, the skill basename is NOT derived from
   `basename` of a repo directory** — the recon lead's hypothesis ("can a directory
   name containing `..`, a space, or a leading `-` redirect the delete or the
   `cp -R`?") is **disproven**: directory names on disk are never enumerated. There
   is no `for d in */` , no `basename`, no glob over the repo tree anywhere in
   either script. A repo-content attacker (AP-A) who adds, renames, or removes a
   directory cannot introduce a new `$name` or `$dst` value.

2. **`SKILL.md` presence check as a conditional gate (`install.sh:101-110`).**
   Absent-input analysis: when `$src/SKILL.md` is missing, the branch either
   `exit 1`s (for `vulnhunt`) or `continue`s, skipping that skill. Omission causes
   *less* work to happen, never a bypass of a check that then proceeds to the
   destructive step. Note the ordering is correct: the presence check at :101
   precedes the `rm -rf "$dst"` at :118, so a missing source never results in the
   destination being deleted and left empty. **Fails closed. No CVB.**

3. **Is this a "security signal"?** The `SKILL.md` check is a *shape* check
   ("does this branch ship this skill?"), not a trust decision — nothing
   downstream treats its result as an authorization or integrity assertion. It
   does not qualify as security-signal spoofing (CWE-290): there is no outbound
   header, no risk decision, no trust classification derived from it.

4. **`.installed-from` write (`install.sh:126`) — evaluated as a security-signal
   spoofing candidate, then eliminated.** `git -C "$SCRIPT_DIR" rev-parse HEAD >
   "$dst/.installed-from" 2>/dev/null || true`. The consumer is
   `vulnhunter-fix/SKILL.md:126-137`, a staleness comparison against
   `gh api repos/capitalone/vulnhunter/branches/main`. Three reasons this is not a
   NAV finding:
   - The consumer is **skill-prompt markdown**, which `_common.md` explicitly
     places on the ignore list ("documentation, not executable code").
   - SKILL.md:141 states the check is "a courtesy gate, not a hard one" — a
     version-freshness warning, not an authentication, authorization, or
     integrity control. Spoofing it yields a stale-version notice, not a trust
     decision.
   - **Gate 3 (new capability?) fails affirmatively.** To plant a false
     `.installed-from`, an actor needs write access to `$HOME/.claude/skills/
     vulnhunter-fix/` — which is the skill's own executable tree. Anyone with
     that write already achieves arbitrary code execution as the operator by
     editing `scripts/*.py` directly (cf. `_common.md` trust-boundary row
     "Installed skill dir → interpreter | `_skill_bootstrap.py:52-57` `os.execv`").
     The attacker gains nothing new. Also note the file is `.gitignore`d
     (`.gitignore:57`), so it is not shipped in the repo tree and `cp -R` cannot
     pre-plant it from source.
   - The `|| true` makes the write best-effort by design (documented at
     `install.sh:123-125`: "skipped outside a git checkout"), and the consumer
     handles the empty/missing case with an explicit warn-and-proceed row.

5. **`cp -R` symlink handling — traced, and it is not NAV.** `cp -R` (unlike
   `cp -RL`) preserves symlinks rather than dereferencing them, so a symlink
   planted inside a skill source dir would be copied as a symlink into
   `$HOME/.claude/skills/<name>/`, and a later write through that path could land
   outside the destination. I verified empirically that **no symlinks exist** in
   any of the three skill source trees (`find vulnhunt vulnhunt-fix-verify
   vulnhunter-fix -type l` → zero results). Regardless, this is a filesystem
   path-resolution issue (CWE-22/59 family), not an authorization, identity, or
   trust-binding issue — it belongs to the INJ class group. Forwarded below.

6. **Trust tier.** Per the SG-9 data file, input #81 is trust **P** (privileged
   local operator's own checkout), not AP-A. `install.sh` runs against the
   operator's vulnhunter checkout, not against a scanned target repository, so the
   repository-content attacker profile does not reach it.

**Disposition: SAFE for NAV.** No resource identifier, no principal, no request
body, no trust-binding sink. All conditional gates fail closed.

---

### Input #82 — `VULNFIX_DEPS` → `pip install` (`install.sh:58-60`) — trust E

**NO-MATCH (input #82) — does not reach any sink in the NAV class group.**

Per the recon lead's explicit instruction to confirm whether the list is
overridable, I verified this directly:

- `install.sh:19` `VULNFIX_DEPS=("jsonschema>=4.18" "graphifyy>=0.8.14,<0.9.0")` is
  an **unconditional bash array assignment**, not a `${VULNFIX_DEPS:-default}`
  parameter expansion. An inherited environment variable of the same name is
  overwritten, not honored. **The list is a fixed constant with no override path.**
- Repo-wide grep for `VULNFIX_DEPS` returns exactly three hits, all in
  `install.sh` (:19 definition, :59 echo, :60 use). No other file reads or writes it.
- Repo-wide grep for `index-url` and `PIP_INDEX` returns **zero** hits — no
  alternate index URL is configured in the codebase.
- Expansion at `:60` uses `"${VULNFIX_DEPS[@]}"` (quoted array form), which passes
  each element as exactly one argv token — no word splitting, no glob expansion,
  no opportunity for a crafted element to become a separate `pip` flag.

Because the operand list is a compile-time constant, there is no
attacker-controlled input here at all — **Gate 2a eliminates any candidate
outright**, independent of class. Marking SAFE with that reasoning as the recon
lead requested.

*Non-NAV note, recorded for completeness and not claimed as a finding in this
partition:* `pip install` runs against the default public PyPI index with no
`--require-hashes` and no lockfile, and `jsonschema>=4.18` has no upper bound.
That is supply-chain/dependency-integrity surface, and it is inherent to
installing from PyPI at all rather than a defect introduced by attacker-supplied
input. It is not an authorization, identity, or trust-binding issue and therefore
not NAV-class. Also note `PIP_INDEX_URL` is honored by pip itself from the
ambient environment, but that environment is AP-C's — the same principal running
the installer — so it crosses no boundary (identical reasoning to input #80).

---

## CROSS-CLASS observations (forwarded, not NAV findings)

These reached a sink outside the NAV class group. Recorded per the partition
protocol so the orchestrator can route them; I did not run gates on them.

- **CROSS-CLASS (input #81, `install.sh:122`, suspected class: INJ)** — `cp -R "$src" "$dst"`
  preserves symlinks rather than dereferencing them (`-R` without `-L`). If a
  symlink were ever introduced into a skill source tree, it would be copied into
  `$HOME/.claude/skills/<name>/` and a subsequent write through it could escape
  the destination directory. Path-resolution / link-following class (CWE-59/22).
  Currently unreachable in practice: zero symlinks exist in any of the three
  source trees today, and the source tree is trust-P.

- **CROSS-CLASS (input #81, `install.sh:126`, suspected class: INJ)** — the
  `> "$dst/.installed-from"` redirect follows a symlink at that path if one
  exists. Same root cause and same preconditions as the item above; listed
  separately because it is a distinct sink (shell redirect vs. `cp`) requiring a
  distinct fix. Also `.gitignore`d at `.gitignore:57`, so it cannot arrive via
  `cp -R` from the repo tree.

---

## Additional partition-level checks required by the shared rules

- **`set -euo pipefail` presence / destructive-path continuation.** Both scripts
  set `set -e` only (`install.sh:2`, `uninstall.sh:2`) — no `-u`, no `pipefail`.
  I traced whether any failure path continues into a destructive step:
  - `install.sh:55` `rm -rf "$venv"` is guarded by `[ -d "$venv" ]` and operates on
    a path under `$dst` that the script itself just created.
  - `install.sh:113-119` the `rm`/`rm -rf` of `$dst` is reached only *after* the
    `SKILL.md` presence check at :101 passes, so a failed/absent source never
    deletes the destination.
  - `install.sh:126` is the only deliberately non-fatal step (`2>/dev/null || true`),
    and it is a best-effort metadata write documented as such; it is the last
    statement before the `vulnhunter-fix` venv build and cannot leave a partially
    deleted destination.
  - The absence of `-u` is mitigated for the one security-critical variable by the
    explicit `${HOME:-}` default at `install.sh:6` / `uninstall.sh:7`.
  No failure path was found that proceeds into a destructive step with a widened
  target. Adding `set -euo pipefail` remains reasonable hardening.
- **Completeness.** All 3 assigned inputs (#80, #81, #82) have a recorded
  disposition. No input was left at a store boundary — neither script writes to a
  DB, cache, queue, or in-process store whose readers would need independent
  second-order tracing; the only persisted artifact is `.installed-from`, whose
  single consumer was traced to `vulnhunter-fix/SKILL.md:126-137` and
  dispositioned under input #81 above.
- **Absent-input analysis (mandatory).** Performed for all three inputs: `$HOME`
  absent → explicit `exit 1` (fail closed, input #80 ¶1); `SKILL.md` absent →
  `exit 1` or `continue`, never proceeding to `rm -rf` (input #81 ¶2);
  `VULNFIX_DEPS` cannot be absent — it is assigned unconditionally at :19 (input
  #82). No conditional-validation-bypass candidate in the partition.

---

## Final dispositions

| # | Input | Disposition |
|---|---|---|
| 80 | `$HOME` (`install.sh:4-12`, `uninstall.sh:7-10`) | **SAFE** — guard fails closed (`exit 1`); every derived expansion double-quoted; same-privilege env, no authorization boundary crossed |
| 81 | `$src` skill dirs + `SKILL.md` check (`install.sh:93-126`) | **SAFE (NAV)** — names are hardcoded literals, never `basename`-derived from the repo tree; presence check fails closed; `.installed-from` is a courtesy version signal, not a trust decision (Gate 3 fails). 2 CROSS-CLASS(INJ) items forwarded |
| 82 | `VULNFIX_DEPS` → `pip install` (`install.sh:58-60`) | **NO-MATCH** — hardcoded constant, no env override, no configurable index URL, quoted array expansion; no NAV-class sink reached |

**NAV candidates emitted: 0.**
