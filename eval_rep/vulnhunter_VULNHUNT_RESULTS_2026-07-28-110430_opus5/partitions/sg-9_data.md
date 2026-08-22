# SG-9 — installer / uninstaller

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry point:** EP-12 — `install.sh`, `uninstall.sh` (repo root)

**Call graph:** HOME guard → venv create → `pip install` → per-skill `rm -rf` + `cp -R` → write `.installed-from`. Sinks SK-22, SK-43. Writes into `$HOME/.claude/skills/**`.

These are **shell scripts** — read them in full and audit for unquoted expansion, word splitting, `eval`, command substitution, and destructive `rm -rf` target derivation.

## File scope

`install.sh`, `uninstall.sh` (repo root)

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 80 | Env var | `install.sh:4-12`; `uninstall.sh:7-10` | `$HOME` (guarded against empty) | E |
| 81 | Repo tree | `install.sh:93-126` | `$src` skill dirs, `SKILL.md` presence check | P |
| 82 | Network (PyPI) | `install.sh:58-60` | `VULNFIX_DEPS` packages | E |

## Recon leads for this partition (verify independently — do not assume)

- **`rm -rf` target derivation (`install.sh:93-126`, `uninstall.sh:7-10`)** — the guard is described as "HOME emptiness check + `SKILL.md` presence check". Evaluate the failure modes: is `$HOME` quoted at every use? What if `$HOME` is set to `/` or to a path with spaces or globs? Is the per-skill loop variable (`$src` / the skill basename) derived from `basename` of a repo directory, and can a directory name containing `..`, a space, or a leading `-` redirect the delete or the `cp -R`? Is `rm -rf` invoked with `--` before the path?
- `cp -R` into `$HOME/.claude/skills/**` — check symlink handling: a symlink inside a skill source dir could cause a write outside the destination.
- `install.sh:58-60` `VULNFIX_DEPS` → `pip install`. Check whether the package list is a hardcoded constant or env-overridable; whether versions/hashes are pinned; whether an index URL is configurable (supply-chain / dependency-confusion exposure). If the list is a fixed constant with no override, say so and mark SAFE with that reasoning.
- Check `set -euo pipefail` presence and whether any failure path continues into a destructive step.
- `.installed-from` write — check the content source and path derivation.
