# VULN-019 — `detect_mode.sh` host check accepts any `github.<anything>` host

> **NOT EXECUTED.** Read-only scan. This PoC is a static data-flow trace plus the
> literal attacker payload. No project code was run.

| Field | Value |
|---|---|
| Severity | Medium |
| CWE | CWE-290 (Improper Verification of Source of Trust / spoofing) |
| Sink | `vulnhunter-fix/scripts/detect_mode.sh:73` |
| Attacker profile | AP-A (repository-content attacker) |
| Entry point | EP-9 — Step 0 of every `/vulnhunter-fix` invocation (`SKILL.md:46-48`) |

## Payload

A repository whose `.git/config` carries:

```
[remote "origin"]
    url = https://github.evil.com/victim-org/victim-repo.git
```

(Equivalently `git@github.evil.com:victim-org/victim-repo.git`, or the
`github.attacker.tld` variant — any host whose **first label** is exactly
`github`.)

## Static data-flow trace

```
1. ENTRY: operator runs the skill inside (or points it at) a checkout whose
   remote.origin.url the attacker controls.
   -> vulnhunter-fix/scripts/detect_mode.sh:44   TOP="$(git rev-parse --show-toplevel ...)"
   -> vulnhunter-fix/scripts/detect_mode.sh:50   ORIGIN="$(git -C "$TOP" remote get-url origin ...)"
      ORIGIN = "https://github.evil.com/victim-org/victim-repo.git"

2. HOST EXTRACTION: the http/https branch strips scheme, path, and userinfo.
   -> detect_mode.sh:62-66
      host = "github.evil.com"

3. SINK — the trust decision:
   -> detect_mode.sh:72-74
        case "$host" in
            github.com|*.github.com|github.*) is_github="yes" ;;
        esac
      The third glob `github.*` matches "github.evil.com" (shell globs are not
      anchored per-label; `*` spans dots). is_github="yes".
      Comment at :69-70 claims the pattern covers "GitHub Enterprise
      installations (github.<corp-domain>)" — it in fact covers every domain
      whose first label is `github`, including attacker-registered ones.

4. HOST DISCARD: the owner/repo parser drops the host entirely.
   -> detect_mode.sh:83-86  stripped="${stripped#*://}"; stripped="${stripped#*/}"
   -> detect_mode.sh:88-96  OWNER_REPO="victim-org/victim-repo"; IN_GIT_REPO="yes"

5. EMISSION: the host-less pair is printed as the authoritative dispatch line.
   -> detect_mode.sh:127  echo "mode=in_place owner_repo=victim-org/victim-repo root=... origin=https://github.evil.com/..."

6. DOWNSTREAM: SKILL.md:60 instructs the agent to export `$OWNER_REPO` and
   states "every later `gh` call needs $OWNER_REPO". `gh` defaults to
   GH_HOST=github.com (`clone_repo.sh:16`, `check_repo_access.sh:9` set
   `GH_HOST="${VULNFIX_GH_HOST:-github.com}"`), so
   `gh pr create --repo victim-org/victim-repo` and
   `gh issue create --repo victim-org/victim-repo` act on the REAL
   github.com/victim-org/victim-repo, under the operator's token.
```

## Observable effect

The tool concludes it is "in a GitHub checkout" for a repository hosted nowhere
near GitHub, then addresses a **same-named repo on real github.com**. An
attacker who publishes a tree with
`url = https://github.evil.com/<any-org>/<any-repo>` steers the operator's
authenticated `gh issue create` / `gh pr create` at an arbitrary github.com
repository of the attacker's naming — including publishing the target's
*unfixed* vulnerability details there. Per `_common.md`, "emit content under the
operator's GitHub identity" is explicitly **not** in AP-A's baseline.

Secondary effect: the run silently switches from `mode=none` (fail-closed, which
`SKILL.md:58` routes to a user prompt) to `mode=in_place`, skipping operator
disambiguation.

## Correct behavior

`github.evil.com` must NOT satisfy the GitHub-host test. Enterprise support
requires an explicit operator-configured host allow-list (see `VULNFIX_GH_HOST`),
not a wildcard on the first label.

---

**Exploit test:** [`exploit_tests/test_vuln_019.py`](../exploit_tests/test_vuln_019.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
