# SG-5 LOG Trace Results

**Class group**: LOG (race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow, deserialization,
memory safety, logic flaws)

**Partition**: SG-5 — operator-run shell scripts (clone_repo.sh, setup_worktree.sh,
detect_mode.sh, check_repo_access.sh, install.sh, preflight.py)

**Summary**: No LOG-class sinks found for any assigned input. All file scope consists
of bash scripts and one Python preflight check. None of the inputs reach cryptographic
operations, deserialization, authorization caches, concurrent-state mutations,
unbounded allocations, regex backtracking, or integer-arithmetic-on-user-values. The
sinks the inputs DO reach are shell command execution (git/gh invocations) — these are
INJ-class sinks and are flagged CROSS-CLASS below.

---

## Input Dispositions

### #37 — CLI positional: REPO_URL, TARGET_DIR, --fork-org, --fork-prefix (clone_repo.sh:8-9)

**Disposition: CROSS-CLASS (INJ)**

Inputs flow into shell command-execution sinks, not LOG-class sinks:

- `REPO_URL` → `OWNER_REPO` (sed, :27) → `gh repo fork "$OWNER_REPO"` (:44),
  `gh repo edit "$FORK_FULL"` (:55,58), `git clone "https://github.com/${OWNER_REPO}.git"` (:108).
- `--fork-org` → `FORK_ORG` → unquoted `$FORK_TARGET` (:40) expanded in
  `gh repo fork ... $FORK_TARGET --clone=false` (:44) — word-splitting/flag-injection
  context (CWE-78). This is the Phase-1 top candidate.
- `--fork-prefix` → `FORK_PREFIX` → `FORK_REPO_NAME` (:34) → `--fork-name` arg (:44),
  `git clone` path (:96). Quoted at use.
- `TARGET_DIR` → `git clone ... "${TARGET_DIR}/..."` (:96,108) — quoted.

No LOG sinks: no crypto ops, no deserialization (the Python heredoc at :68-91 uses
`json.load` on a local config file and `subprocess.run` with a list — safe, no eval),
no caching, no race conditions, no unbounded allocation, no integer arithmetic on
user values, no prototype pollution (bash).

**CROSS-CLASS (input #37, clone_repo.sh:44, suspected class: INJ)** — unquoted
`$FORK_TARGET` in `gh repo fork` command; also :96,108 `${FORK_FULL}`/`${OWNER_REPO}`
interpolation into `git clone`.

**CROSS-CLASS (input #37, clone_repo.sh:96, suspected class: INJ)** — `git clone
"https://github.com/${FORK_FULL}.git"` where `FORK_FULL` derived from `REPO_URL`/`FORK_ORG`.

**CROSS-CLASS (input #37, clone_repo.sh:108, suspected class: INJ)** — `git clone
"https://github.com/${OWNER_REPO}.git"` where `OWNER_REPO` from `REPO_URL` via sed.

---

### #38 — CLI positional: KEY, SLUG, BASE_BRANCH (setup_worktree.sh:26-28)

**Disposition: NO-MATCH (input #38)**

No LOG-class sinks in setup_worktree.sh. The script performs filesystem/git plumbing
(mkdir, git worktree add, git fetch, git symbolic-ref) — no crypto, deserialization,
caching, concurrent-state mutation, unbounded allocation, or integer arithmetic on
user values.

- `KEY` is regex-validated `^[0-9a-f]{16}$` (:32) before use — defense-in-depth noted
  but it guards an INJ/path sink (`WT_PATH`), not a LOG sink.
- `SLUG` is sanitized via tr/sed (:46) — guards branch-name INJ, not LOG.
- `BASE_BRANCH` is quoted at all use sites (:107, :109) — guards INJ, not LOG.

Inputs reach git command sinks (INJ class) but all are quoted/sanitized; no LOG sink
is reached.

---

### #39 — CLI positional: REPO_URL (check_repo_access.sh:8)

**Disposition: CROSS-CLASS (INJ)**

`REPO_URL` → `OWNER_REPO` (sed, :11) → `gh api "repos/${OWNER_REPO}"` (:15, quoted)
and `echo` JSON (:23,26). The `gh api` call is a command-execution sink (INJ/NAV);
the value is double-quoted so word-splitting is prevented, but API-path content is
attacker-controlled (potential IDOR/path-injection — NAV/INJ). No LOG-class sink:
no crypto, deserialization, caching, race, resource exhaustion, or integer overflow.

**CROSS-CLASS (input #39, check_repo_access.sh:15, suspected class: INJ)** — `gh api
"repos/${OWNER_REPO}"` with sed-derived value from `REPO_URL`.

---

### #40 — CLI/env: TARGET_REPO, RESULTS_PATH (detect_mode.sh:41-42)

**Disposition: NO-MATCH (input #40)**

Inputs are consumed only in `echo` statements (:112, :117, :122) writing key=value
pairs to stdout. They do not reach any command-execution sink, file write, crypto
operation, cache, or other dangerous sink. The script is a pure mode-dispatch
printout. No LOG-class sink (and no INJ-class sink either — values never reach a
command position, only `echo` arguments).

---

### #41 — env vars: HOME, VULNFIX_GH_HOST, VULNFIX_SKILL_DIR, cloud LLM env vars (install.sh; clone_repo.sh; preflight.py:287)

**Disposition: NO-MATCH (input #41)**

No LOG-class sinks reached by any of these env vars:

- `HOME` (install.sh:6,12): used to build `$SKILLS_PARENT` and `rm -rf "$dst"` (:118).
  Guarded by empty-HOME refusal (:6-9, fails closed). `rm -rf` is a dangerous sink
  (NAV/path-traversal / destructive-file-op class) but `dst` is quoted and `name` is
  hardcoded from the SKILLS array (:80-84). No LOG sink (no crypto, no cache, no race).
  Potential CROSS-CLASS (NAV) if `HOME` is attacker-controlled — but it is operator
  environment config, and the empty-HOME guard fails closed.
- `VULNFIX_SKILL_DIR` (clone_repo.sh:15): → `SKILL_DIR` → `COLLAB_FILE` path (:61) →
  `json.load` (:74) on local config. No LOG sink; no deserialization of untrusted data
  (collaborators.json is a shipped config file, not attacker input).
- `VULNFIX_GH_HOST` (clone_repo.sh:26): → `GH_HOST` → set as env var for `gh`
  subprocess invocations (:44, :55, :58). Reaches command-execution context (INJ) but
  as an env var, not an unquoted command argument. No LOG sink.
- Cloud LLM env vars `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`/etc. (preflight.py:254-260,
  :287): `check_backend_isolation()` tests for their presence and FAILS the preflight
  (refuses to run) if any is set. This is a defense mechanism (backend isolation),
  not a sink. The env-var names are hardcoded constants (not hardcoded secrets — only
  the names are checked, values are never read or logged). No crypto misuse: the
  secrets are never used in any cryptographic operation; they are only checked for
  existence via `os.environ.get(name)` (:287). No LOG vulnerability.

No hardcoded secrets found (grep for API_KEY|SECRET|TOKEN in *.sh: no matches).
preflight.py contains only env-var NAME constants, not secret values.

---

## Absent-Input Analysis (CVB check)

No Conditional Validation Bypass findings. None of these inputs gate a security-
critical code block whose absence would cause fail-open behavior:

- #37-39: positional args use `${1:?...}` / `${2:?...}` — script exits with error if
  absent (fail closed).
- #38 `BASE_BRANCH`: `${3:-}` defaults to empty, then resolved from git refs (:70-84)
  — design intent, not a security gate.
- #40 `TARGET_REPO`/`RESULTS_PATH`: `${1:-${TARGET_REPO:-}}` defaults to empty —
  script falls through to in-place/none mode. Design intent (mode dispatch); no
  security check is skipped.
- #41 `HOME`: install.sh:6-9 refuses to run if unset (fail closed). Cloud LLM env
  vars: absence is the SECURE state (`check_backend_isolation` passes). `VULNFIX_*`
  vars: absence falls to hardcoded safe defaults (`github.com`, `$(dirname "$0")/..`).

No CVB candidates.

---

## Completeness Check

All 5 inputs (#37-41) have dispositions. No LOG-class candidates to advance to gates.
All command-execution sinks reached by these inputs are INJ-class and flagged
CROSS-CLASS for the INJ trace agent to evaluate.
