# SG-7 LOG Trace Results (fix shell helpers + installers)

Class group: Logic/Crypto — race conditions, cache isolation, credential scope, resource exhaustion (CWE-400), prototype pollution, crypto issues (CWE-295/327/532), integer overflow (CWE-190), deserialization, logic flaws.

Inputs: #45-#48, #51, #52. Entry points EP-F (fix shell helpers invoked by the vulnhunter-fix skill) and EP-G (install.sh / install.cmd / uninstall).

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Paths relative to repo root.

Note on overlap: input #45 is dual-assigned (also traced by SG-4 LOG, `sg-4_log_results.md` §"Input #45"). My independent trace concurs with their LOG disposition and CROSS-CLASS flag; the alias-cache observation below is additional.

## Summary

| Input | Disposition |
|---|---|
| #45 issue-body markers (`issue_intake.py`) | SAFE for LOG (linear regexes, SHA-256 idempotency key by design; alias cache write-only) + CROSS-CLASS (NAV, CWE-22: unconstrained results-dir charset) |
| #46 `clone_repo.sh` args/env | **CANDIDATE SG7-LOG-1** (CWE-754: fail-open fork privatization + false `"visibility":"private"` attestation) + CROSS-CLASS (INJ, quoting/argument injection) + SAFE for remaining LOG classes |
| #47 `check_repo_access.sh` args/env | SAFE for LOG (auth check fails closed on every absent/error path) + CROSS-CLASS (INJ, minor: gh api path interpolation) |
| #48 `setup_worktree.sh` args | SAFE for LOG (TOCTOU analyzed: local single-actor, fail-loud, no count-limited invariant) + CROSS-CLASS (INJ: unvalidated BASE_BRANCH into git refspec/args) |
| #51 install.sh / install.cmd / uninstall env+path | SAFE for LOG (fixed-name paths under HOME-guarded root; local single-actor; hardcoded dep list) + DESIGN-INTENT note on PyPI install |
| #52 `detect_mode.sh` env/args | SAFE for LOG (dispatch fails closed; no privilege differential between modes) + weak CROSS-CLASS (INJ: stdout wire-format echo) |

---

## Input #45 — issue-body markers (`vulnhunter-fix/scripts/issue_intake.py:34-83`)

**SAFE for LOG** (input #45). Remote-content: issue editors (anyone with repo write access can author/edit issue bodies carrying the markers).

- **ReDoS (CWE-400)**: all four regexes are structurally linear — no nested quantifiers, no overlapping alternation. `_RE_VULNFIX_KEY` (`:34-36`) is `[0-9a-f]{16}` bounded with literal `<!--` prefix (CPython literal-scan fast path); `_RE_FINDING_ID` (`:37-39`) is `VULN-\d{3}`; `_RE_RESULTS_DIR` (`:40-42`) is a single negated class `[^\s<>]+`; `_PRIMARY_CWE_RE` (`:175`) is `CWE-\d+`. Corroborated by SG-4's empirical benchmark: worst-case 200KB crafted body = 5.3 ms for the intake `_RE_RESULTS_DIR` variant (linear at every size tested). No catastrophic-backtracking surface.
- **Crypto**: `compute_vulnfix_key` (`:183-193`) is SHA-256 truncated to 16 hex chars. SHA-256 is not a weak algorithm; the value is a cross-scan idempotency/dedup marker, explicitly documented as not a secret or authentication boundary (`vulnhunter-fix/references/idempotency-key-rule.md`; SKILL design). A 64-bit truncation collision needs ~2^32 distinct findings and would at worst create a duplicate issue — no bypass. Marker forgeability is the marker-trust issue owned by NAV (SG-4 CANDIDATE 3 / accepted-risk umbrella), not a LOG finding.
- **Deserialization / integer overflow / prototype pollution**: none — pure regex + dataclass module, no pickle/yaml, no arithmetic on marker values, no JS.
- **Second-order flows from the store** (`.vulnhunter-fix/intake.json`):
  - `vulnfix_key` → `setup_worktree.sh` KEY, re-validated against `^[0-9a-f]{16}$` at `setup_worktree.sh:32` (fail closed). Safe.
  - `finding_id` (`VULN-\d{3}`, shape-constrained) → issue/PR matching only. Safe.
  - `results_dir` → `RESULTS_DIR_NAME` (`prompts/parse_issues.md:341`) → report-path construction (`parse_issues.md:412`) — CROSS-CLASS below.
  - `results_dir` also keys the publish-repo alias "cache" (`prompts/parse_issues.md:431-442`). **Cache-isolation check**: grep shows `publish_repo_aliases.json` is **write-only** — no reader anywhere in the repo (only mentions: the write block itself and a dead `"publish_repo_aliases": {}` key at `config.json:56`, also unread by any prompt). No reader → no cache-key-collision or revocation-window surface; the "skip the parse step" behavior the comment describes does not exist yet. Dead state, not a vulnerability.
  - `enforce_homogeneity` (`:143-165`): correct set-based logic; mixed (owner, repo, results_dir) tuples raise — a consistency check, not an authorization gate; no logic flaw found.

**CROSS-CLASS** (input #45 → NAV, CWE-22/glob): `_RE_RESULTS_DIR` (`issue_intake.py:40-42`) captures `[^\s<>]+`, admitting `/`, `..`, and glob metacharacters. The value reaches `RESULTS_DIR_NAME="$(jq -r .results_dir .vulnhunter-fix/intake.json)"` (`prompts/parse_issues.md:341`) and path construction `REPORT_PATH="$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"` (`parse_issues.md:412`). Concur with SG-4's identical flag; the in-place fix flow's report staging is the path-consumption sink.

---

## Input #46 — `clone_repo.sh` args + env (`:8-26`)

`REPO_URL`, `TARGET_DIR`, `--fork-org`, `--fork-prefix`, `VULNFIX_GH_HOST`, `VULNFIX_SKILL_DIR`. Driven by the skill LLM (2nd-order untrusted-in-practice per partition note).

### CANDIDATE — see [SG7-LOG-1] below

The fork-privatization control fails open and the script attests success unconditionally.

### Remaining LOG classes — SAFE / dismissed

- **Race conditions**: no check-then-act on shared state — the script is a one-shot local CLI; `gh repo fork` then `gh repo edit` are sequential against server-side state with server-side enforcement. No count-limited or credential resource provisioned twice (a second run with the same fork name fails loudly at `gh repo fork` under `set -euo pipefail`).
- **Credential scope (collaborator grants)**: roles come from `${SKILL_DIR}/collaborators.json` (`:61-92`) — an operator-owned local whitelist file, documented as the designed access-control feature (SKILL.md:391-406). Default role "write" matches the feature's need (collaborators push fix branches); `admin` is an explicit operator choice. The subprocess argv construction is injection-safe by design (documented at `:64-67`). Steering `VULNFIX_SKILL_DIR` to a hostile collaborators file: dismissed at Gate 3 — a skill LLM able to set arbitrary env vars on a Bash call already equals arbitrary command execution in the operator's environment (it could run the `gh api .../collaborators/...` PUT directly); the script adds no capability the channel lacks. (Same dismissal covers `VULNFIX_GH_HOST` → gh api host redirect: a documented GHE config knob, README.md:111 / SKILL.md:389; the env-setting actor already has the token.)
- **Resource exhaustion**: exactly one `git clone --depth 1` (`:96`/`:108`) of the operator-designated target — the designed workload, not an attacker-scaled fan-out (contrast SG-4 LOG-1, where comment content drove an uncapped clone loop; no such loop exists here).
- **CWE-532**: no tokens/secrets echoed; clone URLs carry no embedded credentials.

**CROSS-CLASS** (input #46 → INJ):
- `clone_repo.sh:44` — `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false` with `$FORK_TARGET` **unquoted** (`--org $FORK_ORG` as a string): word-splitting turns a `--fork-org` value containing spaces or flag-shaped text into extra `gh` arguments.
- `clone_repo.sh:27-28, :96, :108` — `OWNER_REPO`/`REPO_NAME` derived from `REPO_URL` via sed and interpolated into the `git clone` URL; `TARGET_DIR` interpolated into the clone destination path.

---

## Input #47 — `check_repo_access.sh` (`:8-15`)

`REPO_URL` positional, `VULNFIX_GH_HOST`.

**SAFE for LOG** (input #47):
- No crypto, cache, integer, or deserialization sinks; `json.load(sys.stdin)` (`:20`) parses gh's own output — data-only.
- **The push-permission check fails CLOSED on every path**: missing `REPO_URL` → `${1:?}` dies (`:8`); `gh api` failure → error JSON + exit 1 (`:15-18`); `PERMISSIONS` null/malformed → the python extractor errors (stderr suppressed) → `HAS_PUSH=""` → else-branch → `{"push": false}` + exit 1 (`:20-27`). An attacker cannot convert absence or malformation into a `push:true`.
- Check-then-act across the check→clone→push boundary (TOCTOU across API calls): permission revoked between `check_repo_access.sh` and the later `git push` is enforced server-side by GitHub at push time — the script check is UX pre-flight, not the enforcement point. No invariant violated.

**CROSS-CLASS** (input #47 → INJ, minor): `gh api "repos/${OWNER_REPO}"` (`check_repo_access.sh:15`) — `OWNER_REPO` is sed-derived from `REPO_URL` (`:11`) and interpolated into the gh api path. Single quoted argument (no word-splitting), but the path content is unvalidated. Low-priority flag for the INJ group.

---

## Input #48 — `setup_worktree.sh` (`:26-46`)

`KEY` (16-hex), `SLUG` (sanitized), `BASE_BRANCH`.

**SAFE for LOG** (input #48):
- **Input validation fails closed**: `KEY` rejected unless `^[0-9a-f]{16}$` (`:32-35`); `SLUG` sanitized to `[a-z0-9-]` with empty-result rejection (`:46-50`); missing positional args die (`:26-27`). Missing `BASE_BRANCH` falls back to locally-resolved default refs (`:70-84`) — not security-critical.
- **Race conditions (check-then-act)**: `[ -d "${WT_PATH}/.git" ]` reuse check (`:93`) vs `git worktree add` (`:102`/`:109`) is a genuine TOCTOU, but: (a) the only concurrent actor is the local operator / skill LLM (Gate 2a — no remote attacker can invoke this script concurrently; the skill processes findings sequentially per cluster); (b) the failure mode is a loud `git worktree add` error under `set -euo pipefail` — no duplicate provisioning of a count-limited or credential resource (worktrees are neither); (c) reuse of a leftover worktree from a crashed run is documented design (implement.md:135 — resume semantics). Same reasoning clears the grep-then-append race on `.git/info/exclude` (`:57-61`) — worst case a duplicated exclude line, inert.
- **Resource exhaustion / integer / crypto / CWE-532**: none — no allocation from input sizes, no arithmetic, no secrets.

**CROSS-CLASS** (input #48 → INJ): `BASE_BRANCH` is accepted unvalidated and reaches `git -C "$REPO_ROOT" fetch origin "$BASE_BRANCH:$BASE_BRANCH"` (`setup_worktree.sh:107`) and `git -C "$REPO_ROOT" worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"` (`:109`). Quoted, but git refspec/option syntax is in scope: a crafted refspec can create/force-update arbitrary local refs, and a value beginning with `-`/`--` can be parsed as a git option. INJ group's call.

---

## Input #51 — `install.sh:6,11-19` / `install.cmd` / `uninstall` (env + script path)

`HOME` (or `USERPROFILE`), repo dir.

**SAFE for LOG** (input #51):
- **Race conditions**: `rm -rf "$dst"` → `cp -R` (`install.sh:113-122`) and the uninstall removals (`uninstall.sh:20-27`, `uninstall.cmd:17-26`) are local-installer operations by a single trusted actor (the operator). A local symlink-swap race would require an attacker with write access to `~/.claude/skills/` — such an attacker already controls the user's skill files, i.e., arbitrary code as the user (Gate 2a/3 fail). `rm -rf` on a top-level symlink removes the link, not its target; `-L` handled explicitly (`install.sh:113-115`).
- **Path derivation**: destinations are `$HOME/.claude/skills/<hardcoded-name>` — no user-controlled path component beyond `HOME` itself (local trust). The empty-HOME guard (`install.sh:6-9`, `uninstall.sh:7-10`, `install.cmd:7-10`, `uninstall.cmd:7-10`) closes the one degenerate case (`rm -rf /.claude/...`). Fail closed.
- **Resource exhaustion**: the venv build (`install.sh:46-76`, `install.cmd:86-138`) is operator-initiated, bounded, hard-fails on error.
- **DESIGN-INTENT note (pip from PyPI)**: `build_vulnfix_venv` installs a hardcoded dependency list (`jsonschema>=4.18`, `graphifyy>=0.8.14,<0.9.0`, `install.sh:19,60`; `install.cmd:114,122`) from PyPI without hash pinning, and upgrades pip to latest. Gate 0: installing declared runtime deps is the installer's entire purpose; Gate 2a: the input (#51 = HOME/repo-dir) does not reach package selection — the list is hardcoded, so no attacker-controlled value reaches the pip sink. Unpinned ranges are a supply-chain hygiene observation for Phase 2b, not a gate-passing vulnerability in this codebase.

---

## Input #52 — `detect_mode.sh` (env + positional args)

`TARGET_REPO`, `RESULTS_PATH` (env or positional), CWD-derived git state.

**SAFE for LOG** (input #52):
- **Dispatch logic fails closed**: no signals → `mode=none` → SKILL.md mandates AskUserQuestion and **stop** until both inputs are provided (SKILL.md:79-86); conflicting signals → `mode=ambiguous` + exit 2 → "Do not guess... do not advance" (SKILL.md:70-77). Neither mode is a privilege differential: `in_place` operates on the operator's own checkout (they already hold push rights there); `fork` requires operator-supplied `TARGET_REPO`+`RESULTS_PATH`. No conditional-validation-bypass shape — nothing authenticates based on these inputs.
- The `github.com|*.github.com|github.*` host glob (`detect_mode.sh:72-74`) is broad (any registerable `github.<anything>` domain classifies as GitHub), but it gates *mode dispatch only*, not a trust decision; the same glob reused as the report-source allowlist (`prompts/parse_issues.md:386-393`) belongs to the issue-body input (SG-4's territory) — noted below for Phase 2b awareness.
- No crypto/cache/integer/deserialization/exhaustion sinks in the script (pure string dispatch).

**CROSS-CLASS** (input #52 → INJ, weak): the stdout wire format echoes unvalidated values — `mode=in_place ... origin=$ORIGIN` (`detect_mode.sh:112,127`), `mode=fork target=$TARGET_REPO results=$RESULTS_PATH` (`:122`) — consumed by the skill LLM as key=value lines (SKILL.md:60). An `ORIGIN`/`TARGET_REPO` containing an embedded newline could forge additional `mode=`/`results=` lines (prompt/parser injection). Gate 3 likely eliminates: the values are supplied by the same LLM that consumes the output (self-channel), and a git remote URL carrying a newline requires an already-anomalous setup. Flagged for completeness; INJ group's call.

---

## Candidates

### [SG7-LOG-1] Fork privatization fails open and the script attests `"visibility": "private"` unconditionally (CWE-754)
- **Input**: #46: `clone_repo.sh` fork path (`REPO_URL` / `--fork-org` / `--fork-prefix` / `VULNFIX_GH_HOST`)
- **Class**: CWE-754 (Improper Check for Unusual or Exceptional Conditions) — logic flaw: missing error check on a security-critical path, plus false success attestation
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:55` (`|| true` on the privatization call), `:99` (unconditional `"visibility": "private"` in the success JSON); aggravated by `:26/:44` vs `:50/:55/:58/:96` (`VULNFIX_GH_HOST` not propagated to follow-up gh calls)
- **Gate 0 (intended behavior?)**: No. The designed posture is a *private* fork — SKILL.md:347 ("Controlled access: Fork is private"), `config.json:22` (`fork_visibility: "private"`), deliver.md:7/:12-14 ("PRs and issues are created in a private fork... all delivery stays in the private fork until the user explicitly decides to submit upstream"). The exploit-demo-bearing branches this flow later pushes are meant to be private until deliberately disclosed. `|| true` makes the enforcing control best-effort, and the JSON then *reports* it as applied. Gate 0's carve-out applies: a security check that is silently skippable is a vulnerability in the check. (The parallel `|| true` on `--enable-issues` at `:58` is not security-critical.)
- **Gate 1 (reachable?)**: `clone_repo.sh` is invoked from the production fork-mode path — `prompts/implement.md:160` (`bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`), also reached via the `auto_fork_on_no_access` fallback (`implement.md:154-155`). No test covers the visibility behavior (no `test_clone_repo*` exists). Reachable.
- **Gate 2a (attacker-controlled?)**: The input values do not *trigger* the failure; the defect is the swallowed error on a control applied to every fork-mode run of #46's flow. Failure modes are concrete and codebase-verifiable: (a) gh CLI versions that predate `--accept-visibility-change-consequences` error with "unknown flag" — and `preflight.py`'s `check_gh_cli` (`scripts/preflight.py:84-94`) verifies only gh *existence*, no minimum version (contrast the enforced `REQUIRED_GIT` gate for git, `preflight.py:71-81`), so old gh passes preflight and then fails silently here; (b) org policies disallowing visibility change; (c) network/permission errors. On any of these the fork remains at its default visibility (public for a fork of a public repo) while the run proceeds.
- **Gate 2b (sanitization?)**: None. The `|| true` is the *removal* of the check; nothing re-queries actual visibility afterward; the JSON at `:99` is emitted purely on the condition that the clone directory exists (`:98`) — it does not reflect the edit's outcome. A soft second chance exists only as an *unenforced prompt instruction* (deliver.md:24-27 repeats the same `gh repo edit --visibility private` incantation with no `|| true` — but prompts are LLM guidance, not code, and nothing verifies it either).
- **Gate 3 (new capability?)**: Without the defect, the fork is private and subsequent exploit-demo pushes (implement/deliver phases push branches whose PRs "show the exploit, the test, and the fix" — SKILL.md:344) stay private until the operator submits upstream. With the defect, the same pushes land on a public fork: working exploit code for the target repo's *unfixed* vulnerabilities becomes internet-readable before the fix merges, while the operator is told `"visibility": "private"`. No other path in the audited codebase publishes those artifacts by default — the disclosure is the bug's outcome, not a pre-existing capability.
- **Aggravating path (GHE)**: when `VULNFIX_GH_HOST` is set (documented GHE support), the fork is created on the GHE host (`:44` sets `GH_HOST` for that one command) but `gh api user` (`:50`), both `gh repo edit` calls (`:55`, `:58`), and the clone URL (`:96`, hardcoded `https://github.com/`) run against github.com. The privatization edit then targets a repo that does not exist on github.com → 404 → swallowed by `|| true` → the GHE fork is *deterministically* never privatized, and the false `"visibility": "private"` attestation stands. (The same non-propagation can, in the rare case the operator owns a same-named repo on github.com, edit that unrelated repo's visibility/issues — self-inflicted, benign-direction, correctness bug only.)
- **Entry Point**: `/vulnhunter-fix` fork mode (EP-F) — `implement.md` Step 2, `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" --fork`.
- **Data Flow**: skill LLM invokes `clone_repo.sh <url> <dir> --fork [--fork-org O]` → fork created (`:44`) → `gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true` (`:55`, failure swallowed) → clone proceeds (`:96`) → success JSON with hardcoded `"visibility": "private"` (`:99`) → later phases push exploit-demo branches to the (possibly public) fork believing it private (deliver.md:7,12-14).
- **Root Cause**: A security-relevant control (fork visibility) is applied best-effort with errors suppressed, and the machine-readable result reports the intended rather than the actual state; on GHE the control additionally targets the wrong host entirely.
- **Exploitability**: No active attacker needed — any silent failure of the edit (old gh CLI, org policy, transient error, GHE host) yields a public fork carrying working exploits for the target's open vulnerabilities. Deterministic on gh versions predating the visibility flag and on every `VULNFIX_GH_HOST≠github.com` run.
- **Fix direction** (Phase 2b): remove `|| true` from the visibility edit (keep it, if at all, only on `--enable-issues`); verify actual visibility via `gh api "repos/$FORK_FULL" --jq .private` before proceeding, exiting non-zero on mismatch; emit `"visibility"` from that query rather than a literal; propagate `GH_HOST="$GH_HOST"` to the `:50/:55/:58` gh calls and derive the `:96` clone URL from the configured host; add a minimum gh version to `preflight.py`'s `check_gh_cli` mirroring `REQUIRED_GIT`.

---

## Class-group sweeps (partition-wide)

- **Race conditions**: the only check-then-act patterns are setup_worktree.sh's worktree-existence reuse (`:93` vs `:102/:109`) and the `.git/info/exclude` grep-then-append (`:57-61`) — local single-actor, fail-loud under `set -euo pipefail`, no count-limited or credential resource, resume-on-reuse documented (implement.md:135). The check_repo_access→push TOCTOU is enforced server-side at push time. Installer rm/cp sequences are single-operator. No fire-and-forget async anywhere (all effects are sequential, exit-code-surfaced). No rate-limit/counter exists in the partition (nothing to scope-bypass).
- **Cache/state isolation**: the only cache-shaped store is `.vulnhunter-fix/publish_repo_aliases.json` (`parse_issues.md:431-442`) — write-only, no readers anywhere in the repo (grep-verified; the `config.json:56` key is likewise unread). No cache-key collision or revocation surface. `intake.json` readers all traced (#45 section above).
- **Credential/policy scope**: collaborator grants on the private fork come from the operator's local `collaborators.json` whitelist with role `write` as the designed need (SKILL.md:391-406); `VULNFIX_SKILL_DIR` steering and `VULNFIX_GH_HOST` redirection dismissed at Gate 3 (an actor that can set arbitrary env on Bash calls already equals arbitrary code execution — no new capability). Note: `config.json`'s `behavior.fork_visibility` is not actually read by `clone_repo.sh` (hardcoded `--visibility private`) — ignoring the config is in the *safe* direction today; hygiene note only.
- **Resource exhaustion (CWE-400)**: no ReDoS (regexes structurally linear; SG-4 benchmark 5.3 ms @ 200KB worst case); exactly one `--depth 1` clone of the operator-designated target per run (design); installer work operator-initiated and bounded; no request DTOs (no network listeners in the partition).
- **Prototype pollution**: N/A — bash + Python only, no recursive merge into object prototypes.
- **Integer overflow (CWE-190)**: N/A — no arithmetic on user-controlled values (bash string operations only; Python arbitrary-precision; no allocation-size or index math).
- **Deserialization**: only `json.load` on gh output (`check_repo_access.sh:20`) and the operator-local `collaborators.json` (clone_repo.sh heredoc) — data-only parsers, no object revival; the collaborator subprocess uses argv passing, documented injection-safe (clone_repo.sh:64-67). No pickle/yaml/unserialize sinks.
- **Crypto**: SHA-256 for the idempotency key (appropriate; not an auth boundary per `references/idempotency-key-rule.md`); no MD5/SHA1-for-security, no hardcoded secrets, no security-relevant RNG. TLS is never disabled — no `--insecure`/`-k`/`sslVerify=false`/`verify=False` anywhere in scope (the only pattern matches are *detection* regexes inside `crypto-trust-chain-checkers.py:318-319`), and parse_issues.md:445 explicitly forbids `--config http.sslVerify=false` workarounds, with SKILL.md's git+gh failure policy mandating STOP on TLS errors (fail closed). The clone hardening flags (`-c init.templateDir= --template=`, plus `core.hooksPath=/dev/null` in parse_issues.md:407) disable templates/hooks, not validation.
- **CWE-532 (secrets in logs)**: swept all echo/print sites in scope — repo names, permission booleans, paths, and status JSON only; no token/password/key material is logged or embedded in clone URLs; install.sh's smoke test redirects all output to /dev/null.

## Absent-input analysis (CVB check)

Every security-critical gate in the partition fails CLOSED when its input is absent or malformed:
- #45: any missing marker → `MarkerExtractionError` abort (issue_intake.py:74-77); zero records → `ValueError("No issues...")` (issue_intake.py:150-151).
- #46: missing `REPO_URL`/`TARGET_DIR` → `${1:?}` usage abort (clone_repo.sh:8-9); missing `VULNFIX_SKILL_DIR`/`VULNFIX_GH_HOST` → safe defaults (script dir / github.com).
- #47: missing `REPO_URL` → usage abort (:8); gh api failure → exit 1 (:15-18); unparseable permissions → `push:false` + exit 1 (:20-27). The write-access check itself cannot fail open.
- #48: missing KEY/SLUG → usage abort (:26-27); non-16-hex KEY → exit 1 (:32-35); slug sanitizing to empty → exit 1 (:47-50); missing exclude file → skipped (convenience only, no security gate).
- #51: `HOME`/`USERPROFILE` unset → refuse and exit 1 (install.sh:6-9, uninstall.sh:7-10, install.cmd:7-10, uninstall.cmd:7-10); missing `SKILL.md` source → hard error for the core skill, skip-with-warning for optional ones (install.sh:101-110); venv build failure → exit 1 (install.sh:60-63).
- #52: no signals → `mode=none` + operator prompting with mandated STOP (SKILL.md:86); conflicting signals → exit 2 + AskUserQuestion, "do not advance" (SKILL.md:70-77).
- No `if credential { validate } else { allow }` shapes found. No CVB findings.

## Completeness

All six assigned inputs (#45, #46, #47, #48, #51, #52) carry dispositions in the summary table. Second-order flows were followed through their stores: markers → `intake.json` → `RESULTS_DIR_NAME`/report staging, alias cache, `setup_worktree.sh` KEY; fork args → fork creation → collaborator grants → clone JSON consumed by later phases. One candidate (SG7-LOG-1) recorded; all other reachable sinks in my class group are SAFE with cited guards, and cross-class sinks are flagged for the INJ/NAV groups.
