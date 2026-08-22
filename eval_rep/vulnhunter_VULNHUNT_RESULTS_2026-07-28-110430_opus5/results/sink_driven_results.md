# Sink-Driven Audit Results

**Repo:** `/Users/schenksj/tmp/x/vulnhunter` (branch `main`, commit `8c2e20a`)
**Mode:** READ-ONLY static analysis (Grep/Glob/Read only). No dependencies installed, no project code executed.
**Method:** Start at the dangerous sink, trace backward to who can reach it and under what conditions.
**Audits run:** (1) action-scope, (2) credential-issuing, (3) cryptographic, (4) sensitive-data storage, (5) concurrency/race, (6) rate-limit / attempt-counter / dedup.

IDs below are `SINK-NN` placeholders — **no VULN-NNN assigned** (orchestrator dedupes by file:line and assigns final IDs).

---

## Summary

| ID | Title | Class | Severity | Location |
|---|---|---|---|---|
| SINK-01 | Fork-privatization failure swallowed by `\|\| true`; fix branches + exploit demos pushed to a public fork | CWE-636 (fail-open) / CWE-732 | **High** | `vulnhunter-fix/scripts/clone_repo.sh:55,58,96` |
| SINK-02 | `_path_is_authorized` prefix match defeated by dot-segments — operator token attached to an attacker-chosen repo path | CWE-441 / CWE-863 | **Medium** | `vulnhunter-agent/agent/_url.py:51-77,116-119` |
| SINK-03 | `collaborators.json` grants `admin`; role never validated against an allow-list; default fallback `write` | CWE-269 / CWE-732 | **Medium** | `vulnhunter-fix/collaborators.json:5`; `clone_repo.sh:68-91` |
| SINK-04 | Dedup suppression via unauthenticated `<!-- vulnfix-key: -->` marker (no author/provenance binding, keyless recomputable digest) | CWE-345 / dedup bypass | **Medium** | `vulnhunter-agent/agent/issues_dedup.py:40,99-115` |
| SINK-05 | LLM-controlled `finding_id` used verbatim as a persisted state key | CWE-807 / CWE-915 | **Low** | `harness/local_harness/benchmark/judge.py:130-150` → `benchmark/run.py:286-302` |
| SINK-06 | `Link: rel="next"` URL followed on a credential-bearing client with no host/scheme re-validation | CWE-441 (defense-in-depth) | **Low** | `vulnhunter-agent/agent/_github_verify.py:311,370,380-392,591-599` |
| SINK-07 | TOCTOU between worktree-safety check and `git reset --hard` / `git clean -fdx` | CWE-367 | **Low** | `vulnhunter-fix/scripts/worktree-reset.py:98-120` |
| SINK-08 | Harness `git clone` argv lacks `--` / option rejection (asymmetric with `agent/clone.py`) | CWE-88 | **Low** | `harness/local_harness/clone.py:97,120-124` |
| SINK-09 | Unquoted `$FORK_TARGET` word-splits into `gh repo fork` argv | CWE-88 | **Low** | `vulnhunter-fix/scripts/clone_repo.sh:38-44` |

**Audits that produced no candidates:** cryptographic sink audit (#3) and the concurrency-state portion of #5 — see "Cleared Sinks" below for the affirmative evidence.

---

## SINK-01 — Fork privatization failure is swallowed; workflow continues against a public fork

- **Sink**: `gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true`
- **Class**: CWE-636 (Not Failing Securely / "Failing Open"), secondary CWE-732
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:55` (and `:58` for `--enable-issues`)
- **Gate 0 (intended behavior?)**: NO. The script's own header comment states the contract: *"When forking: creates a private fork and adds collaborators."* Privacy is an asserted security property of the feature, not an optional nicety. A security control that is conditionally skipped is not Gate-0 exempt.
- **Gate 1 (reachable?)**: Reachable. Invoked from `vulnhunter-fix/prompts/implement.md:160` (`bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`) and catalogued in `vulnhunter-fix/SKILL.md:355`. Production path.
- **Gate 2a (attacker-controlled?)**: The *trigger* is not attacker-supplied — it is any `gh repo edit` failure: insufficient token scope (fine-grained token without `administration:write`), org policy forbidding private repos, `gh` version drift on the `--accept-visibility-change-consequences` flag, or a transient 5xx. AP-A (repository-content attacker) does not need to cause it; the state is reached by ordinary misconfiguration and then *observed* by anyone.
- **Gate 2b (sanitization?)**: None. `|| true` unconditionally discards the exit status. There is no post-condition check (no `gh api repos/$FORK_FULL --jq .private` verification) anywhere between line 55 and the clone at line 96. The JSON success envelope at line 99 hardcodes `"visibility": "private"` regardless of whether the edit succeeded — so downstream consumers are affirmatively told the fork is private when it may not be.
- **Gate 3 (new capability?)**: **YES.** `/vulnhunter-fix` pushes, to this fork, branches containing (a) a working exploit demo for each finding and (b) the security test proving the vulnerability — for vulnerabilities that are by construction **not yet fixed upstream**. On a public fork these are world-readable. Baseline for an unauthenticated observer is "can read the public upstream repo"; it does not include "can read a pre-disclosure weaponized exploit for an unpatched vulnerability in that repo." That is a new capability, and it is exactly the outcome the `--visibility private` call exists to prevent.
- **Entry Point**: `bash scripts/clone_repo.sh <github_url> <target_dir> --fork` (invoked by the `/vulnhunter-fix` implement stage).
- **Data Flow**: `clone_repo.sh:44` `gh repo fork` (a fork of a public repo is created **public**) → `:55` privatization attempt, failure discarded by `|| true` → `:68-91` collaborators added (masks the failure: the operator sees "Adding schenksj with admin access..." and assumes success) → `:96` fork cloned → skill pushes exploit-bearing branches → `:99` emits `"visibility": "private"` unconditionally.
- **Root Cause**: A security-critical state transition (public → private) is executed best-effort with its failure explicitly suppressed, and the success envelope asserts the property was achieved without verifying it.
- **Exploitability**: Practical. No attacker action is required to reach the vulnerable state — only a token/org/CLI condition that makes `gh repo edit` fail. Exploitation is then passive observation of a public GitHub repo. Note `--enable-issues` at `:58` has the same `|| true`, but that one is genuinely best-effort and is not a security control.
- **Fix direction**: Drop `|| true` on line 55 (let `set -e` abort), or verify with `gh api "repos/$FORK_FULL" --jq .private` and hard-fail before line 96 if it is not `true`. Also stop hardcoding `"visibility": "private"` at line 99 — report the observed value.

---

## SINK-02 — `_path_is_authorized` prefix match is defeated by dot-segments

- **Sink**: `inject_token()` — interpolates the operator's GitHub token into a clone URL as basic-auth userinfo.
- **Class**: CWE-441 (Unintended Proxy / Confused Deputy), CWE-863 (Incorrect Authorization)
- **Severity**: **Medium**
- **Location**: `vulnhunter-agent/agent/_url.py:51-77` (`_normalize_repo_path` / `_path_is_authorized`), consumed at `:116-119`
- **Gate 0 (intended behavior?)**: NO. `_url.py:99-102` states the guard's explicit purpose: *"Used for attacker-influenceable additional-repo clones so a same-host but attacker-chosen owner never receives the operator's token."* This is a security control, and the finding is that the control does not hold.
- **Gate 1 (reachable?)**: Reachable. `inject_token(..., allowed_path_prefixes=...)` ← `clone.py:98-103` and `clone.py:239-244` ← `verify_resolve.clone_additional_repo:148-155` ← `verify.py:1012-1019` (`_resolve_requested_sources`), wired from `verify.py:907-911`. Production verify-mode path.
- **Gate 2a (attacker-controlled?)**: **YES.** The URL originates in `payload["requested_sources"][].repo_hint` (`verify.py:996-1001`) — the pre-flight cross-repo extractor's output over GitHub issue/comment text. Attacker profile **AP-B** (any user who can comment on an issue in the target repo). `verify_resolve.py:1-12` and `:142-144` both acknowledge this: *"Additional repos come from attacker-influenceable comment hints."*
- **Gate 2b (sanitization?)**: **Two guards, both insufficient in combination.**
  1. `resolve_repo_hint` (`verify_resolve.py:86-100`) checks only the **host** against `allowed_hosts`. `parsed.hostname` for `https://github.com/acme/../evil/repo.git` is `github.com` → allow-listed → passes.
  2. `_path_is_authorized` (`_url.py:63-77`) normalizes only `strip("/")` and a trailing `.git` (`_normalize_repo_path:51-60`). It performs **no dot-segment removal and no `urllib.parse` path normalization** before the prefix comparison. For candidate `acme/../evil/repo` and prefix `acme` (owner-only prefixes are what `authorized_token_path_prefixes` produces — `verify_resolve.py:119` takes `path.strip("/").split("/")[0]`), `candidate.startswith("acme/")` is **True** → authorized.
  Neither guard normalizes the path, and `_sanitize_clone_subdir` (`verify.py:1036-1059`) is a different control — it protects only the local directory name, not the remote path, as the trust-boundary table in `_common.md` notes.
- **Gate 3 (new capability?)**: **YES.** After RFC 3986 §5.2.4 dot-segment removal (performed by libcurl, which backs git's HTTP transport), the request resolves to `https://x-access-token:<TOKEN>@github.com/evil/repo.git`. The operator's `scan` token is used to authenticate a clone of a repo path the attacker named. Concretely: an attacker points a hint at `<authorized-owner>/../<victim-org>/<private-repo>` and the tool clones a private repo the operator's token can read, deposits it in `state.additional_repos` (`verify.py:1032`), and feeds it into the verify LLM context (`verify_runner.py:148-150`). Baseline for AP-B is "can post an issue comment"; it does not include "can cause the operator to fetch and ingest an arbitrary private repo under the operator's identity."
- **Entry Point**: `--mode=verify`; GitHub issue/comment body → `requested_sources[].repo_hint`.
- **Data Flow**: issue comment (AP-B) → `verify_refs` extractor → `verify.py:998` `hint` → `verify_resolve.resolve_repo_hint:89-93` (host-only check, passes) → `verify.py:1012` `clone_additional_repo` → `verify_resolve.py:148-155` `shallow_clone` → `clone.py:98-103` `inject_token` → `_url.py:116-119` `_path_is_authorized` (prefix check, bypassed) → `_url.py:123-126` token interpolated → `clone.py:119` `git clone -- <authed_url>`.
- **Root Cause**: The path allow-list compares raw, un-normalized URL path text with `str.startswith`, while the consumer (git/libcurl) normalizes dot-segments before dispatch. Check and use disagree on what the path means.
- **Exploitability**: Requires the operator to run `--mode=verify` and `verify.repo_aliases` / `verify.token_path_prefixes` to be non-empty (an empty tuple denies all attachment — `_url.py:99-101`). Encoded forms (`%2e%2e`) also survive `_normalize_repo_path` unchanged. Note the host allow-list still holds, so this does not exfiltrate the token to an off-host attacker server; the impact is confused-deputy read access, not raw credential theft.
- **Fix direction**: Normalize with `posixpath.normpath` (or reject any path containing a `.`/`..` segment or a `%` escape) inside `_normalize_repo_path` before comparison, and compare segment lists rather than string prefixes.

---

## SINK-03 — `admin` collaborator grant; role never validated against an allow-list

- **Sink**: `gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission={role}`
- **Class**: CWE-269 (Improper Privilege Management), CWE-732
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/collaborators.json:5` (`"role": "admin"`); sink at `vulnhunter-fix/scripts/clone_repo.sh:80-88`; default at `:78`
- **Gate 0 (intended behavior?)**: Partially. Granting *some* access is intended. Granting **`admin`** is not required by the feature and is what this finding targets.
- **Gate 1 (reachable?)**: Reachable — same call chain as SINK-01 (`prompts/implement.md:160`, `--fork` mode).
- **Gate 2a (attacker-controlled?)**: NO for `collaborators.json` (operator-controlled config, AP-C). This finding is reported on over-permissioning grounds, not attacker-control — per the audit brief's action-scope criteria (b) and (c).
- **Gate 2b (sanitization?)**: `role` is read from JSON at `:78` with `c.get("role", "write")` and interpolated directly into `-f permission={role}` with **no allow-list check** against GitHub's valid set (`pull`/`triage`/`push`/`maintain`/`admin`). Values are passed via argv to a single-quoted heredoc (`:68`), so there is no shell-injection path — the concern is scope, not injection.
- **(b) Parallel restricted branch?**: **No.** There is exactly one code path; every entry in `collaborators.json` gets whatever role it declares. There is no read-only or push-only branch to contrast against, which is itself the finding — the script has no notion of least privilege.
- **(c) Destructive operations beyond the feature's need?**: **Yes.** The `/vulnhunter-fix` workflow needs to push branches and open PRs on the fork — that is `push`. `admin` additionally grants: **delete the repository**, **change visibility** (i.e. re-publish the private fork containing unpatched exploit demos — compounding SINK-01), **manage collaborators** (add arbitrary third parties), **manage webhooks and deploy keys** (persistent exfiltration of all future pushes), and **bypass branch protection**. None of these are exercised by the fix workflow.
- **Gate 3 (new capability?)**: Yes, for the grantee. Any principal listed in `collaborators.json` — or anyone who later compromises that account — obtains repository-destroying and re-publishing capability over every fork the tool has ever created, versus the `push` capability the workflow actually consumes. Note `collaborators.json` ships **in the repository** with a real username (`schenksj`), so this grant applies to every downstream installation that does not edit the file.
- **Entry Point**: `clone_repo.sh ... --fork`
- **Data Flow**: `vulnhunter-fix/collaborators.json:3-6` → `clone_repo.sh:61` `COLLAB_FILE` → `:74-78` parsed → `:80-88` `gh api ... -f permission=admin`.
- **Root Cause**: The default collaborator role is the maximum GitHub role rather than the minimum sufficient one, and the value is unvalidated.
- **Exploitability**: Not remotely exploitable on its own — this is a standing over-grant. Severity is driven by blast radius, not by an external trigger.
- **Fix direction**: Change `collaborators.json` to `"role": "push"`; validate `role` against `{"pull","triage","push","maintain","admin"}` and reject anything else; ship `collaborators.json` as an empty template rather than with a hardcoded username.

---

## SINK-04 — Finding suppression via an unauthenticated `vulnfix-key` marker

- **Sink**: `_key_pass()` — decides which findings are silently **not** reported as GitHub issues.
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / dedup bypass
- **Severity**: **Medium**
- **Location**: `vulnhunter-agent/agent/issues_dedup.py:40` (`_KEY_RE`), `:99-115` (`_extract_keys`, `_key_pass`), `:356-359`
- **Gate 0 (intended behavior?)**: Deduplication is intended. Treating a marker written by an **arbitrary third party** as authoritative proof of duplication is not — this is a security check (suppression control) with no authenticity binding.
- **Gate 1 (reachable?)**: Reachable. `dedup()` is the gate for the issues stage; a finding with non-empty `matched_issues` is skipped at post time (`issues_dedup.py:348-351`).
- **Gate 2a (attacker-controlled?)**: **Partly — this is the honest constraint.** `_key_pass` iterates `open_issues`, which `issues_fetch.py:60-119` fetches with `labels=<dedup_label>` (default `"vulnhunter"`, `config.py:666-668`). Applying a label to a GitHub issue requires triage/write permission, so a bare AP-B commenter **cannot** get their issue into the dedup pool on a public repo. Attacker-control therefore requires a triage-or-above collaborator, a compromised bot, or a repo where the label is auto-applied. Reported as a CANDIDATE with this caveat rather than eliminated, because the control has **zero** provenance checking of its own and the label filter is an incidental side effect of the fetch query, not a deliberate authenticity control.
- **Gate 2b (sanitization?)**: **None whatsoever.** `_key_pass` does not check `issue.user.login` against the posting bot, does not check for a signature/HMAC, and does not check that the issue was created by this toolchain. `_KEY_RE` at `:40` is `[0-9a-f]+` — **unbounded length**, whereas the parallel readers `verify_extract.py:78` and `issue_intake.py:35` both bound it to `{16}`. That inconsistency means dedup accepts marker forms its siblings reject.
- **Key strength**: `_compute_vulnfix_key` (`issues_extract.py:115-121`) is an **unkeyed** `sha256(f"{location}|{cwe}|{root_cause}")[:16]` — 64 bits, no salt, no secret. Anyone who has seen one posted issue can read the key verbatim off the public issue body and replay it. `root_cause` is LLM prose and hard to predict blind, which is the main practical brake on a pre-emptive (never-before-posted finding) attack; replay of an already-published key is trivial.
- **Gate 3 (new capability?)**: **YES.** An actor who can land one labeled issue carrying a chosen key causes the corresponding real finding to be silently dropped — no issue filed, and `DedupDecision.via == "key"` records it as a legitimate duplicate. This is suppression of security reporting, adjacent to the "audit trail manipulation" tier. It is not obtainable via the baseline "can comment on an issue."
- **Entry Point**: `--issues` stage; GitHub issue bodies on the target repo.
- **Data Flow**: attacker-authored issue body → `issues_fetch.py:106-113` `_coerce` → `OpenIssue.body` → `issues_dedup.py:100` `_KEY_RE.findall` → `:109-110` `by_key` → `:113-114` match → `:358` `matches[fid]` → finding skipped at post time.
- **Root Cause**: The idempotency marker is a public, recomputable, unauthenticated value that is trusted as a suppression decision regardless of who wrote it.
- **Exploitability**: Moderate, gated on label-application permission. Independent of that gate, the missing author check is a real defect: the dedup pool includes any labeled issue, including ones a triage-level user creates specifically to suppress.
- **Fix direction**: Restrict `by_key` construction to issues authored by the configured bot identity (`issue.user.login`), and/or bind the marker with an HMAC over `location|cwe|root_cause` using an operator secret. Tighten `_KEY_RE` to `[0-9a-f]{16}` to match `verify_extract.py:78`.

---

## SINK-05 — LLM-controlled `finding_id` written verbatim as a persisted state key

- **Class**: CWE-807 (Reliance on Untrusted Inputs in a Security Decision) / CWE-915
- **Severity**: **Low**
- **Location**: `harness/local_harness/benchmark/judge.py:130-150` (`_parse_judge_output`) → `harness/local_harness/benchmark/run.py:286-302`
- **Gate 0**: NO — the harness intends to key judgments by *its own* ground-truth finding IDs, not by whatever the model echoes back.
- **Gate 1 (reachable?)**: Reachable — `phase_judge` is phase 3 of `benchmark/run.py`.
- **Gate 2a (attacker-controlled?)**: YES, second-order (AP-A via M). Scanned repo content → scanner README → `read_results_report` (`judge.py:139-145`) → judge prompt → judge JSON output.
- **Gate 2b (sanitization?)**: None. `_parse_judge_output` returns the parsed list unfiltered. `run.py:287` takes `fid = judgment["finding_id"]` and `:289` does `state["judgments"][fid] = {...}` with **no membership check** against `findings_to_judge`. Line 288's `next(..., {})` degrades silently to an empty dict — it detects the mismatch and then ignores it.
- **Gate 3 (new capability?)**: The model, steered by attacker repo content, can overwrite the judgment of an unrelated benchmark finding (marking a genuine miss as `detected: true`) or inject unbounded keys into `state.json`. Impact is confined to benchmark/eval integrity — no credential or production security decision rides on this — hence Low.
- **Data Flow**: repo content → `README.md` → `judge.py:144` → LLM → `judge.py:141` `json.loads` → `run.py:287` `fid` → `run.py:289` `state["judgments"][fid]` → `save_state` → `atomic_write_json`.
- **Root Cause**: Model output is used as a trusted map key without validating it against the caller-supplied ID set.
- **Fix direction**: At `run.py:287`, skip any `fid` not present in `{f["finding_id"] for f in findings_to_judge}`.

---

## SINK-06 — `Link: rel="next"` URL followed on a credential-bearing client with no host re-validation

- **Class**: CWE-441 — reported as defense-in-depth
- **Severity**: **Low**
- **Location**: `vulnhunter-agent/agent/_github_verify.py:380-392` (`_next_link`), consumed at `:311` (comments) and `:370` (events); client built at `:591-599` (`make_client`)
- **Gate 0**: Pagination is intended; unconstrained host is not.
- **Gate 1 (reachable?)**: Reachable — both `list_comments` and `list_events` are on the verify path.
- **Gate 2a (attacker-controlled?)**: **NO under the stated threat model — this is why it stays Low.** The `Link` response header is emitted by the GitHub API host (`config.github.host`, operator config). AP-B controls issue *bodies*, not response *headers*. Reported per the audit brief's explicit instruction ("if a credential can be attached to a non-allow-listed host, that is a CANDIDATE") rather than on a demonstrated attacker path.
- **Gate 2b (sanitization?)**: None. `_next_link` extracts whatever sits between `<` and `>` and returns it; the loop assigns `url = next_url` and re-issues via `_request_with_retry`. No scheme check, no host check, no comparison against `api_base(host)`. The token is a **client-level header** (`make_client:598` → `headers=_headers(token)`), so httpx attaches it to any absolute URL passed to that client — unlike `BrokerTokenAuth`, there is no per-request re-derivation that could branch on destination.
- **Mitigating factors verified in code**: httpx's `follow_redirects` defaults to `False` and is not overridden at `_github_verify.py:595-599`, so a 3xx cannot redirect the credential. Both loops are bounded (`max_pages`, `max_total_bytes`).
- **Gate 3 (new capability?)**: Not affirmatively demonstrated — a compromised or malicious `github.host` already holds the token by definition. Recorded as a hardening gap, not a proven exploit.
- **Fix direction**: In `_next_link`, parse the URL and return `None` unless `scheme == "https"` and `hostname` equals the host of `api_base(host)`.

---

## SINK-07 — TOCTOU between worktree-safety check and the destructive git operations

- **Class**: CWE-367 (Time-of-check Time-of-use)
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/worktree-reset.py:98` (check) vs `:107` / `:117` (use)
- **Gate 0**: NO — `_unsafe_worktree_reason` is explicitly a safety check (docstring at `:60-68` cites review S11).
- **Gate 1 (reachable?)**: Reachable — the repair-loop retry path (REQ-GAT-009/010).
- **Gate 2a (attacker-controlled?)**: Weakly. The worktree is the operator's own `.vulnhunter-fix/worktrees/<hash>` tree. Untrusted repo content is checked out *into* it, but git will not write a `.git` entry from tracked content, so an AP-A path to winning the race is not established. Requires local filesystem write access adjacent to the worktree.
- **Gate 2b (sanitization?)**: The check itself is sound in content — it verifies toplevel identity (`:72`) and linked-vs-main worktree (`:83`). The defect is structural: the check runs as three separate `git rev-parse` **subprocesses** against a path string (`:69,75,76`), and the destructive `git reset --hard` (`:107`) and `git clean -fdx` (`:117`) are issued later against the **same path string**, re-resolved from scratch. Nothing pins the inode/fd across the window. A symlink or directory swap between `:98` and `:107` redirects `git -C` — and `git -C` walks *up* to the enclosing `.git`, which is precisely the failure mode the check exists to prevent.
- **Gate 3 (new capability?)**: Destruction of committed and uncommitted work in the primary checkout (`clean -fdx` removes ignored files too). Bounded by the local-write prerequisite.
- **Fix direction**: Re-assert `_unsafe_worktree_reason` immediately before `:107`, or resolve the worktree to a realpath once and operate on that, or open a directory fd and verify `st_dev`/`st_ino` stability across the window.

---

## SINK-08 — Harness `git clone` argv lacks `--` and option rejection

- **Class**: CWE-88 (Argument Injection)
- **Severity**: **Low**
- **Location**: `harness/local_harness/clone.py:97` (`["git","clone",repo_url,target_dir]`), `:120-124` (`["git","clone","--depth","1",url,target_dir]`), also `:70` (`git remote add origin repo_url`)
- **Gate 0**: NO.
- **Gate 1 (reachable?)**: Reachable — `benchmark/run.py:124` and the batch clone path.
- **Gate 2a (attacker-controlled?)**: AP-C only. `repo_url` derives from `parse_source_url` over `benchmark/ground_truth/*.json` or `batch/REPO_LIST.txt` — operator-authored files. Same privilege as running the binary, so no privilege boundary is crossed today. Reported for the **asymmetry**, which is the real signal: `vulnhunter-agent/agent/clone.py` treats this as a live threat and defends it twice (`_reject_option_like` at `:31-41`, `--` separator at `:119` and `:256`), while the harness sibling does neither. A future change that sources `REPO_LIST.txt` from anywhere less trusted converts this directly into RCE via `--upload-pack=<cmd>`.
- **Gate 2b (sanitization?)**: None — no leading-dash rejection, no `--` end-of-options separator, on any of the three call sites.
- **Gate 3 (new capability?)**: Not over the AP-C baseline today. Recorded as a hardening gap.
- **Fix direction**: Mirror `agent/clone.py` — add `_reject_option_like` and a `--` separator before the URL.

---

## SINK-09 — Unquoted `$FORK_TARGET` word-splits into the `gh repo fork` argv

- **Class**: CWE-88
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:38-44`
- **Gate 1 (reachable?)**: Reachable (`--fork --fork-org <ORG>`).
- **Gate 2a (attacker-controlled?)**: AP-C — `FORK_ORG` comes from the `--fork-org` CLI argument (`:21`).
- **Gate 2b (sanitization?)**: None. `FORK_TARGET="--org $FORK_ORG"` (`:40`) is expanded **unquoted** at `:44`, so an `ORG` containing whitespace word-splits into additional `gh` flags. Note that every *other* expansion on that line is correctly quoted, so this is an isolated slip rather than a pattern.
- **Gate 3 (new capability?)**: None over the AP-C baseline — the caller already controls the full argv.
- **Fix direction**: Use an array — `FORK_TARGET=(--org "$FORK_ORG")` and expand as `"${FORK_TARGET[@]}"`.

---

## Cleared Sinks — affirmative evidence

### Audit 3 — Cryptographic sinks: NO CANDIDATES

Per the brief, the attacker-control gate was **not** applied to eliminate crypto findings. Every crypto call site in production code was enumerated and each cleared on its own merits.

| Call site | Algorithm | Context | Verdict |
|---|---|---|---|
| `issues_extract.py:121` | `sha256(...)[:16]` | idempotency key | Algorithm sound. 64-bit truncation is a real weakening but the exposure it creates is reported under SINK-04, not as a separate CWE-327. |
| `verify.py:1061` | `sha256(...)[:12]` | directory-name disambiguator | Non-security context. |
| `parse_results.py:43`, `issue_intake.py:193`, `delivery.py:342` | `sha256(...)[:16]` | same idempotency key, cross-tool | Consistent with the above. |
| `graph/build.py:73-82` | `sha256` full-length | cache `content_hash` | Sound. |
| `audit.py:80` | `secrets.token_bytes(10)` | 80-bit ULID randomness | Correct — CSPRNG, not `random`. |
| `issues_dedup.py:147` | `secrets.token_hex(8)` | prompt-injection envelope nonce | Correct — this is exactly the key-adjacent binding value the brief warns is often generated with a non-cryptographic PRNG. It is not. |

- **No MD5, no SHA-1, no DES/RC4, no ECB** anywhere in production code. `grep` for `md5`/`sha1` returns zero production hits.
- **No `random` module import** in any production file. The (d) key-adjacent-entropy check is clean: both security-relevant random values use `secrets`.
- **No JWT signing or verification** anywhere in the codebase.
- **TLS-verification resolution paths — all checked for fail-open:**
  - `auth.py:53-58` `resolve_verify` returns `tls.ssl_cert_path` when set, else **`True`**. There is no `False` branch, no `verify=False`, and no boolean config key that could produce one. **Fails closed.** All eight consumers were enumerated and each passes the result straight to httpx: `auth.py:103`, `issues.py:629,883`, `issues_fetch.py:78`, `repo_properties.py:134`, `__main__.py:558`, `verify.py:196`, `publish.py:82`.
  - `_github_verify.py:595` `make_client(verify_ssl=True)` — safe default.
  - `build_settings.py:136` sets `NODE_TLS_REJECT_UNAUTHORIZED: ""`. **This is a hardening measure, not a fail-open.** Node disables verification only on the exact string `"0"`; setting the empty string clears an inherited `NODE_TLS_REJECT_UNAUTHORIZED=0` from the parent environment. Verified against the surrounding block, which blanks `http_proxy`/`https_proxy`/`HTTP_PROXY`/`HTTPS_PROXY` for the same reason.
- **Key storage (c)**: no private key or token is written to disk by the agent except transiently inside git's own `.git/config` — see the storage audit below.

### Audit 4 — Sensitive-data storage: NO CANDIDATES

- `_url.py:28-48` `redact()` runs **four** passes (URL basic-auth, `Authorization: Bearer|token`, `?access_token=`/`&token=`, and raw `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`/`sk-ant-` prefixes). `audit.py:356-369` `_clean` applies it **recursively to every string value** in every audit record before serialization, so the JSONL streams are covered by construction rather than per-call-site discipline.
- Audit-file permissions **verified as claimed**: `audit.py:327-347` `_open_append` uses `os.open(..., O_CREAT, 0o600)` plus a follow-up `os.chmod(path, 0o600)` (which also tightens a pre-existing file), and tightens the parent directory to `0o700`. Umask-independent. Correct.
- Other artifacts do **not** set explicit modes (`manifest.py:104`, `graph/build.py:101`, `config.py:47-67` `atomic_write_json` via `tempfile.mkstemp`) — but none of these carry credentials. `mkstemp` creates at `0600` anyway. No candidate.
- Token-into-URL logging was traced at every site and each redacts: `clone.py:90,128,135,246,269,286`; `publish.py:178-184` `_run` redacts both stderr **and every argv element**; `issues_remote_report.py:72-77` `_run` does the same. The one place a token lands on disk in cleartext — git's `.git/config` after `git remote add origin <authed_url>` — is explicitly scrubbed at `clone.py:145-164` with a logged warning if the scrub fails.
- `publish.py:253-257` writes an authed URL into `dest_clone/.git/config` without a scrub, but `dest_clone` lives under `tempfile.mkdtemp` (mode `0700`) and is `rmtree`'d at `publish.py:391`. Not reported.
- `os.environ.copy()` → subprocess (`clone.py:95,237`; `publish.py:259`; `issues_remote_report.py:67`; `preflight.py:152`) passes the parent environment, including `ANTHROPIC_API_KEY`, to `git`. The child is a fixed, trusted binary resolved via `shutil.which` at module load; git does not export its environment onward. Not a candidate.
- `preflight.py:253-296` `check_backend_isolation` prints only env-var **names**, never values.
- `__main__.py:652-663` `_token_fingerprint` emits `token[:4]...token[-4:] (len=N)` into a preflight error. For GitHub tokens the first 4 chars are a fixed type prefix and the trailing chars fall in the CRC32 checksum region, so the disclosed entropy is negligible; the function is documented as deliberate operator-diagnostic behavior and fires only on an auth failure. **Informational, not a candidate.**

### Audit 5 — Concurrency / async dispatch: NO CANDIDATES (state-integrity portion)

Every async dispatch in production code was enumerated and each cleared:

| Dispatch | State modified | Verdict |
|---|---|---|
| `scan.py:339-354` `ThreadPoolExecutor(max_workers)` | Worker threads `rmtree` only inside their **own** `folder_path` (`clean_prior_results:96-114`, called per-target at `scan_folder_with_retry:300`). Targets have distinct `clone_dir`s. | No shared mutable state across workers. Safe. |
| `scan.py:344-354` result collection | `results` / `completed_keys` mutated **only on the main thread** inside the `as_completed` loop. | Safe. |
| `benchmark/run.py:199-220` `save_state` | Called from the main thread after `scan_targets` has fully returned; `atomic_write_json` (`config.py:47-67`) does `mkstemp` + `os.replace` in the same directory — atomic on POSIX. | Safe. |
| `analyze_misses.py:429-432` `ThreadPoolExecutor(3)` | `_analyze_one` returns a fresh dict; `analyses.append` runs on the main thread. `write_analysis_json` runs after the `with` block exits (i.e. after `shutdown`). | Safe. |
| `scan.py:206-224` `subprocess.Popen` | `proc.wait()` at `:257` precedes every dependent read (`has_valid_results:262`, `extract_cost_from_log:269`, `find_results_dir:279`). | No unwaited-Popen dependency. Safe. |
| `graph/build.py:36-51` `GRAPHIFY_PARALLEL` | Only selects whether `graphify.extract()` may spawn a `ProcessPoolExecutor`; the cache write at `:101` is sequential and post-extraction. | Safe. |
| `batch/utils.py:69-73` `rmtree(dst)` then `copytree` | Single-threaded loop in the collect stage; not concurrent with the scan phase. | Safe. |

The only race-class defect found is the TOCTOU at SINK-07, which is a check/use ordering problem rather than an async-dispatch problem.

### Audit 6 — Rate-limit / attempt-counter: no candidates beyond SINK-04 and SINK-05

- `scan.py:283-317` `scan_folder_with_retry` — `attempt` is a local loop variable over `range(SCAN_MAX_RETRIES + 1)`; no external identifier can reset it. The retry predicate `is_rate_limit_failure` (`:117-135`) reads the trailing `result` event of the scan log, which is written by the Claude CLI, not by scanned repo content. Not rotatable.
- `_transient.py:80-104` `classify` is typed-first: a known integer status short-circuits and suppresses the text scan, so a repo string containing `"429"` cannot upgrade a permanent 400 into a retry. The text fallback applies only when the SDK omits the typed field, and the regex uses `\b`-anchored numeric arms specifically to avoid matching inside `"5000 tokens"`. Correctly hardened.
- `worktree-reset.py:122-136` `retry_log.jsonl` is an append-only record, not a gate — nothing reads it to decide whether to retry.
- `token_client.py:96-102` retry-once on `FileNotFoundError`/`JSONDecodeError` is a fixed single retry with a 50 ms sleep; no counter to rotate.
- `issues_fetch.py:130-165` `_get_with_retry` — fixed `range(2)`, server-status driven only.
- Dedup/idempotency keys: `vulnfix_key` is the only attacker-relevant one → **SINK-04**. `finding_id` as a state key → **SINK-05**.

---

## Coverage notes and limitations

- Scope honored the `_common.md` ignore list: `**/test/**`, `**/tests/**`, `test_*.py`, `*_test.py`, `**/vendor/**`, `**/node_modules/**`, `**/generated/**`, all `*.md`/`*.txt`/`*.rst`, `eval_rep/`, and `vulnhunter_VULNHUNT_RESULTS_*`. The stale worktree copies under `.vulnhunter-fix/worktrees/*` and the vendored venv under `.vulnhunter-fix/testenv/` were excluded as duplicates/vendored.
- Python and shell scripts under `vulnhunter-fix/scripts/` were treated as production code per `_common.md:13`.
- **Not verified by execution** (READ-ONLY constraint): the libcurl dot-segment normalization behavior underpinning SINK-02's final resolution step is asserted from RFC 3986 §5.2.4 and libcurl's documented conformance, not from a run. Note the finding does **not** depend on it — the authorization control is bypassed at `_url.py:75` either way, and the token is attached before any normalization occurs; normalization only determines *which* unauthorized path is ultimately fetched.
- SINK-02 and SINK-06 both touch modules flagged as shared/application-specific in `_common.md`; the orchestrator should expect possible overlap with the NAV/INJ partitions at `_url.py:80-126` and `_github_verify.py:311,370`.
