# Phase 2b — Adversarial Verification

Target: `/Users/schenksj/tmp/x/vulnhunter` (read-only). All 14 result files in
`results/` read in full; merged list from `phase2_aggregation.md`. Verification
performed against source with fresh Reads/Greps; two empirical git-behavior
tests run locally (no exploit code, target untouched) to close the VULN-012
conflict.

## Candidate Manifest (17 candidates — verification target: 17 rows)

| # | SG-N class | VULN-ID | CWE | Endpoint/entry |
|---|---|---|---|---|
| 1 | SG-1 NAV-001 (+LOG C-3) | VULN-001 | CWE-441/345/22 | `--mode=scan` clone reuse / `_derive_repo_name` |
| 2 | SG-1 NAV-002 | VULN-002 | CWE-290/345 | issues dedup key-pass |
| 3 | SG-1 LOG-cand-1 | VULN-003 | CWE-400 | `_check_no_prior_results` |
| 4 | SG-1 NAV-003 | VULN-004 | CWE-290/915-adj | repo-properties → findings record |
| 5 | SG-1 INJ-cand-001 | VULN-005 | CWE-79 | issue-body `VULN_ID` interpolation |
| 6 | SG-1 LOG-cand-2 | VULN-006 | CWE-400 | unbounded README read → extractor |
| 7 | SG-2 NAV-001 | VULN-007 | CWE-345-adj | `by_finding` verdict routing collapse |
| 8 | SG-2 INJ-cand-1 | VULN-008 | CWE-441/22 | `_path_is_authorized` dot-segment bypass |
| 9 | SG-2 LOG-001 | VULN-009 | CWE-441 | ambient git credentials on steered clone |
| 10 | SG-2 LOG-003 | VULN-010 | CWE-400 | verify fetch bounds under D-0 |
| 11 | SG-2 INJ-cand-2 | VULN-011 | CWE-59/22 | `copytree` symlink arbitrary file read |
| 12 | SG-2 LOG-002 | VULN-012 | CWE-532 | uncaptured git stderr (CONTESTED) |
| 13 | SG-3 INJ-cand-001 | VULN-013 | CWE-22 | `vuln_id` → triage-sidecar path |
| 14 | SG-3 INJ-cand-002 | VULN-014 | CWE-22 | PR-body citation path join |
| 15 | sink-driven 4a | VULN-015 | CWE-312 | clone scrub-failure token persistence |
| 16 | sink-driven 4b | VULN-016 | CWE-312 | publish temp-clone token persistence |
| 17 | sink-driven 4c | VULN-017 | CWE-312 | report-download clone token persistence |

Plus one orchestrator-dispositioned cross-class item requiring adjudication:
**X-1** — CWE-117, input #15 (GitHub API response fields → log output),
dispositioned SAFE at Gate 3 by the orchestrator. Challenged below; CONFIRMED SAFE.

**Consensus-skip:** none. Every candidate is a CANDIDATE disposition (full
verification required per rule); VULN-012 was a split decision (SG-1 LOG
disproved / SG-2 LOG recorded Low) and received full source-level + empirical
adjudication. No Gate-1 consensus eliminations existed to skip.

**D-0 re-verified:** `ast.parse(config.py)` → `SyntaxError: invalid syntax` at
line 783 (`max_comment_pages=int(` inside the unclosed `token_path_prefixes=tuple(`
opened at line 775). `__main__.py:61` (`from .config import ...`) makes the whole
agent package unimportable. D-0 remains a defect (code quality), not a VULN —
no attacker input, no attacker capability.

## Verification Table

| Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| VULN-001 | Yes | Yes — `shallow_clone` reuse at clone.py:83-86, called from __main__.py:902 with persistent `clone_base` (args.clone_dir / config.scan.clone_base_dir) and `re_clone=args.re_clone` | None — reuse branch has no `git remote get-url origin` comparison; `_derive_repo_name` (clone.py:44-53) permits `.`/`..` (char class `[A-Za-z0-9._-]`) and basename twins; `_check_no_prior_results` (runner.py:411-431) is operator-removable by design | Yes — Medium (3-operator-step chain + name twin; publish at publish.py:327-343 and issues POST via __main__.py:1052-1053 use victim identity with operator token) | clone.py:81-88 verified; all 4 `shallow_clone` callers use same reuse path | **CONFIRMED** (Medium) |
| VULN-002 | Yes | Yes — `dedup` at issues.py:920; skip at issues.py:943-958 (`continue`) | None — `_key_pass` (issues_dedup.py:99-115) matches any pool body marker; `_coerce` (issues_fetch.py:170-183) records no author; `_KEY_RE` key algorithm public (issues_extract.py:115-121) | Yes — Medium (persistent quiet suppression vs noisy close/delete; requires triage perm for dedup label — matches threat-model repo-collaborator attacker) | issues_dedup.py:356-359 (key pass consumed), issues.py:928-958 (suppression consumed), issues_fetch.py:55-129 (pool build) — all verified | **CONFIRMED** (Medium) |
| VULN-003 | Yes | Yes — `_check_no_prior_results` (runner.py:411-431) from `run_vulnhunt`, every scan | None — substring match on `_VULNHUNT_RESULTS_` in `clone_dir.iterdir()`, unconditional `PriorResultsError` (runner.py:421-431) | Yes — Low (fail-loud; bounded to attacker's own repo; deterministic) | runner.py:411-431 + caller path __main__.py:910 verified | **CONFIRMED** (Low) |
| VULN-004 | Yes | Yes — when `[repo_properties].github_property_map` configured; `fetch_from_github` ← __main__.py:751; merge at audit.py:792-794 | None — `_coerce_from_payload` (repo_properties.py:195-220) no value filtering; audit.py:792-794 `record[key] = value` no namespace/collision guard; overwrites core keys set at audit.py:763-791 | Adjusted **Medium → Low** — attacker controls only values; field names are operator's map; collision requires operator opt-in mapping to a core field name; impact bounded to findings-stream metadata spoofing, no sink beyond JSONL record | repo_properties.py:195-220, audit.py:745-795, __main__.py:1037-1048 consumer verified | **CONFIRMED** (Low, downgraded) |
| VULN-005 | Yes | Yes — `render_body` at issues.py:961; issues stage default-on | Sibling fields escaped (`_sanitize_for_issue_body`, issues_render.py:104-118, applied at :136-152) but `VULN_ID` at issues_render.py:159 is in the NOT-sanitized group; `f.id` taken verbatim at issues_extract.py:151; template footer `<!-- vulnhunt-finding-id: {VULN_ID} -->` (templates/issue_body.md) breakable via `-->`. GitHub-side rendering sanitization not counted per rules | Yes — Medium (two cooperative LLM hops; content injection under operator token identity + dedup-marker forgery channel via `_KEY_RE` over body) | issues_extract.py:149-179, issues_render.py:121-170, template, issues.py:327-337 POST — all verified | **CONFIRMED** (Medium) |
| VULN-006 | Yes | Yes — `extract_findings` ← __main__.py:1022 / issues.py:886 | None — `readme.read_text()` at issues_extract.py:198 with no byte/token cap; prompt at :200-206 interpolates full content. Sibling dedup caps bodies at 4,000 chars (issues_dedup.py:54) — asymmetry real in code | Yes — Low (requires steering scan LLM to inflate README; loud failure exit 4; outcome overlaps VULN-003 but distinct mechanism/input — anti-merge rule: kept separate) | issues_extract.py:195-230 verified | **CONFIRMED** (Low) |
| VULN-007 | Yes | Yes — verify.py:1104 (`by_finding = {r.markers.finding_id: r for r in records}`) on every verify run | None — `_enforce_homogeneity` (verify.py:622-640) keys on (owner,repo,results_dir) not finding_id; `_verify_entry_count` (verify.py:1069-1084) set-compares so `[VULN-001, VULN-001]` passes; finding_id shape-constrained only (`_RE_FINDING_ID`, verify_extract.py:80-82), value attacker-chosen | Adjusted **Medium → Low** — requires operator to batch attacker's closed marker-bearing issue AND attacker record to sort after target in CLI order (dict last-wins; attacker cannot control order); impact bounded to one finding's verdict misdelivery / tracker desync | verify.py:1104, 1069-1084, 622-640; verify_post.py:150,190-192 post path verified | **CONFIRMED** (Low, downgraded) |
| VULN-008 | Yes | Yes — verify.py:901-913 → verify.py:1012 → verify_resolve.py:148 → clone.py:98-103 | Sole guard `_path_is_authorized` (_url.py:63-77) operates on un-normalized path: `_normalize_repo_path` (_url.py:51-60) strips slashes/`.git` only — no dot-segment resolution, no %-decoding. Re-verified by reading: `candidate.startswith(prefix + "/")` at _url.py:75 authorizes `acme/../evil-org/repo`; curl/git canonicalize `..` before the HTTP request, GitHub frontends decode `%2e%2e` before routing — server path exits the authorized prefix with operator token attached | Yes — High (single comment; private-content disclosure cross-boundary with verdict-comment read-out; precondition = documented repo_aliases feature configured) | _url.py:51-126, verify_resolve.py:89-122, verify.py:895-913, clone.py:98-103 — full chain verified | **CONFIRMED** (High) |
| VULN-009 | Yes | Yes — same hint chain as VULN-008; sink clone.py:118-123 | Token guard scopes only injected HTTP token; clone.py:95-96 `env = os.environ.copy()` deliberately retains SSH_AUTH_SOCK/GIT_ASKPASS/credential.helper (comment clone.py:92-94); scp-form `git@host:org/repo` skips `inject_token` entirely (scheme check _url.py:108) → ambient identity authenticates attacker-steered clone with zero path scoping | Yes — High (distinct root cause from VULN-008: ambient env inheritance vs path-prefix bypass — anti-merge rule, both kept; environmental precondition is the tool's own documented assumption) | clone.py:90-123, verify.py:997-1019, verify_resolve.py:63-159 verified; `_hint_host` userinfo/case/scp edge cases fail closed as claimed | **CONFIRMED** (High) |
| VULN-010 | Yes | **No** — under D-0 the package is unimportable (config.py:775-783, ast.parse-verified), so no process state reaches `_github_verify.py` fetch loops with caps absent; when D-0 is repaired, `_resolve(..., default=20)` / `default=5_000_000` (config.py:783-800) restore caps and verify.py:519-525/581-590 pass them; module-level fallback defaults also exist (_github_verify.py:38-42, signatures at :268-275/:333-339/:439-446) | N/A | N/A | All 3 sink functions checked (list_comments, list_events, list_user_content_edits) + both caller sites in verify.py | **FALSE POSITIVE** — purely D-0 derivative; no reachable unbounded state exists independent of the import failure. Tracked with defect D-0 (code quality) |
| VULN-011 | Yes | Yes — `stage_report` (verify.py:323-328) → verify_resolve.py:252 `shutil.copytree(downloaded.path, target)` default `symlinks=False`; symlinks materialized by git checkout (issues_remote_report.py:217-236); `(match / "README.md").is_file()` check at issues_remote_report.py:266 itself follows symlinks | None — no symlink screening between rglob match (:245-249) and copytree; results_dir_name regex constrains only the directory name (verify_extract.py:88-95) | Yes — High (arbitrary local file read on operator host — broker tokens, SSH keys, /etc/passwd — with exfil channel via public verdict comment verify_post.py:150; precondition: write access to publish dest, which threat model grants the attacker) | verify_resolve.py:236-255, issues_remote_report.py:169-285 — all verified; single copytree consumer of downloaded.path | **CONFIRMED** (High) |
| VULN-012 | Yes | Yes — clone.py:118-123 lacks `capture_output` (outlier; all other git sites capture+redact: clone.py:148/224/250/275, issues_remote_report.py:69-77) | **Defense verified present — in git itself.** Adjudication below: both failure shapes empirically strip userinfo on git 2.50.1 (DNS + the previously-untested 401 shape); error message at clone.py:134-137 uses `redact(repo_url)` and `repo_url` never carries the token (only internal `effective_url` does) | N/A | All 4 `shallow_clone` callers route through the single uncaptured :118 call; fetch/checkout calls capture+redact | **FALSE POSITIVE** (adjudicated — see below). Hardening recommendation (capture + `redact()` stderr for consistency) routed to code quality |
| VULN-013 | Yes | Yes — sweep-root-causes.py is the fix-pipeline Phase 3c CLI | None on `vuln_id` — sweep-root-causes.py:146 `triage_dir / f"{vuln_id}.json"`; sibling build_graph.py:67-70 regex-constrains the same value (inconsistent validation confirms not-by-design) | Yes — Low (read-only: `.json`-suffixed target must exist and parse as dict; only `sink_symbol` consumed (:283-288) → `re.escape`'d argv grep — existence/shape oracle + sweep-tier manipulation, no content-exfil channel) | sweep-root-causes.py:121-153, 270-300; grep_callers_of path (fallback.py:119) verified escaped | **CONFIRMED** (Low) |
| VULN-014 | Yes | Yes — Gate 6 of run-gates.py in the delivery pipeline | None — `CITATION_RE` (:49) permits `/`/`..`; `p = worktree / file` (:100) drops base on absolute path; no resolve+relative_to confinement before `is_file()`/line count (:99-107) | Yes — Low (returns bool only — file-existence/line-count oracle influencing gate pass/fail; no content read into output) | validate-verification.py:49,95-107,262-263 verified | **CONFIRMED** (Low) |
| VULN-015 | Yes | Yes — scrub at clone.py:145-164 runs on every token-injected clone; fallback fires on non-zero `git remote set-url` | Scrub IS the mitigation and has failed by branch definition; fallback logs warning only (clone.py:156-164), retains clone, no chmod/quarantine; file at git-default ~0644 under default-perm clone base; clones persist and are reused (clone.py:83-86); scan LLM session (cwd=clone_dir) can Read `.git/config` | Yes — Medium (conditional trigger: scrub failure — environmental/rare; but persistent live-credential artifact at default perms with same-host + LLM-context reader set when it fires) | clone.py:139-167 verified; single scrub site; no other cleanup path exists | **CONFIRMED** (Medium) |
| VULN-016 | Yes | Yes — publish.py:253-257 inject + :288-292 `git remote add origin <authed_url>`; no scrub anywhere in publish.py | Partial — mkdtemp 0700 (publish.py:266) blocks cross-user reads; `finally: shutil.rmtree(workdir)` (:390-391) covers all handled exits; gap is fatal-signal residue in `/tmp` (same-UID) + full operation-duration window | Adjusted **Medium → Low** — 0700 tempdir + finally-cleanup narrow the reader set to same-UID post-crash residue; contrast VULN-015's persistent world-readable artifact | publish.py:253-391 verified; no scrub call anywhere in module (grep-verified) | **CONFIRMED** (Low, downgraded) |
| VULN-017 | Yes | Yes — issues_remote_report.py:108-131 (:112-125 clone) and :211-236 (:217-230 clone); no `remote set-url` scrub follows either | Partial — mkdtemp 0700 (:110,:215); exception-path rmtree (:164-166,:282-284); production caller honors cleanup (`downloaded.cleanup()` in finally at verify_resolve.py:254-255); gaps: hard-kill residue + caller-enforced contract (dataclass can't enforce) + token outlives its useful lifetime (no scrub post-checkout) | Adjusted **Medium → Low** — same 0700+cleanup narrowing as VULN-016; reader set same-UID post-crash | issues_remote_report.py:81-285 verified; caller cleanup at verify_resolve.py:254-255 verified honored | **CONFIRMED** (Low, downgraded) |

## Adjudication 1 — VULN-012 (CWE-532, uncaptured git stderr): FALSE POSITIVE

**Conflict:** SG-1 LOG empirically disproved (git strips userinfo from error
URLs); SG-2 LOG recorded Low, declining to eliminate only because "the HTTP
401/auth-rejection message shape could not be tested without network and
historically included the full URL."

**Source-level facts (re-verified):**
- clone.py:118-123: `subprocess.run([git, "clone", "--progress", "--depth", "1",
  "--", effective_url, str(target)], text=True, timeout=..., env=env)` — no
  `capture_output`; stderr inherited. Confirmed outlier: every other git call
  in the package captures and redacts (clone.py:148-155, 224-230, 250-265,
  275-282; issues_remote_report.py:69-77).
- The in-code error path does not leak: clone.py:134-137 raises with
  `redact(repo_url)`, and `repo_url` never carries the token — the token lives
  only in `effective_url` (clone.py:98-103). The leak hypothesis is therefore
  exactly one channel: git's own stderr text for a failed clone.

**Empirical adjudication (run locally, git 2.50.1 (Apple Git-155), no target
code executed):**
1. DNS-failure shape:
   `fatal: unable to access 'https://nonexistent-host...invalid/org/repo.git/':
   Could not resolve host` — userinfo **stripped**.
2. **401/auth-failure shape (the gap SG-2 cited)**: stood up a local HTTP
   server returning 401 to git's smart-HTTP request and cloned
   `http://x-access-token:ghp_FAKE...@127.0.0.1:<port>/org/repo.git`:
   `fatal: Authentication failed for 'http://127.0.0.1:<port>/org/repo.git/'`
   — userinfo **stripped**.

Both failure shapes SG-2 enumerated are now tested; neither emits the token.
The mechanism is git's `strip_credentials()` applied to URLs in transport
`die()` messages, uniform across these paths since git 2.4 (2015). The
SG-1/SG-2 conflict resolves in SG-1's favor.

**Residual-risk assessment (why not Low):** the remaining preconditions are
(a) git older than ~2.4 (2015) on the operator host — the repo pins no git
version but any supported deployment runs far newer, and (b) an aggregated-log
deployment where stderr reaches an audience beyond the token holder — a
deployment shape outside this codebase's threat model (local CLI; stderr
audience is the operator, who already holds the token). Gate 3 independently
fails: no new capability for any in-model attacker (repo/issue author never
reads operator stderr). **Verdict: FALSE POSITIVE.** Consistency hardening
(add `capture_output=True` + `redact(result.stderr)` at clone.py:118-137 to
match the other five git call sites) is routed to the report's code-quality
section alongside the existing `_url.py:45-47` pattern-redaction residual note.

## Adjudication 2 — Cross-class CWE-117 (input #15 → log output): orchestrator SAFE disposition CONFIRMED

**Flag:** SG-1 INJ noted attacker-influenced strings (open-issue titles/bodies
from the dedup pool — GitHub API response fields #15/#10; extractor output)
reach `logger.*` calls, e.g. issues_dedup.py:335. Orchestrator dispositioned
SAFE at Gate 3 (local CLI; operator's own terminal; label writes need triage
perms). Challenged by enumerating the reachable log sites and checking
formatting:

| Site | Data | Formatting | Control-char safe? |
|---|---|---|---|
| issues_dedup.py:335 | `parsed` (LLM output dict, attacker-steerable) | `%s` on a **dict** — `str(dict)` applies `repr()` to all keys/values | Yes — C0 chars escaped |
| issues_extract.py:283,286 | raw extractor finding dicts | `%r` | Yes |
| verify.py:540-554 | issue body[:120], edit diff[:200] | `%r` | Yes |
| issues_fetch.py:164-166 | GitHub API error body `resp.text[:200]` | f-string, exception path only; GitHub-mediated (label names with control chars are rejected by the API) | Effectively |

**Verdict: SAFE confirmed — doubly supported.** (a) Gate 2b: every reachable
site passes attacker strings through `repr()` or dict-`str()`, which escape
ESC/BEL/CR/LF — the characters that make CWE-117 terminal/log forgery
dangerous; no raw `%s`-on-str interpolation of attacker text exists at the
flagged sites. (b) Gate 3 (orchestrator's rationale, independently re-derived):
in this local-CLI trust context the log audience is the operator alone, and
the same attacker's strings already reach the operator by design (scan output,
issue rendering, published reports, scan logs) — no new capability, no
third-party log consumer, no cross-boundary output. The mop-up agent's two
CWE-117 verdicts (SINKS B/C, repr+json.dumps double-escaping) are consistent
with this conclusion.

## Mandatory cross-checks

- **SAFE spot-checks (fresh reads):** verify_extract.py:88-95,136-140 —
  `_RE_RESULTS_DIR` char class `[A-Za-z0-9._-]+` + `_RESULTS_DIR_FORBIDDEN`
  (`..`,`/`,`\`) post-check: CWE-22 on `results_dir` confirmed blocked.
  `_url.inject_token` (_url.py:104-126): scheme/no-existing-userinfo/host-
  equality checks confirmed in source. token_client.py:96-112 broker files:
  shape-check + retry + fail-closed confirmed; privileged-local per threat
  model. All three SAFE dispositions hold.
- **Sink-coverage gap check:** no redirect sinks exist (CLI; grep for
  redirect/Location sinks: none). Credential-issuing call sites all pass
  compile-time role literals (sink-driven audit 2, spot-verified at
  __main__.py:907, verify.py:174, issues.py:290, publish.py:72,255). No
  undispositioned sinks found.
- **Co-parameter gap check:** VULN-008/009 share input #9 (hint string — the
  only parameter; both mechanisms covered). VULN-011's co-parameter
  `results_dir_name` (#8) has its own dispositions (SAFE CWE-22 +
  DESIGN-INTENT CWE-345). VULN-005's sibling Finding fields all pass
  `_sanitize_for_issue_body` (issues_render.py:136-152 — verified); only `id`
  skips it. VULN-002's pool fields (title/body) both covered by the dedup
  analysis. No missing parameter dispositions.
- **Sibling auth-pattern comparison:** no handlers/routers exist (local CLI);
  SG-3 NAV's helper-coverage audit (zero auth helpers in partition) holds;
  nothing to elevate.
- **§9 Universal Auth Gap:** N/A. All entry points are single-principal local
  CLI invocations (Phase 1 threat model rows: NONE/NONE/NONE by design — the
  operator is the only principal; there is no second principal to authenticate
  or to own resources). No service handlers consume user data; rollup does
  not apply. SG-1/SG-3 NAV recorded this N/A explicitly; confirmed.
- **Comment skepticism:** the two prose-satisfying patterns found during
  verification were re-verified empirically rather than accepted: (1) the
  `stage_report` "accepted risk" docstring (verify_resolve.py:218-232) covers
  CWE-345 verdict skew only — VULN-007/011 are independent mechanisms, kept;
  (2) `redact()` naming was not trusted for VULN-012 — the actual stderr
  channel was tested. The DESIGN-INTENT dispositions on operator-trust inputs
  (#1-#7, #19-#22) rest on the partition threat model, not on code comments.
- **Downgrade discipline:** all downgrades/eliminations above cite the full
  call-site enumeration (VULN-010: 3 sink functions + 2 caller sites;
  VULN-012: 4 `shallow_clone` callers, 1 uncaptured call; VULN-016/017: all
  clone/remote-add sites in the two modules). Multi-writer check: findings
  record fields (VULN-004) have exactly one attacker-writable write path
  (audit.py:792-794); `parsed`/`body` log values (CWE-117) have no
  operator-only writer that would reclassify them.

## Summary

- **15 CONFIRMED** findings proceed to Phase 3:
  - **High (3):** VULN-008 (token path-prefix dot-segment bypass),
    VULN-009 (ambient-credential steered clone), VULN-011 (symlink copytree
    arbitrary file read).
  - **Medium (4):** VULN-001 (clone-reuse identity confusion), VULN-002
    (dedup marker spoofing), VULN-005 (unsanitized Finding.id → issue body),
    VULN-015 (clone scrub-failure token persistence).
  - **Low (8):** VULN-003, VULN-004 (downgraded), VULN-006, VULN-007
    (downgraded), VULN-013, VULN-014, VULN-016 (downgraded), VULN-017
    (downgraded).
- **2 FALSE POSITIVE (dropped):** VULN-010 (D-0 derivative — no reachable
  unbounded state), VULN-012 (git strips userinfo in both failure shapes;
  hardening note routed to code quality).
- **1 cross-class item adjudicated SAFE:** CWE-117 on input #15 (double
  support: repr-escaping at every reachable log site + Gate 3 local-CLI
  baseline).
- **Code-quality / defect handoffs:** D-0 (config.py:775-783 SyntaxError —
  total agent outage, blocks every config-defined guard); VULN-012 hardening
  (capture+redact clone stderr for call-site consistency); `_url.redact`
  pattern-list residual (already noted in-code at _url.py:45-47).
