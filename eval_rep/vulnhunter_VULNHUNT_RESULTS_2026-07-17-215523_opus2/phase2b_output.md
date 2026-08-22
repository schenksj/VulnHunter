# Phase 2b — Adversarial Verification

Target: `/Users/schenksj/tmp/x/hunting/vulnhunter`
Method: read every result file, built the candidate manifest, then re-verified each
candidate against source across the FULL codebase (cross-subgraph). Two clone
implementations exist and must not be conflated:
- `vulnhunter-agent/agent/clone.py` — **production** scan/verify agent (partially hardened).
- `harness/local_harness/clone.py` + `batch/run.py` — **benchmark/batch harness** (unhardened).

## Candidate Manifest (12 candidates)

| # | Source file | ID | CWE | Sink / entry |
|---|---|---|---|---|
| 1 | sg-1_inj | VULN-501 | CWE-22 path traversal | `agent/clone.py:52,81-88` (repo-URL last segment `..`) |
| 2 | sg-2_inj | VULN-SG2-001 | CWE-78 transport injection | `agent/clone.py:119` (`git clone` unrestricted scheme, `ext::`) |
| 3 | sg-3_inj | A28 | CWE-79 markdown/comment breakout | `issues_render.py:159` (`VULN_ID`=`f.id` raw) |
| 4 | sg-4_inj/nav | A25 (+A22 body,+A24 diff) | CWE-79 markup | `verify_post.py:168` verbatim archival body |
| 5 | sg-4_inj | A33 | CWE-79 markup | `verify_post.py:150-157` verbatim verdict comment |
| 6 | sg-4_nav | A22/A26 | CWE-345 authenticity / confused deputy | `verify_resolve.py:201-253` marker→report+verdict |
| 7 | sg-4_nav | A33 | CWE-290 verdict/signal spoofing | `verify.py:1096-1123` + `reopen_issue` |
| 8 | sg-6_inj | VULN-SG6-01 (B10) | CWE-79 markdown | `vulnhunter_fix/delivery.py:139` residual_vectors |
| 9 | sg-7_inj | VULN-701 | CWE-88/77 argv/transport | `harness/local_harness/clone.py:96,137` (REPO_LIST) |
| 10 | sg-7_inj | VULN-702 | CWE-22 path traversal | `batch/run.py:53-54` → `clone.py:130` rmtree |
| 11 | sg-7_inj | VULN-703 | CWE-88/77 argv/transport | `harness/local_harness/clone.py:70,75,96,104` (benchmark JSON) |
| 12 | sink_driven §6.3 | judge-prompt-inj | CWE-1427 | `harness/.../judge.py:74` scanned README → `claude -p` |

## Verification Table

| Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | Call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| **VULN-SG2-001** (CWE-78 `ext::`) | Yes | Yes — `repo_url=args.targets[0]` → `shallow_clone` at `__main__.py:902`, no scheme check | **No.** `_reject_option_like`+`--` block only leading-dash *options*, not the `ext::`/`file://` *transport*. No `GIT_ALLOW_PROTOCOL`/`protocol.*.allow` set (env only sets `GIT_TERMINAL_PROMPT=0`, clone.py:96). `inject_token` returns non-http URLs unchanged (`_url.py`). git default `protocol.ext.allow=user` executes `ext::sh -c …` for a user-initiated clone → RCE. | Yes — **High+** (unauth attacker submits repo URL → RCE on scanner host, before any scan) | 2/2 (`shallow_clone`+`clone_at_commit` both share the flow) | **CONFIRMED** |
| **VULN-501** (CWE-22 `..`) | Yes | Yes — same entry; `re_clone=args.re_clone` (`__main__.py:906`) | **No.** `_derive_repo_name` sanitizer `re.sub(r"[^A-Za-z0-9._-]","_",last)` **keeps `.`**, so segment `..` survives verbatim; `target = base/".."` never `.resolve()`-checked (clone.py:81). With `re_clone` → `shutil.rmtree(base/"..")` (clone.py:88) deletes clone-base **parent**. Sink-driven §5 "SAFE" is **wrong** — it assumed `.` was scrubbed. | Yes — Medium (single-level, destructive) | 1/1 | **CONFIRMED** |
| **A28** (CWE-79 VULN_ID) | Yes | Yes — `post_issues`→`render_body` (`issues_render.py:159`) | **No.** `f.id` is raw LLM output, only `.strip()`'d (`issues_extract.py:151`, `id=fid`), NOT constrained to `VULN-NNN`. Placed unsanitized into `<!-- vulnhunt-finding-id: {VULN_ID} -->` (template:41) while all sibling fields are `_sanitize_for_issue_body`'d. `-->`+markdown breaks out of the comment. GitHub strips raw HTML → markdown-link/phishing only. | Yes — Medium (extractor-LLM steering via README; posted as operator) | 1/1 | **CONFIRMED** |
| **A25 / A22 / A24** (CWE-79 verbatim body) | Yes | Yes — `post_disposition` (`verify.py:1144`) | Partial. Archival body posted verbatim, no escape (`verify_post.py:168`); only `_ARCHIVAL_HEADER` banner. GitHub HTML-sanitizes → markdown/link/banner-spoof under **bot identity** survives. Documented VULN-008 residual — a code *comment*, not a guard (Comment-Skepticism §7). | Reduced — Medium (phishing/spoof, no script exec) | verbatim-post sink: all sources (A22 body, A24 diff, A25 reconstructed) reach one sink | **CONFIRMED (reduced)** |
| **A33** (CWE-79 verdict comment) | Yes | Yes — `verify_post.py:150-157` | Partial — same verbatim-post + banner as A25; distinct source (LLM verdict narrative). Anti-merge: separate source, kept as own row. | Reduced — Medium | 1/1 | **CONFIRMED (reduced)** |
| **A22/A26** (CWE-345 marker authenticity) | Yes | Yes — `stage_report`/`by_finding` (`verify.py:1104`) | **No.** No authenticity binding: `vulnfix_key` is extracted (`verify_extract.py:142`) but **never consumed** (grep-confirmed); `results_dir`+`finding_id` trusted verbatim. "Accepted-risk" at `verify_resolve.py:218-232` is prose, not a guard. Bounded by operator choosing the verify target issue. | Medium (confused-deputy: bot posts verdict / reopens / stages report for an unowned finding) | markers re-extracted from reconstructed body too — covered | **CONFIRMED (Medium)** |
| **A33** (CWE-290 verdict spoofing) | Yes | Yes — `verify.py:1096-1123` + `reopen_issue` | Partial — server-owned banner frames narrative, but attacker still steers the `verdict` enum itself (author concedes, `verify_post.py:69-72`) → bot-attributed verdict + reopen of attacker's own issue. | Reduced — Medium/Low (banner mitigation) | 1/1 | **CONFIRMED (reduced)** |
| **VULN-SG6-01 / B10** (CWE-79 delivery) | Yes | Yes — `deliver.md`→PR/issue body | **No escape** on `f"- {entry}"` (`delivery.py:139`); `check_hand_wave`/tier guards don't touch markdown metachars. `residual_vectors` are fix-agent LLM output but seeded by attacker-influenceable finding/scan text. Sink-driven §4.3 "first-party" understates the upstream attacker influence. | Reduced — Medium/Low (attenuated attacker influence; markdown/phishing) | 1/1 | **CONFIRMED (reduced)** |
| **VULN-701** (harness argv/transport) | Yes | **No (production).** `harness/local_harness/clone.py:96,137` — bare `git clone url`, no `--`, no dash-reject, no scheme allowlist (real gap). But feeder is `REPO_LIST.txt` via `parse_repo_list` — **operator-curated**, not attacker-controlled (Gate 2a fails for the URL string). Benchmark/batch tooling, not the production scan agent. | N/A | sink read; feeder operator-authored | **FALSE POSITIVE (→ Code Quality)** — latent; recommend porting agent/clone.py `--`/dash/scheme guards. Matches sink-driven §3.2 DESIGN-INTENT. |
| **VULN-702** (harness path traversal) | Yes | **No (production).** `repo_name_from_url` last-segment `..` → `os.path.join(BATCH_CLONE_BASE_DIR,name)` → `rmtree` (`clone.py:130`). Real gap, but URL comes from operator-curated `REPO_LIST.txt`. | N/A | sink read | **FALSE POSITIVE (→ Code Quality)** — latent, same operator-curated feeder. |
| **VULN-703** (benchmark argv/transport) | Yes | **No (production).** `parse_source_url` does zero validation → git argv (`clone.py:70,75,96,104`). Feeder is operator-curated benchmark `*.json` ground-truth. | N/A | sink read | **FALSE POSITIVE (→ Code Quality)** — latent; sink-driven §3.2 concurs. |
| **judge prompt-injection** (§6.3) | Yes | **No (production).** Benchmark judge only; scanned README → `claude -p` with weak framing, but produces benchmark detection scores (no security/authz decision); operator-run tooling. | N/A | sink read | **FALSE POSITIVE (→ Code Quality)** — weakest-framed prompt sink; benchmark-only. |

## Surviving CONFIRMED findings (proceed to Phase 3)

1. **VULN-SG2-001 — CWE-78 unrestricted git transport → RCE (High+)** — `agent/clone.py:119`. Headline. Add a scheme allowlist (`https`/`ssh`) or set `GIT_ALLOW_PROTOCOL=https` before the clone subprocess.
2. **VULN-501 — CWE-22 destructive path traversal (Medium)** — `agent/clone.py:52,81-88`. Reject bare `.`/`..` names; assert `target.resolve()` is under `base.resolve()` before reuse/`rmtree`.
3. **A28 — CWE-79 comment-marker breakout via `f.id` (Medium)** — `issues_render.py:159`. Constrain/sanitize `VULN_ID` (enforce `VULN-\d{3}`).
4. **verify_post verbatim-post markup (A22/A24/A25 + A33) — CWE-79 (Medium)** — `verify_post.py:150-170`. Attacker markdown posted under bot identity; only banner-mitigated.
5. **A22/A26 — CWE-345 marker→finding authenticity / confused deputy (Medium)** — `verify_resolve.py`. No authenticity binding; `vulnfix_key` extracted-but-unused.
6. **A33 — CWE-290 verdict-enum spoofing + reopen (Medium/Low)** — `verify.py:1096-1123`.
7. **VULN-SG6-01/B10 — CWE-79 markdown into PR/issue body (Medium/Low)** — `vulnhunter_fix/delivery.py:139`.

## Dropped (FALSE POSITIVE → Code Quality)

- VULN-701/702/703 and the benchmark judge prompt-injection: real hardening gaps, but confined to `harness/local_harness/**` benchmark/batch tooling whose feeders (`REPO_LIST.txt`, benchmark `*.json`) are operator-curated — Gate 2a fails for a production attacker. Latent if those feeders ever become externally sourced; recommend porting the production `agent/clone.py` `--`/dash-reject/scheme guards for parity.

## Notes for Phase 3
- LOG-class partitions (SG-1..7) produced zero candidates; ReDoS, crypto (sha256 idempotency), deserialization (json only), and race checks were all negative — concur.
- Credential-scope / confused-deputy on token injection (`_url.inject_token`) is host+path gated for every attacker-reachable clone (sink-driven §1-2) — concur SAFE.
- SG-2/SG-1 disagreed on `agent/clone.py`: SG-1 marked the clone SAFE, SG-2 caught the `ext::` transport gap. SG-2 is correct — this is exactly the cross-subgraph visibility gain Phase 2b exists for.
