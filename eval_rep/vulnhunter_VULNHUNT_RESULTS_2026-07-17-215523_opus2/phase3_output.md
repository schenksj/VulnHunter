# Phase 3 — Reproduce, Exploit Test, and Proposed Fixes

Target: `/Users/schenksj/tmp/x/hunting/vulnhunter`
Mode: **READ-ONLY** — exploit tests were written but **NOT executed** (no dependency
install, no code run). Each finding is proven with a static data-flow PoC plus an
executable test whose expected outcome is documented inline. Verification traces
were re-confirmed against source via Read/Grep.

## Pre-Phase 3 Completeness Check — VULN-NNN assignment

7 CONFIRMED findings from Phase 2b (High + Medium) → 7 rows. Row count matches.

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | VULN-SG2-001 | CWE-78 unrestricted git transport (`ext::`) → RCE | High+ |
| VULN-002 | VULN-501 | CWE-22 destructive path traversal via repo name (`..`) | Medium |
| VULN-003 | A28 | CWE-79 comment-marker breakout via unsanitized `f.id` | Medium |
| VULN-004 | A25/A22/A24 + A33 | CWE-79 verbatim markup in verify-post comments | Medium |
| VULN-005 | A22/A26 | CWE-345 marker→finding authenticity / confused deputy | Medium |
| VULN-006 | A33 | CWE-290 verdict-enum spoofing + issue reopen | Medium/Low |
| VULN-007 | VULN-SG6-01/B10 | CWE-79 markdown injection via `residual_vectors` | Medium/Low |

## Exploit Test Results (static — expected outcomes)

| Finding | Test | Expected Result | Action |
|---|---|---|---|
| VULN-001 | test_vuln_001_git_ext_transport_rce | PASS — `ext::sh -c …` reaches `git clone` argv unmodified | Confirmed |
| VULN-002 | test_vuln_002_destructive_path_traversal | PASS — `_derive_repo_name` returns `..`; rmtree target == base.parent | Confirmed |
| VULN-003 | test_vuln_003_finding_id_comment_breakout | PASS — raw `VULN_ID` breaks out of HTML comment, link renders | Confirmed |
| VULN-004 | test_vuln_004_verify_post_verbatim_markup | PASS — narrative & archival body verbatim under bot identity | Confirmed |
| VULN-005 | test_vuln_005_marker_authenticity_confused_deputy | PASS — markers trusted verbatim; `vulnfix_key` never consumed | Confirmed |
| VULN-006 | test_vuln_006_verdict_enum_spoofing_reopen | PASS — reopen driven solely by attacker-steerable verdict enum | Confirmed |
| VULN-007 | test_vuln_007_residual_markdown_injection | PASS — residual markdown interpolated verbatim past honesty guards | Confirmed |

Artifacts: PoCs in `poc/VULN-00N_*.md`; tests in `exploit_tests/test_vuln_00N_*.py`.

## Phase 3c — Proposed Fixes (documentation only; no source edited)

### VULN-001 — CWE-78 git transport RCE (headline)
- **Strategy:** Enforce a transport allowlist before the clone. Either validate the
  URL scheme against `{https, ssh}` (reject `ext::`, `file://`, `fd::`, `git://`,
  scp-form to unknown hosts) in `_derive_repo_name`'s caller, and/or run git with
  `GIT_ALLOW_PROTOCOL=https:ssh` in the subprocess env (or `-c protocol.ext.allow=never`).
- **Files to change:** `vulnhunter-agent/agent/clone.py` — add a scheme check before
  `shallow_clone`'s subprocess (`:56`, `:98-119`); set env at `:95-96`; mirror in the
  `clone_at_commit` fetch (`:237-265`).
- **Why this works:** The current `--` separator and `_reject_option_like` only stop
  argv option injection (CWE-88), not malicious transports. A scheme allowlist /
  `GIT_ALLOW_PROTOCOL` closes the ext-transport RCE for every clone entry point
  (both `shallow_clone` call sites, incl. `clone_additional_repo`).

### VULN-002 — CWE-22 destructive path traversal
- **Strategy:** Reject bare `.`/`..` repo names and assert containment:
  `(base / name).resolve()` must be a strict child of `base.resolve()` before any
  reuse or `shutil.rmtree`.
- **Files to change:** `vulnhunter-agent/agent/clone.py:44-53` (`_derive_repo_name`:
  reject `name in {".", ".."}` / strip `.`), and `:81-88` (add resolve-containment
  assertion before `rmtree`).
- **Why this works:** The sanitizer keeps `.`, so `..` survives; adding a
  resolve-based containment check makes the target provably inside the base,
  eliminating parent-directory deletion regardless of future name-derivation edits.

### VULN-003 — CWE-79 comment-marker breakout via `f.id`
- **Strategy:** Constrain `VULN_ID` to the machine format before interpolation:
  validate `f.id` against `^VULN-\d{3}$` (or sanitize/reject) at render time; the
  marker must never carry free text.
- **Files to change:** `vulnhunter-agent/agent/issues_render.py:159` (validate/escape
  `VULN_ID`); root-cause option: enforce the format at extraction
  `issues_extract.py:151` so all consumers get a safe id.
- **Why this works:** Fixing at the extractor boundary (root cause) means every
  downstream marker/anchor consumer receives a constrained id; the `-->` breakout
  and marker-spoofing become impossible.

### VULN-004 — CWE-79 verbatim markup in verify-post comments
- **Strategy:** Neutralize markdown/HTML in attacker-influenced narrative and
  archival bodies before posting — reuse `issues_render._sanitize_for_issue_body`
  (HTML-escape + backslash-escape link/code metachars), or wrap the verbatim body
  in a fenced code block.
- **Files to change:** `vulnhunter-agent/agent/verify_post.py:80`
  (`issue_comment_md`) and `:168` (`_ARCHIVAL_HEADER + original_body`).
- **Why this works:** Escaping at the single verbatim-post sink covers all sources
  (A22 body, A24 diff, A25 reconstructed, A33 verdict narrative) that reach it, so
  bot-attributed phishing links / tracking images can no longer render.

### VULN-005 — CWE-345 marker authenticity / confused deputy
- **Strategy:** Bind the extracted markers to the finding under review. Consume the
  already-extracted `vulnfix_key`: recompute it from the downloaded report's finding
  (location|cwe|root_cause per `compute_idempotency_key`) and require it to match the
  issue's `vulnfix-key` marker before staging/verdicting; reject on mismatch. Per
  phase3c guidance this is verifiable propagation of an existing signed/derived
  claim, not a new ownership predicate.
- **Files to change:** `vulnhunter-agent/agent/verify_resolve.py:201-253`
  (`stage_report`: after download, verify `vulnfix_key`), `verify.py:1104`
  (route by verified finding). `verify_extract.py` already extracts the key.
- **Why this works:** The `vulnfix_key` is a stable SHA-256 over the finding's
  identity; requiring it to match the report the markers point at closes the
  attacker's ability to redirect the bot at an unrelated report. The current
  "accepted-risk" comment is prose, not a control. Follow-on platform work:
  cryptographic authorship binding on the issues themselves.

### VULN-006 — CWE-290 verdict-enum spoofing + reopen
- **Strategy:** Do not let the LLM-produced verdict enum alone drive a state change.
  Gate reopen on independently verified evidence (as the fix-verify skill does),
  and/or require operator confirmation for reopen; keep the server-owned banner.
- **Files to change:** `vulnhunter-agent/agent/verify_post.py:190-199` (reopen
  decision), `verify.py:1096-1123` (verdict consumption).
- **Why this works:** Decoupling the reopen from the attacker-steerable enum removes
  the bot-attributed state change; the banner already frames the prose. Full
  independent-evidence verification is the platform investment (fix-verify skill).

### VULN-007 — CWE-79 markdown injection via `residual_vectors`
- **Strategy:** Escape markdown/HTML metacharacters in each residual entry, or render
  entries inside a fenced code block, in the residual-risk renderer.
- **Files to change:** `vulnhunter-fix/vulnhunter_fix/delivery.py:139` (bullet
  interpolation in `render_residual_risk_section`).
- **Why this works:** The existing `check_hand_wave` / tier guards inspect phrasing,
  not markup; escaping at the single renderer sink neutralizes attacker links/images
  for both PR and issue bodies without touching call sites.

## Notes
- Dropped Phase-2b false positives (VULN-701/702/703, benchmark judge prompt-injection)
  are operator-curated-feeder benchmark/batch tooling and receive no VULN-NNN / PoC.
  Recommend porting the production `agent/clone.py` `--`/dash-reject + (post-fix)
  scheme-allowlist guards to `harness/local_harness/clone.py` for parity.
