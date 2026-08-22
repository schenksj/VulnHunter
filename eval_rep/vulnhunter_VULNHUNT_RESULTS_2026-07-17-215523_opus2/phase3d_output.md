# Phase 3d — Sweep Verification

Target: `/Users/schenksj/tmp/x/hunting/vulnhunter`
Mode: **READ-ONLY** — no source edited, no code executed.

## Pre-sweep validation

7 CONFIRMED findings (VULN-001…007). Distinct sink `file:line` values:

| VULN | Sink file:line |
|---|---|
| VULN-001 | `clone.py:119` (`git clone` argv) |
| VULN-002 | `clone.py:88` (`shutil.rmtree`) |
| VULN-003 | `issues_render.py:159` (`VULN_ID` marker) |
| VULN-004 | `verify_post.py:80`, `verify_post.py:168` |
| VULN-005 | `verify_resolve.py:201-253`, `verify.py:1104` |
| VULN-006 | `verify_post.py:190-199`, `verify.py:1096-1123` |
| VULN-007 | `delivery.py:139` (residual bullets) |

Distinct sink lines ≥ VULN-NNN count. No findings were collapsed. VULN-004 legitimately
spans two verbatim-post lines (narrative + archival) that share one root cause and one fix.

## Distinct root causes swept

1. **Git subprocess given a user-controlled URL with no transport allowlist** — no
   `GIT_ALLOW_PROTOCOL` env / `-c protocol.ext.allow=never`; `--`/dash-reject stop only
   argv option injection, not `ext::`/`file://`/`fd::` transports (VULN-001).
2. **Attacker-influenced path segment → filesystem path used by `shutil.rmtree` with no
   resolve-containment assertion** — `_derive_repo_name` scrubbing keeps `.`, so `..`
   survives (VULN-002).
3. **Attacker-influenced text interpolated into a GitHub-posted markdown body without the
   `_sanitize_for_issue_body` sanitizer** (CWE-79) — the sanitizer-misuse class covering
   VULN-003 (marker breakout), VULN-004 (verify comments), VULN-007 (residual bullets).
4. **Issue markers consumed without an authenticity binding** — `vulnfix_key` extracted
   but never checked against the report under review (VULN-005, confused deputy).
5. **LLM-produced `verdict` enum alone drives a GitHub state change (reopen)** (VULN-006).

## Sweep Table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| Git transport allowlist (VULN-001) | `git`,`clone`,`fetch` in `subprocess.*` — `*.py` | 6 | 1 | 2 | 3 | 0 |
| rmtree without path containment (VULN-002) | `shutil.rmtree(` + `_derive_repo_name` — `*.py` | 15 | 1 | 8 | 6 | 0 |
| Unsanitized text → GitHub body / CWE-79 (VULN-003/004/007) | `_sanitize_for_issue_body` callers + verbatim body interpolation — `*.py` | 19 | 4 | 15 | 0 | 0 |
| Marker consumed w/o authenticity binding (VULN-005) | `vulnfix_key`,`finding_id`,`results_dir` consumption | 3 | 1 | 2 | 0 | 0 |
| Verdict enum drives state change (VULN-006) | `reopen`,`_REOPEN_VERDICTS` — `*.py` | 1 | 1 | 0 | 0 | 0 |

All rows Remaining = 0. No sweep instance produced a NEW candidate requiring the full
pipeline — every additional instance is covered by an existing VULN-NNN fix, mitigated at
its source, or is dev/benchmark tooling.

## Per-instance triage

### Root cause 1 — git transport allowlist (git clone/fetch subprocess sites)

| # | file:line | URL / arg origin | Mitigation | Verdict |
|---|---|---|---|---|
| 1 | `vulnhunter-agent/agent/clone.py:119` (`git clone`) | `repo_url` (operator/attacker scan target) | none — `--`/dash-reject only | **CANDIDATE → VULN-001** |
| 2 | `vulnhunter-agent/agent/clone.py:250` (`git fetch`) | same `repo_url` (verify `--commit`) | Step-1 `shallow_clone` runs first on the *same* URL, so VULN-001's fix (env `GIT_ALLOW_PROTOCOL`) covers this sink | **MITIGATED** (covered by VULN-001 fix) |
| 3 | `vulnhunter-agent/agent/verify_resolve.py:148` (`clone_additional_repo`) | delegates to `shallow_clone` | not a separate subprocess — same sink as #1 | **MITIGATED** (covered by VULN-001 fix) |
| 4 | `vulnhunter-agent/agent/publish.py:298` (`git fetch`) | argv is `origin <branch>`; remote = operator-configured `destination_repo`, no URL in argv | no user URL reaches the transport | **MITIGATED** (trusted source) |
| 5 | `harness/local_harness/clone.py:95/136` (`git clone`) | `repo_url` from a benchmark dataset | operator-curated feeder; not a remote-attacker path | **DEV-ONLY** (benchmark harness) |
| 6 | `harness/local_harness/clone.py:74` (`git fetch`) | benchmark `repo_url` | same | **DEV-ONLY** (benchmark harness) |

Note: the harness has *weaker* guards than production `clone.py` (no `--`, no dash-reject,
no allowlist). Recommend porting the VULN-001 allowlist there for parity (already flagged
in phase3 notes).

### Root cause 2 — rmtree without resolve-containment

| # | file:line | Target origin | Mitigation | Verdict |
|---|---|---|---|---|
| 1 | `clone.py:88` | `base / _derive_repo_name(repo_url)`; `..` survives scrub | none | **CANDIDATE → VULN-002** |
| 2 | `clone.py:126`, `clone.py:133` | same `target` (post-clone cleanup) | same target as #1 | **MITIGATED** (covered by VULN-002 fix) |
| 3 | `verify_resolve.py:251` | `destination_dir / results_dir_name` | `..`,`/`,`\` blocked at extraction (`verify_extract._RE_RESULTS_DIR`); single-segment, cannot escape scratch | **MITIGATED** (traversal blocked at source) |
| 4 | `publish.py:341` | `dest_clone/<owner>/<name>/<ts>/<sha>/<name>` | operator-invoked push to operator's own results repo; multi-segment operator path | **MITIGATED** (operator/trusted) |
| 5 | `issues_remote_report.py:56/165/283` | `self.workdir` / `workdir` = `tempfile.mkdtemp` | agent-owned temp dir | **MITIGATED** (owned tempdir) |
| 6 | `vulnhunter-fix/scripts/preflight.py:176` | `probe_dir` (self-created probe) | tool-owned path, `ignore_errors=True` | **MITIGATED** (owned path) |
| 7 | `harness/local_harness/scan.py:88/108`, `clone.py:57/91/130`, `batch/utils.py:72` | benchmark clone/scratch dirs | benchmark tooling | **DEV-ONLY** (6 sites) |

### Root cause 3 — unsanitized text → GitHub markdown body (CWE-79)

`_sanitize_for_issue_body` (HTML-escape + backslash-escape ``\`` `[` `]``) is applied to all
10 attacker-influenced Finding fields in `issues_render.render_body` (`:136-152`). Sweep for
sinks that post a body **without** it:

| # | file:line | Interpolated value | Origin | Mitigation | Verdict |
|---|---|---|---|---|---|
| 1 | `issues_render.py:159` | `VULN_ID` = `f.id` | LLM extractor, only `.strip()` (`issues_extract.py:151`) | none | **CANDIDATE → VULN-003** |
| 2 | `verify_post.py:80` | `issue_comment_md` | LLM verdict narrative (attacker fix story) | banner prepended only | **CANDIDATE → VULN-004** |
| 3 | `verify_post.py:168` | `original_body` | reconstructed attacker issue body | header prepended only | **CANDIDATE → VULN-004** (same fix) |
| 4 | `delivery.py:139` | `residual_vectors[]` bullets | fix-agent LLM output | tier/hand-wave guards inspect phrasing, not markup | **CANDIDATE → VULN-007** |
| 5 | `issues_render.py:158` | `IDEMPOTENCY_KEY` = `f.vulnfix_key` | `SHA-256` prefix, `^[0-9a-f]{16}$` | value is bounded hex, no metachars | **MITIGATED** (bounded format) |
| 6 | `issues_render.py:160` | `RESULTS_DIR_NAME` | agent-derived scan output dir name | agent-controlled, not attacker text | **MITIGATED** (trusted source) |
| 7 | `issues_render.py:156` | `REPORT_URL`/deep-link | `report_url` + anchor from `_github_anchor(f.title)` (punctuation-stripped) | anchor sanitized; URL agent-derived | **MITIGATED** |
| 8 | `issues_render.py:236` | clean-scan `repo_slug`/`report_url` | source repo slug; URL `%29/%28`-encoded | bounded slug + URL encoded | **MITIGATED** |
| 9 | `verify_extract.py:243` (`render_comments_file`) | developer narrative sections | GitHub comments | written to a **local** `comments.md`, wrapped in `BEGIN/END UNTRUSTED` markers as LLM data — not posted to GitHub | **MITIGATED** (not a GitHub sink; delimited) |
| 10 | `delivery.py:259-275` (verification table) | row cells | enum-ish values (`yes`/`no`/`n/a`) | no free attacker text | **MITIGATED** (bounded values) |
| 11 | `issues_render.py:136-152` | 10 Finding fields | attacker README → LLM | `_sanitize_for_issue_body` applied | **MITIGATED** (sanitized) |

### Root cause 4 — marker consumed without authenticity binding (VULN-005)

| # | file:line | Marker use | Mitigation | Verdict |
|---|---|---|---|---|
| 1 | `verify_resolve.py:201-253` + `verify.py:1104` | `results_dir`/`finding_id` route the download & verdict; `vulnfix_key` extracted but never consumed | none (prose "accepted-risk" only) | **CANDIDATE → VULN-005** |
| 2 | `vulnhunter-fix/scripts/issue_intake.py:156` | asserts all issues in a run share one `vulnfix_key`; never recomputes/binds it to a finding | same trust boundary, documented accepted-risk; fix-pipeline reads its own bot-posted issues | **MITIGATED** (same accepted-risk boundary; recommend consuming key per VULN-005 fix) |
| 3 | `issues_dedup.py:113` | `vulnfix_key` used for dedup matching | benign — dedup, not an authz decision | **MITIGATED** (benign use) |

### Root cause 5 — verdict enum drives state change (VULN-006)

| # | file:line | Trigger | Mitigation | Verdict |
|---|---|---|---|---|
| 1 | `verify_post.py:190-199` (`reopen`) | `verdict in _REOPEN_VERDICTS`, enum LLM-steerable | server-owned banner frames prose but not the enum | **CANDIDATE → VULN-006** |

Only one reopen / enum-driven state-change site exists; singleton root cause, no additional instances.

## Conclusion

Every root cause was enumerated across the full codebase (production `vulnhunter-agent`,
`vulnhunter-fix`, and the `harness` benchmark tooling), including non-inventoried paths
(publish push, remote-report tempdirs, benchmark clone). The sweep surfaced **no new
exploitable instance** beyond the 7 confirmed findings. Additional instances are covered by
an existing VULN-NNN fix (`clone_at_commit` fetch, `clone_additional_repo`, post-clone
cleanup rmtree), mitigated at their source (traversal blocked at extraction, bounded/hex
values, agent-owned tempdirs, operator-trusted publish, delimited local comments file), or
confined to dev/benchmark tooling. All sweep rows have Remaining = 0.

Cross-cutting recommendation: port the production `clone.py` transport allowlist (VULN-001
fix) and path-containment assertion (VULN-002 fix) to `harness/local_harness/clone.py`,
which currently runs with weaker guards.
