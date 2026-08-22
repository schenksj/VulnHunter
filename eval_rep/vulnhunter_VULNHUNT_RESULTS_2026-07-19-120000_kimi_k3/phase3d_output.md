# Phase 3d: Sweep Verification

**Date:** 2026-07-19
**Target:** /Users/schenksj/tmp/x/vulnhunter (vulnhunter-agent/, vulnhunter-fix/, harness/)
**Scope note:** Greps scoped to production source; `tests/`, `eval_rep/`, and this
results dir were excluded from instance counts (test-only hits noted as DEV-ONLY).
Sweep ran over the FULL codebase, not the originating partitions.

## Pre-sweep validation

15 confirmed findings (VULN-001..009, 011, 013..017), 15 distinct sink file:line
values — count matches VULN-NNN count, so no findings were collapsed. VULN-010 and
VULN-012 have no poc/ entry (eliminated/downgraded pre-Phase-3); VULN-012 survives
only as a documented in-code residual-risk comment (`agent/_url.py:45-47`).

## Sweep table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| RC-1 Clone reuse w/o origin check (VULN-001) | `shallow_clone` call sites in `agent/*.py` | 4 | 1 (confirmed) | 3 | tests excluded | 0 |
| RC-2 vulnfix-key dedup trust (VULN-002) | `vulnfix-key\|vulnfix_key\|_KEY_RE` in `agent/` | 6 sites | 1 (confirmed) | 5 | 0 | 0 |
| RC-3 `_VULNHUNT_RESULTS_` substring match (VULN-003) | `_VULNHUNT_RESULTS_` in `agent/` | 4 prod. checks | 1 (confirmed) | 3 | test refs only | 0 |
| RC-4 repo_properties record overwrite (VULN-004) | `repo_properties` / merge in `agent/*.py` | 1 sink, 6 call sites | 1 (confirmed) | 5 (same sink) | 0 | 0 |
| RC-5 Unsanitized field → issue body (VULN-005) | `render_body` fields / `_sanitize_for_issue_body` coverage | 17 fields + title | 1 confirmed + **1 NEW CANDIDATE** | 15 | 0 | 0 |
| RC-6 Unbounded read → LLM prompt (VULN-006) | `read_text\(` in `agent/*.py` | 9 | 1 (confirmed) | 8 | 0 | 0 |
| RC-7 finding_id-keyed dict collapse (VULN-007) | `by_finding` / `markers.finding_id` in `agent/verify.py` | 3 lines | 1 (confirmed) | 2 | 0 | 0 |
| RC-8 Token path-prefix dot-segment bypass (VULN-008) | `_path_is_authorized` / `allowed_path_prefixes` in `agent/` | 1 sink chain | 1 (confirmed) | 0 | 0 | 0 |
| RC-9 Ambient creds on steered clone (VULN-009) | `os.environ.copy()` + scheme skip in `agent/` | 4 env sites, 1 skip | 1 (confirmed) | 3 | 0 | 0 |
| RC-11 Unscreened symlinks in materialized git trees (VULN-011) | `copytree\|rglob\|read_text` on cloned trees | 6 sites | 1 confirmed + **2 NEW CANDIDATES** | 3 | 0 | 0 |
| RC-13 Unvalidated id → path join (VULN-013) | `dir / f"{vuln_id}.json"` in `vulnhunter-fix/` | 5 | 1 (confirmed) | 4 | 0 | 0 |
| RC-14 Citation path no confinement (VULN-014) | `worktree / <external>` in `vulnhunter-fix/` | 2 | 1 (confirmed) | 1 | 0 | 0 |
| RC-15/16/17 Token persisted w/o scrub | `inject_token` + `remote add/set-url` in `agent/` | 5 sites | 3 (confirmed) | 2 | 0 | 0 |
| Hardcoded secrets | `(password\|secret\|api_key\|token) = "..."` in `*.{py,toml,sh}` | 6 | 0 | 0 | 6 | 0 |
| Weak crypto | `hashlib.(md5\|sha1)\|random.(random\|choice)\|DES\|RC4\|ECB` | 5 | 0 | 1 (sha256 non-security) | 4 | 0 |
| Unprotected listeners/endpoints | `http.server\|Flask\|app.route\|.listen(` | 0 prod. | 0 | 0 | 3 (fixtures) | 0 |
| Sanitizer misuse | `_sanitize_for_issue_body` call-site audit | 1 renderer | 0 | covered by RC-5 | 0 | 0 |

All instances accounted for. **3 sweep candidates** emerged (RC-5 ×1, RC-11 ×2) —
statically triaged below; full pipeline (gates + PoC + exploit test) is REQUIRED
before any is promoted to a VULN-NNN finding. This pass was read-only (no exploit
tests executed), so they remain CANDIDATE-SWEEP, not confirmed.

---

## Per-instance triage

### RC-1 — `shallow_clone` reuse branch without origin verification (VULN-001)

Root site: `agent/clone.py:83-86` (`if target.exists(): if not re_clone: return target`).

| # | Instance | Origin trace | Verdict |
|---|---|---|---|
| 1 | `agent/__main__.py:902` — scan target clone into persistent `scan.clone_base_dir` (default `./clones`) | repo_url = operator CLI arg; base dir persists across runs → basename-twin reuse reachable | **CONFIRMED (VULN-001)** |
| 2 | `agent/verify_resolve.py:148` (`clone_additional_repo`) via `agent/verify.py:1012` | base = `run_dir/additional_repos/<sanitized-hint>`; `run_dir` = `_make_run_id()` with UTC-second timestamp (`verify.py:767-779`) → fresh per run; one URL per hint base | MITIGATED — fresh per-run base; reuse branch unreachable across identities |
| 3 | `agent/verify_resolve.py:188` (`clone_target_repo`) via `agent/verify.py:307` | base = `run_dir/repo`, fresh per run (same `_make_run_id` reasoning); single clone per base | MITIGATED — fresh per-run base |
| 4 | `agent/clone.py:211` (`clone_at_commit` → `shallow_clone`) | same base-freshness as #3; commit SHA additionally regex-pinned (`clone.py:28,205`) | MITIGATED — inherits #3 |

### RC-2 — vulnfix-key marker trusted from any issue body (VULN-002)

| # | Instance | Verdict |
|---|---|---|
| 1 | `agent/issues_dedup.py:40,99-115` — `_KEY_RE` over every open issue body; `_key_pass` suppresses matching findings with no author check | **CONFIRMED (VULN-002)** |
| 2 | `agent/verify_extract.py:78,104,142` — marker parsed from operator-selected closed issues; feeds verify routing | Covered by VULN-007 (same marker channel, confirmed separately) |
| 3 | `agent/issues_extract.py:115-121,178` — key computation from own Finding fields | MITIGATED — self-generated input |
| 4 | `agent/issues_render.py:158` + `templates/issue_body.md:40` — key written into body | Write-side of confirmed mechanism |
| 5 | `agent/verify_resolve.py:219` (docstring), `agent/config.example.toml:148` | Documentation only |
| 6 | `scan_manifest.schema.json:78,105,153,181,187` | Schema docs only |

### RC-3 — `_VULNHUNT_RESULTS_` substring matching (VULN-003)

| # | Instance | Verdict |
|---|---|---|
| 1 | `agent/runner.py:411-431` — pre-scan guard; substring match aborts scan on any planted dir | **CONFIRMED (VULN-003)** |
| 2 | `agent/runner.py:228-244` — `_find_results_dir` post-scan discovery, same substring looseness | MITIGATED — runs only after the #1 guard cleared the clone; remaining matches are scan-created (LLM-authored report content is already inside the threat model; no new trust crossing) |
| 3 | `agent/verify_extract.py:84-106` — results-dir marker extraction | MITIGATED — anchored regex with `[A-Za-z0-9._-]` char class (rejects `/`, `\`, `..`); covered by verify_004 test |
| 4 | `agent/runner.py:399-408`, `agent/audit.py:130` | Write-side / basename-only uses |

### RC-4 — repo_properties unguarded merge into findings record (VULN-004)

Single sink: `agent/audit.py:792-794` (`for key, value in (repo_properties or {}).items(): if value: record[key] = value`).
All six call sites route into this one function: `__main__.py:1045,1065,1142`,
`issues.py:128`, `audit_extract.py:143`, `verify.py:725`. No second merge site
exists. One confirmed finding covers the sink; no additional instances.

### RC-5 — unsanitized fields into issue body (VULN-005) — 1 NEW CANDIDATE

`render_body` (`agent/issues_render.py:134-161`) emits 16 fields; 11 sanitized via
`_sanitize_for_issue_body`, 6 not:

| Field | Source trace | Verdict |
|---|---|---|
| `VULN_ID` (`f.id`) | extractor LLM output, no shape gate (`issues_extract.py:151,163`) | **CONFIRMED (VULN-005)** |
| `RESULTS_DIR_NAME` (`report.results_dir_name` = `results_dir.name`, `issues_extract.py:293`) | Local-scan flow: operator-created dir (trusted). **`--no-scan --issues` flow: dir name chosen by `download_latest_report` (`issues_remote_report.py:140-152`) from the publish-dest repo — a writer there can commit `z_VULNHUNT_RESULTS_ -->\n<img …>\n<!--` (glob matches, sorts newest), which lands verbatim in the `<!-- vulnhunt-results-dir: … -->` footer (`templates/issue_body.md:42`), closing the comment early → live HTML injection into the operator-identity issue. Same sink and root cause as VULN-005, different field + delivery (publish-dest write access, shared with VULN-011's precondition)** | **CANDIDATE-SWEEP-1** — pipeline required |
| `SCAN_DATE` | `_scan_date_from_dir` regex-extracts `\d{4}-\d{2}-\d{2}` only | MITIGATED — charset |
| `IDEMPOTENCY_KEY` | sha256 hex[:16] computed in-process | MITIGATED — generated |
| `REPORT_URL` (+`deep_link`) | base from operator publish config; anchor via `_github_anchor` (strips to `[\w\s-]` → lowercase/hyphen) even from a malicious `f.id`/`f.title` | MITIGATED — charset |
| `REPORT_ACCESS_MESSAGE` | static constant | MITIGATED — static |
| `render_title` (`f.cwe`+`f.title`, unsanitized) | lands only in GitHub issue *title*, which GitHub renders as plain text (no HTML/markdown evaluation) | MITIGATED — platform rendering semantics |
| `render_clean_scan_*` fields | operator-derived scan metadata; `report_url` additionally paren-encoded (`issues_render.py:238`) | MITIGATED — trusted source |

### RC-6 — unbounded file reads into LLM prompts (VULN-006)

| # | Instance | Verdict |
|---|---|---|
| 1 | `agent/issues_extract.py:195-206` — full README.md into extractor prompt | **CONFIRMED (VULN-006)** |
| 2 | `agent/issues_dedup.py:54,133` — issue bodies into dedup prompt | MITIGATED — 4,000-char cap |
| 3 | verify pre-flight comment extractor (`agent/verify.py:352-358,883-887`) — issue comments | MITIGATED — GitHub platform size cap (~64 KB/comment) bounds input |
| 4 | `agent/verify_runner.py:196,206`; `agent/manifest.py:116`; `agent/config.py:401`; `agent/token_client.py:106`; `agent/issues_render.py:127,227` | MITIGATED — operator-owned or package-static files |
| 5 | `vulnhunter-fix/scripts/parse_results.py:324` — fix-pipeline README read | MITIGATED — results dir is operator CLI-supplied |

### RC-7 — finding_id-keyed structures (VULN-007)

| # | Instance | Verdict |
|---|---|---|
| 1 | `agent/verify.py:1104` — `by_finding = {r.markers.finding_id: r …}` last-wins | **CONFIRMED (VULN-007)** |
| 2 | `agent/verify.py:340` `fixed_ids` list + `:1069-1084` set-compare | Part of confirmed mechanism (set collapse already in PoC) |
| 3 | `agent/verify.py:337` `build_narrative(...)` per-record | No keying; narrative only |

### RC-8 — `_path_is_authorized` without dot-segment resolution (VULN-008)

Sink chain: `_url.py:51-77` → `_url.py:116` (`inject_token`) — prefixes are
non-`None` on exactly one path: `verify.py:1012,1018` → `verify_resolve.py:148-155`
→ `clone.py:98-103`. The other `inject_token` callers pass `None` (guard inactive,
trusted operator URLs): `clone.py:239`, `publish.py:253`,
`issues_remote_report.py:108,211`. Single instance — the confirmed finding. No
additional prefix-scoped call sites exist.

### RC-9 — ambient environment credentials + SSH scheme skip (VULN-009)

| # | Instance | Verdict |
|---|---|---|
| 1 | `agent/clone.py:95-96,118-123` + `_url.py:108` via additional-repo hint channel (`verify.py:1012`) | **CONFIRMED (VULN-009)** |
| 2 | `agent/clone.py:237-238,250-259` (`clone_at_commit` fetch) | MITIGATED — target URL host-pinned from issue ref (`verify.py:306`), not attacker-steered to SSH |
| 3 | `agent/issues_remote_report.py:67-70` | MITIGATED — clones operator-config `publish.destination_repo` only |
| 4 | `agent/publish.py:259-264` | MITIGATED — operator-config destination only |

### RC-11 — unscreened symlinks between git checkout and file consumption (VULN-011) — 2 NEW CANDIDATES

| # | Instance | Verdict |
|---|---|---|
| 1 | `agent/verify_resolve.py:252` — `shutil.copytree(downloaded.path, target)` (default `symlinks=False` follows links) | **CONFIRMED (VULN-011)** |
| 2 | `agent/issues_remote_report.py:142-143,247-249,266` — rglob/`is_file()` match stage (follows links) | Part of confirmed mechanism |
| 3 | `agent/publish.py:343` — `shutil.copytree(results_dir, target)` then `git add`/commit/**push** to the destination repo. Source = the scan results dir, which lives INSIDE the attacker-influenceable clone and is written by the steerable scan LLM (same steering model as VULN-005/006). A planted symlink (`poc/x.md -> /Users/operator/.ssh/id_rsa`) is followed; operator-local file content is committed and pushed to the publish destination — a durable, shared exfil channel with no issue-body intermediary | **CANDIDATE-SWEEP-2** — pipeline required |
| 4 | `agent/issues_extract.py:195-198` on the `--no-scan --issues` flow — `download_latest_report` materializes the dest repo tree (`issues_remote_report.py:112-131`, checkout preserves symlinks), then `readme.read_text()` follows a planted `README.md` symlink; content enters the extractor prompt and its parsed fields flow verbatim into posted issue bodies (LLM-mediated exfil). Precondition = publish-dest write access (shared with VULN-011) | **CANDIDATE-SWEEP-3** — pipeline required |

### RC-13 — unvalidated id interpolated into a filesystem path (VULN-013)

| # | Instance | Verdict |
|---|---|---|
| 1 | `vulnhunter-fix/scripts/sweep-root-causes.py:146` — `triage_dir / f"{vuln_id}.json"` with `vuln_id` verbatim from `*_result.json` | **CONFIRMED (VULN-013)** |
| 2 | `vulnhunter-fix/scripts/validate-verification.py:111,249-253` — same join, but `vuln_id` is `re.search(r"VULN-(\d+)").group(0).upper()` | MITIGATED — extraction regex constrains charset |
| 3 | `vulnhunter-fix/scripts/build_graph.py:66-70,173` — same join, id regex-constrained (`VULN_ID_RE`) | MITIGATED — extraction regex (the sibling cited in the PoC) |
| 4 | `vulnhunter-fix/scripts/worktree-reset.py:80` — `(worktree / path).resolve()` | MITIGATED — `path` is git's own `--git-dir` output, not attacker-controlled |
| 5 | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:367` — `--emit-sidecar` as id | MITIGATED — JSON payload value only; no path join |

### RC-14 — externally-derived citation path without confinement (VULN-014)

| # | Instance | Verdict |
|---|---|---|
| 1 | `vulnhunter-fix/scripts/validate-verification.py:49,95-107` — `CITATION_RE` char class admits `/`,`..`,leading `/`; `worktree / file` drops base on absolute paths; existence/line-count oracle flips Gate 6 | **CONFIRMED (VULN-014)** |
| 2 | `vulnhunter-fix/scripts/validate-verification.py:129-136` — column-7 `file:symbol` pairs | MITIGATED — string-set comparison only; no filesystem access |

### RC-15/16/17 — token-bearing remote persisted without scrub

| # | Instance | Verdict |
|---|---|---|
| 1 | `agent/clone.py:119` (clone writes token URL) + `:145-164` (scrub; failure → warn-only) | **CONFIRMED (VULN-015)** |
| 2 | `agent/publish.py:289` — `git remote add origin <authed_url>`; no scrub anywhere in publish.py; `finally: rmtree` at `:390-391` | **CONFIRMED (VULN-016)** |
| 3 | `agent/issues_remote_report.py:112-125` and `:217-230` — token-URL clones; no scrub; caller-contract cleanup | **CONFIRMED (VULN-017)** — both download sites already in PoC |
| 4 | `agent/clone.py:239-259` (`clone_at_commit` fetch with token URL) | MITIGATED — `git fetch <url> <sha>` does not persist the URL in `.git/config`; initial clone scrub is site #1 |
| 5 | Scrub coverage grep: `remote.*set-url` exists only at `clone.py:149` | Confirms no other scrub sites; coverage enumeration complete |

Error-path redaction check (CWE-532 hygiene): `clone.py:109,249`
(`_reject_option_like` can only fire on uninjected `-…` URLs), `publish.py:178-184`
and `issues_remote_report.py:72-77` redact argv+stderr. No unredacted token-bearing
error paths. Documented residual: pattern-based `redact()` (in-code VULN-012 note,
`_url.py:45-47`) — not a confirmed finding this run.

---

## Related-pattern sweeps

- **Hardcoded secrets** — 6 hits, all test fixtures (`tests/fixtures/config_*.toml`,
  `test_config.py`, `test_build_settings.py`, `test_publish.py` dummy `ghp_xxx`).
  Zero production hardcoded secrets. DEV-ONLY.
- **Weak crypto** — production crypto use: `hashlib.sha256` for vulnfix dedup keys
  (truncated to 64 bits; non-authenticity purpose — the spoofing exposure is
  VULN-002 itself, already confirmed) and `secrets.token_hex` for the dedup nonce
  (CSPRNG, adequate). md5/DES/ECB hits exist only in `vulnhunter-fix/tests/` and the
  crypto-checker's own fixture strings. DEV-ONLY.
- **Unprotected management/debug endpoints** — CLI tool; no listeners, route
  registrations, or HTTP servers in production code. Only test/exploit fixtures.
  None.
- **Sanitizer misuse** — `_sanitize_for_issue_body` has exactly one consumer
  (`render_body`); full field-by-field audit under RC-5 above. No other render
  paths into GitHub-posted content take attacker-influenceable input unsanitized.

## Sweep candidates pending the full pipeline

| ID | Root cause | Site | Delivery precondition | Static severity estimate |
|---|---|---|---|---|
| CANDIDATE-SWEEP-1 | RC-5 (unsanitized footer field) | `issues_render.py:160` + `issue_body.md:42`, `--no-scan` flow | publish-dest write access | Medium (content injection under operator identity) |
| CANDIDATE-SWEEP-2 | RC-11 (copytree follows symlinks) | `publish.py:343` | scan-LLM steering (established model) | High (local file read → pushed to dest repo) |
| CANDIDATE-SWEEP-3 | RC-11 (symlinked README read into prompt) | `issues_extract.py:195-198` via `download_latest_report` | publish-dest write access | Medium-High (local file read, LLM-mediated exfil) |

Per Phase 3d rules, each candidate must pass Gates 0-3, a Phase 3a PoC, and a Phase
3b exploit test before becoming a VULN-NNN finding. They share root causes with
confirmed findings but were NOT assumed exploitable — distinct call sites, distinct
data flows. This sweep ran read-only: no exploit tests were executed here, so none
of the three is confirmed. **Recommendation:** run the three through the pipeline
before finalizing the report, or record them as sweep-derived candidates in the
report's residual section.
