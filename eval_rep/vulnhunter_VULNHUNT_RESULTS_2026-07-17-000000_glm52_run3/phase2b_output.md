# Phase 2b: Adversarial Verification

**Scan dir:** `/Users/schenksj/tmp/x/vulnhunter/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000`
**Target:** `/Users/schenksj/tmp/x/vulnhunter` — first-party Python under `vulnhunter-agent/` (import root `agent/`) and `harness/local_harness/`.
**Mode:** READ-ONLY / static (Glob/Grep/Read only).
**Date:** 2026-07-17

---

## 1. Candidate Manifest

Every CANDIDATE entry from all 10 result files, flattened to one line each. 26
candidates total. The verification table below has exactly 26 rows — one per
manifest entry. Dedup groups are resolved in §2; each group's members are marked
in the table with their consolidated VULN-NNN.

| # | Origin trace | Class | CWE | Sink location |
|---|---|---|---|---|
| C01 | SG-1 INJ VULN-001 | INJ | 79 | `agent/issues_render.py:159` / `templates/issue_body.md:41` |
| C02 | SG-1 NAV VULN-001 | NAV | 915 | `agent/audit.py:792-794` |
| C03 | SG-2 NAV VULN-SG2-01 | NAV | 290 | `agent/verify_post.py:150-157` |
| C04 | SG-2 NAV VULN-SG2-02 | NAV | 639 | `agent/verify_resolve.py:218-232` / `verify.py:323-328` |
| C05 | SG-2 NAV VULN-SG2-03 | NAV | 441 | `agent/verify_resolve.py:103-122` / `_url.py:63-77` |
| C06 | SG-2 LOG VULN-SG2-001 | LOG | 400 | `agent/verify.py:974-1033` / `verify_refs.py:164` |
| C07 | SG-3 INJ VULN-001 | INJ | 88 | `harness/local_harness/clone.py:75,104,70,96` |
| C08 | SG-3 INJ VULN-002 | INJ | 22 | `harness/local_harness/clone.py:23-25` |
| C09 | SG-3 INJ VULN-003 | INJ | 88 | `harness/local_harness/clone.py:136-138` |
| C10 | SG-3 INJ VULN-004 | INJ | 22 | `harness/local_harness/batch/run.py:27-32,54` |
| C11 | SG-3 INJ VULN-005 | INJ | 94 | `harness/local_harness/scan.py:206-224` |
| C12 | SG-3 INJ VULN-006 | INJ | 22/59 | `harness/local_harness/scan.py:88,108` + `batch/utils.py:72-73` |
| C13 | SG-3 INJ VULN-007 | INJ | 94 | `harness/local_harness/benchmark/analyze_misses.py:262-280` |
| C14 | SG-3 NAV VULN-001 | NAV | 290/591 | `harness/local_harness/scan.py:206-224` |
| C15 | SG-3 NAV VULN-002 | NAV | 591/403/22 | `harness/local_harness/batch/utils.py:69-73` |
| C16 | SG-3 NAV VULN-003 | NAV | 290/591 | `harness/local_harness/benchmark/analyze_misses.py:262-280` |
| C17 | SG-3 NAV VULN-004 | NAV | 22/591 | `harness/local_harness/batch/run.py:54` + `clone.py:120-149` |
| C18 | SG-3 LOG VULN-SG3-01 | LOG | 94/1285 | `harness/local_harness/scan.py:206-216` |
| C19 | SG-3 LOG VULN-SG3-02 | LOG | 59 | `harness/local_harness/batch/utils.py:72-73` |
| C20 | SG-3 LOG VULN-SG3-03 | LOG | 400 | `harness/local_harness/clone.py:74-137` |
| C21 | SG-3 LOG VULN-SG3-04 | LOG | 94 | `harness/local_harness/benchmark/judge.py:92-98` |
| C22 | SG-3 LOG VULN-SG3-05 | LOG | 94 | `harness/local_harness/benchmark/analyze_misses.py:262-280` |
| C23 | SG-3 LOG VULN-SG3-06 | LOG | 754 | `harness/local_harness/scan.py:88,108` |
| C24 | Sink-driven S1 | SINK | 269/285 | `harness/local_harness/scan.py:197-224` |
| C25 | Sink-driven S2 | SINK | 312 | `vulnhunter-agent/agent/clone.py:148-164` |
| C26 | Sink-driven S3 | SINK | 367/59 | `harness/local_harness/scan.py:81-108` + `batch/utils.py:71-73` |

**Total candidates: 26.**

---

## 2. Consensus / Dedup

The orchestrator flagged heavy overlap on `harness/local_harness/scan.py:197-224`.
Four candidates (C11, C14, C18, C24) cite the same sink — the `subprocess.Popen`
at `scan.py:206-224` launching `claude -p` with `--allowedTools Read Write Edit
Bash Agent` + `--permission-mode acceptEdits` over the cloned untrusted repo.
Sink-driven S1 (C24) adds the specific angle that the `--readonly` branch
(`scan.py:197-201`) only appends advisory prompt text and does NOT narrow the
tool list / permission mode. These are the **same sink location and root cause**
(capability grant not branched on intended access level / trust). Per the dedup
rule, consolidated to ONE finding keeping the most pessimistic severity (High+).

Additional overlaps resolved:
- **analyze_misses.py:262-280** (C13, C16, C22): same sink (diagnostic agent).
  Consolidated to ONE finding.
- **batch/utils.py:69-73 copytree** (C15, C19, + the copytree half of C12 and
  C26): same sink (symlink-following copytree exfil). Consolidated to ONE finding.
- **scan.py:88,108 rmtree** (C23, + the rmtree half of C12 and C26): same sink
  (clean_* rmtree over attacker entries). Consolidated to ONE finding.
- **batch path traversal via `..` repo name** (C10, C17): same sink/root cause.
  Consolidated to ONE entry.

Split decision: C12 (SG-3 INJ VULN-006) spans TWO distinct sinks
(rmtree at `scan.py:88,108` AND copytree at `batch/utils.py:72-73`). It is
counted once in the manifest but its verdict row notes the split into the
rmtree finding (VULN-004) and the copytree finding (VULN-003). C26 (sink-driven
S3) similarly spans both sinks; its copytree half folds into VULN-003, its
TOCTOU-swap rmtree half folds into VULN-004 (chained, not independently
exploitable).

No consensus-skip (Gate 1) eliminations: every overlapping group was a split
decision across class groups (INJ/NAV/LOG) citing the same sink but with
CANDIDATE dispositions — full verification required and performed.

---

## 3. Verification Table

| # | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| C01 | Yes | Yes (`post_issues`→`render_body`, `__main__.py:1056`) | No — `f.id` placed in NOT-sanitized group (`issues_render.py:159`); audit path validates via `_VULN_ID_RE` (`audit.py:762`) but render path does not | Medium — stored markup injection, second-order via extractor; GitHub sanitizer limits script exec | 1/1 render_body site + template | **CONFIRMED → VULN-012** |
| C02 | Yes | Yes (`build_finding_event` from `audit_extract.py:113`, `issues.py:103`) | No — merge `record[key]=value` (`audit.py:792-794`) has no protected-field blocklist; runs AFTER protected fields set | Low — attacker controls VALUE not KEY; requires operator misconfig mapping property to protected field | 1/1 merge site | **CONFIRMED → VULN-011** |
| C03 | Yes | Yes (`post_disposition` from `verify.py:1144`) | No — `finding_id` marker regex `VULN-\d{3}` validates format not authenticity; no ownership binding | Medium — identity spoofing; precondition (operator verifies attacker issue); verdict advisory | 1/1 post_disposition site | **CONFIRMED → VULN-010** |
| C04 | Yes | Yes (`stage_report` from `verify.py:323`) | No — `results_dir` marker selects report; no ownership check; service creds used | Medium (down from High) — IDOR; precondition (operator verifies attacker issue) + verdict advisory; "accepted risk" comment is prose, not mitigation (§7) | 1/1 stage_report site | **CONFIRMED → VULN-009** |
| C05 | Yes | Yes (`authorized_token_path_prefixes`→`inject_token`) | No — owner-level prefix `myorg` authorizes `myorg/*` (`_url.py:75` `startswith(prefix+"/")`); operator cannot narrow alias-derived prefixes | Medium — confused-deputy private-repo clone; requires operator alias config + attacker knows private repo name; indirect disclosure via LLM narrative | 1/1 prefix function + inject_token | **CONFIRMED → VULN-008** |
| C06 | Yes | Yes (`_process_clone_request` from `_preflight_clone_requests`) | Partial — per-clone timeout 300s + dedup; NO count cap, NO disk cap; LLM token limit implicitly bounds N~40-80 | Medium — CWE-400; bounded only implicitly by LLM output tokens | 1/1 loop site | **CONFIRMED → VULN-007** |
| C07 | Yes | Yes (`clone_at_commit` from `benchmark/run.py:124`) | Guard absence VERIFIED: no `--`, no SHA regex, no `_reject_option_like` (contrast `agent/clone.py:31,119,28`). BUT `repo_url`/`commit_hash` from `parse_source_url` on ground-truth JSON — **operator-curated, not attacker-controlled** (§no-input elimination) | N/A — Gate 2a fails | 4/4 git sinks in clone_at_commit | **POTENTIAL** (defensive gap; exploitable only if ground-truth URL list externally influenced — supply-chain) |
| C08 | Yes | Yes (`target_dir_name` from `benchmark/run.py:84`) | `f"{repo_name}_{commit_hash[:8]}"` — the `_{hash[:8]}` suffix means `..` becomes literal `".._xxxxxxxx"` inside `CLONE_BASE_DIR`; no escape | N/A — mitigated by suffix | 1/1 target_dir_name | **FALSE POSITIVE** — suffix prevents `..` escape (`clone.py:25`; verified independently by SG-3 NAV/LOG SAFE) |
| C09 | Yes | Yes (`shallow_clone` from `batch/run.py:55`) | Guard absence VERIFIED: no `--`, no option-rejection (`clone.py:137`). BUT `url` from `REPO_LIST.txt` — **operator-curated, not attacker-controlled** | N/A — Gate 2a fails | 1/1 shallow_clone site | **POTENTIAL** (defensive gap; exploitable only if REPO_LIST externally influenced) |
| C10 | Yes | Yes (`cmd_scan` from `batch/run.py:35`) | `repo_name_from_url` returns `url.split("/")[-1]` — CAN be `..`; `os.path.join(BASE,"..")` escapes. BUT URL is operator-curated | N/A — Gate 2a fails (operator-curated URL) | 1/1 cmd_scan + shallow_clone | **POTENTIAL** (defensive gap; `..` repo name requires operator to curate such a URL) — merged with C17 |
| C11 | Yes | Yes (`scan_folder` from `scan_targets`←`batch/run.py:96`,`benchmark/run.py:197`) | None — `acceptEdits`+`Bash/Write/Edit/Agent` unconditional; `--add-dir parent` widens scope; repo content is attacker-authored prompt-injection vector | High+ — RCE on operator host with zero confirmation | 1/1 scan_folder (Popen) site | **CONFIRMED → VULN-001** (consolidates C11/C14/C18/C24) |
| C12 | Yes | Yes (`clean_*` from `scan.py:300`,`batch/run.py:75`; `collect_results` from `batch/run.py:129`) | rmtree: Py>=3.12 `shutil.rmtree` refuses top-level symlink (raises OSError) — deletion vector MITIGATED. copytree: `symlinks=False` FOLLOWS symlink → exfil STANDS | rmtree→Low DoS; copytree→Medium exfil | rmtree 2 sites + copytree 1 site | **SPLIT**: rmtree half → **VULN-004**; copytree half → **VULN-003** |
| C13 | Yes | Yes (`invoke_diagnostic` from `_analyze_one:418`) | Partial — no Write/Edit; `Bash(find:*)` permits `find -exec` (matcher-dependent, UNVERIFIED); `acceptEdits` over untrusted repo_dir/artifacts | Medium — confirmed prompt-injection (skewed diagnostic); `find -exec` RCE is Potential High (unverified) | 1/1 invoke_diagnostic site | **CONFIRMED → VULN-002** (consolidates C13/C16/C22) |
| C14 | Yes | Yes (same as C11) | Same as C11 | High+ | same | **CONFIRMED → VULN-001** (consolidated) |
| C15 | Yes | Yes (`collect_results` from `cmd_collect`) | None — `os.path.isdir` follows symlink (`utils.py:61`); `copytree(symlinks=False)` follows symlink source (`utils.py:73`); no islink check | Medium — arbitrary host dir disclosure into upload dir | 1/1 collect_results site | **CONFIRMED → VULN-003** (consolidates C15/C19 + C12/C26 copytree halves) |
| C16 | Yes | Yes (same as C13) | Same as C13 | Medium | same | **CONFIRMED → VULN-002** (consolidated) |
| C17 | Yes | Yes (same as C10) | Same as C10 | N/A — Gate 2a fails | same | **POTENTIAL** (merged with C10) |
| C18 | Yes | Yes (same as C11) | Same as C11 | High+ | same | **CONFIRMED → VULN-001** (consolidated) |
| C19 | Yes | Yes (same as C15) | Same as C15 | Medium | same | **CONFIRMED → VULN-003** (consolidated) |
| C20 | Yes | Yes (`clone_at_commit`←`benchmark/run.py:124`; `shallow_clone`←`batch/run.py:55`) | Partial — `CLONE_TIMEOUT=300`/`timeout=120` bound TIME not BYTES; no disk cap/quota; `MAX_SCAN_WORKERS=5` amplifies | Medium — CWE-400 disk exhaustion | 4 clone sinks | **CONFIRMED → VULN-005** |
| C21 | Yes | Yes (`judge_findings_batch` from `phase_judge:284`) | None — `results_report` (scanner README from attacker repo) interpolated verbatim (`judge.py:76`); NO `--allowedTools`/`acceptEdits` → no host capability | Low — integrity corruption of benchmark verdict only (no host exec/disclosure) | 1/1 judge site | **CONFIRMED → VULN-006** |
| C22 | Yes | Yes (same as C13) | Same as C13 | Medium | same | **CONFIRMED → VULN-002** (consolidated) |
| C23 | Yes | Yes (`clean_prior_results`←`benchmark/run.py:179`; `clean_incomplete_results`←`batch/run.py:75`,`scan.py:300`) | rmtree refuses top-level symlink on Py>=3.12 (raises OSError) — no try/except (`scan.py:88,108`) → unhandled OSError aborts run | Low — availability DoS (run abort); no deletion/data disclosure | 2 clean_* sites | **CONFIRMED → VULN-004** (consolidates C23 + C12/C26 rmtree halves) |
| C24 | Yes | Yes (same as C11) | `readonly` branch (`scan.py:197-201`) appends advisory text ONLY; `--allowedTools`/`--permission-mode` UNCHANGED — readonly is a no-op (contrast `agent/__main__.py:1251-1265` which DOES enforce the invariant) | High+ | same | **CONFIRMED → VULN-001** (consolidated; readonly-fail-open is the root cause) |
| C25 | Yes | Yes (`shallow_clone` from agent scan/verify flow) | Scrub `git remote set-url` is best-effort; on failure token left in `.git/config` (`clone.py:159-164`) | N/A — token is operator's OWN, in operator's OWN clone dir; not attacker-controlled (Gate 2a fails) | 1/1 scrub site | **CODE SMELL** — operator-owned token/operator-owned dir; no cross-boundary disclosure |
| C26 | Yes | Yes (same as C12) | TOCTOU swap requires concurrent write (post-prompt-injection) — chained second-step after VULN-001; static symlink already covered by VULN-003/VULN-004 | Low — chained, not independently exploitable | same as C12 | **FALSE POSITIVE** (standalone) / chained variant folded into VULN-003 (copytree) + VULN-004 (rmtree) |

---

## 4. Confirmed Findings (VULN-001 … VULN-012)

Sequential IDs assigned one per confirmed sink location.

### VULN-001 — Auto-approved scan agent over untrusted repo → prompt-injection host RCE (readonly flag is a no-op)
- **Class**: CWE-94 (Code Injection / LLM prompt injection) + CWE-269/285 (capability not branched on access level)
- **Severity**: High+
- **Location**: `harness/local_harness/scan.py:206-224` (readonly branch `:197-201`)
- **Consolidates**: SG-3 INJ VULN-005, SG-3 NAV VULN-001, SG-3 LOG VULN-SG3-01, sink-driven S1
- **Root cause**: `scan_folder` launches `claude -p` with `--allowedTools Read Write Edit Bash Agent` + `--permission-mode acceptEdits` over a clone of an attacker-authored repo (`cwd=folder_path`, `--add-dir folder_path` AND `--add-dir os.path.dirname(folder_path)`). The `--readonly` flag (`scan.py:197-201`) only appends advisory prompt text ("Perform a read-only scan...") — it does NOT alter `--allowedTools` (`:210`) or `--permission-mode` (`:211`). Advisory prompt text is defeated by prompt injection from repo content.
- **Verified contrast**: `agent/__main__.py:1251-1265` enforces the `--enable-bash`/`--read-only` pairing invariant (fail-closed `parser.error`); `agent/__main__.py:847-858` adds a defense-in-depth `RuntimeError`. The agent package NEVER grants Bash in read-only mode. The harness grants it unconditionally — proving the readonly-fail-open is a defect, not design intent.
- **Gates**: G0 NOT eliminated (read-only scan is the stated intent; the restriction being a no-op is a defect in a security check). G1 production (`scan_folder`←`scan_targets:341`←`batch/run.py:96`,`benchmark/run.py:197`; no env gate). G2a YES — repo content is attacker-authored; `folder_path` interpolated into prompt (`:193`). G2b NONE — no prompt isolation; `acceptEdits` auto-approves Bash/Write/Edit/Agent. G3 NEW — attacker (repo author) gains arbitrary command/file execution on operator host with zero confirmation, a capability the operator explicitly attempted to withhold via `--readonly`.
- **Fix**: When `readonly`, strip `Bash`/`Write`/`Edit`/`Agent` from `--allowedTools` and drop `--permission-mode acceptEdits`; do not `--add-dir` the parent dir; do not interpolate `folder_path` into prompt text.

### VULN-002 — Diagnostic agent prompt injection (`Bash(find:*)` + `acceptEdits` over untrusted repo)
- **Class**: CWE-94 (LLM prompt injection) + CWE-269 (over-permissioning)
- **Severity**: Medium (Potential High for `find -exec` escape — unverified)
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:262-280`
- **Consolidates**: SG-3 INJ VULN-007, SG-3 NAV VULN-003, SG-3 LOG VULN-SG3-05
- **Root cause**: `invoke_diagnostic` launches `claude -p` with `--allowedTools Read Bash(grep/wc/ls/find/head/tail/cat)` + `--permission-mode acceptEdits` over `--add-dir repo_dir` (untrusted clone) + `--add-dir results_dir`. `evidence[:500]` (from scanner artifacts over attacker repo) is interpolated raw into the prompt (`:248`). No Write/Edit/Agent granted. `Bash(find:*)` may permit `find -exec <cmd>` — whether Claude Code's permission matcher blocks `-exec` after the `find` prefix is NOT verifiable from this codebase (treated as Potential).
- **Distinct from VULN-001**: different entry point (`analyze_misses` CLI), different tool set (no Write/Edit), different sink file.
- **Fix**: Remove `Bash(find:*)` or restrict to a vetted `find` invocation; drop `acceptEdits`; do not `--add-dir` the untrusted repo dir.

### VULN-003 — `copytree` follows attacker-planted symlink → arbitrary host directory disclosure
- **Class**: CWE-59 (Link Following) / CWE-403
- **Severity**: Medium
- **Location**: `harness/local_harness/batch/utils.py:69-73` (`collect_results`)
- **Consolidates**: SG-3 NAV VULN-002, SG-3 LOG VULN-SG3-02, copytree half of SG-3 INJ VULN-006 + sink-driven S3
- **Root cause**: `collect_results` iterates `os.listdir(entry_path)` over cloned attacker repos; `os.path.isdir(...)` (`:61`) FOLLOWS symlinks; `shutil.copytree(src, dst)` (`:73`) with default `symlinks=False` follows a symlinked source and copies the target dir's contents into `to_upload/`. Git materializes committed symlinks on clone (macOS/Linux). No `os.path.islink` check, no realpath confinement.
- **Gates**: G2a YES — attacker commits a symlink named `*_VULNHUNT_RESULTS_*` → arbitrary host dir. G3 NEW — cross-trust-boundary disclosure into a dir meant for upload.
- **Fix**: Check `os.path.islink(full_path)` and skip/error; or `realpath` + containment check; or `copytree(symlinks=True)` and validate.

### VULN-004 — Unhandled OSError on planted top-level symlink aborts entire run (availability DoS)
- **Class**: CWE-754 (Improper Check for Exceptional Conditions)
- **Severity**: Low
- **Location**: `harness/local_harness/scan.py:88` (`clean_incomplete_results`), `:108` (`clean_prior_results`)
- **Consolidates**: SG-3 LOG VULN-SG3-06, rmtree half of SG-3 INJ VULN-006 + sink-driven S3
- **Root cause**: `clean_*` call `shutil.rmtree(full_path)` over `os.listdir(clone_dir)` entries with NO try/except. On the pinned Python `>=3.12` (`harness/pyproject.toml:9`), `shutil.rmtree` REFUSES a top-level symlink (raises `OSError` "Cannot call rmtree on a symbolic link") — so the arbitrary-deletion vector is mitigated, but the unhandled OSError propagates and aborts the entire benchmark/batch run. One planted symlink kills all remaining targets.
- **Note**: The rmtree arbitrary-deletion claim (SG-3 INJ VULN-006 rmtree half) is MITIGATED on Py>=3.12; only the availability DoS stands.
- **Fix**: Wrap `rmtree` in try/except OSError; skip symlink entries (`os.path.islink`).

### VULN-005 — Unbounded clone size → disk exhaustion
- **Class**: CWE-400 (Resource Exhaustion)
- **Severity**: Medium
- **Location**: `harness/local_harness/clone.py:74-76,95-97,103-105,136-137`
- **Consolidates**: SG-3 LOG VULN-SG3-03
- **Root cause**: Clone sinks enforce `CLONE_TIMEOUT=300` / `timeout=120` (wall-clock) but NO disk-size cap/quota. Attacker-controlled repos can ship multi-GB blobs; `--depth=1` fetches all HEAD blobs. `MAX_SCAN_WORKERS=5` gives 5× amplification.
- **Fix**: Add a disk-size guard (`--no-checkout` + size check, or `git clone --filter=blob:none` with a quota).

### VULN-006 — Judge prompt injection via untrusted scanner README → verdict integrity corruption
- **Class**: CWE-94 (LLM prompt injection) / CWE-1427
- **Severity**: Low
- **Location**: `harness/local_harness/benchmark/judge.py:92-98` (`judge_findings_batch`)
- **Consolidates**: SG-3 LOG VULN-SG3-04
- **Root cause**: `results_report` (scanner `README.md` generated over an attacker repo) is interpolated verbatim into the judge prompt (`judge.py:74-86`); no content isolation. The judge is spawned WITHOUT `--allowedTools`/`acceptEdits` (`:92-98`) → no host capability; impact bounded to skewed `detected`/`confidence`/`reasoning` verdict JSON persisted to `state["judgments"]`.
- **Fix**: Envelope-wrap untrusted scanner output in the judge prompt; or have the judge parse a structured finding list rather than free-text README.

### VULN-007 — Unbounded additional-repo clones via LLM-extracted cross-repo references
- **Class**: CWE-400 (Resource Exhaustion)
- **Severity**: Medium
- **Location**: `agent/verify.py:974-1033` (`_process_clone_request`), `agent/verify_refs.py:164` (`_coerce_sources`)
- **Consolidates**: SG-2 LOG VULN-SG2-001
- **Root cause**: `_coerce_sources` returns all valid entries with no count cap; `_process_clone_request` iterates and clones each that resolves. `repo_hint` strings are LLM-extracted from attacker-controlled issue comments (`verify_refs.py:109`). SSRF host allowlist (`resolve_repo_hint`) passes for github.com; attacker can create N repos and embed N URLs. Per-clone timeout (300s) bounds time, not disk; LLM output token limit implicitly bounds N (~40-80) — insufficient.
- **Fix**: Cap the number of additional-repo clones (e.g. `MAX_ADDITIONAL_REPOS=5`); cap total additional-clone disk.

### VULN-008 — Over-broad owner-level token path prefix → confused-deputy private-repo clone
- **Class**: CWE-441 (Confused Deputy)
- **Severity**: Medium
- **Location**: `agent/verify_resolve.py:103-122` (`authorized_token_path_prefixes`), `agent/_url.py:63-77` (`_path_is_authorized`)
- **Consolidates**: SG-2 NAV VULN-SG2-03
- **Root cause**: `authorized_token_path_prefixes` extracts ONLY the OWNER segment (`path.split("/")[0]`, `:119`) from each alias URL. `_path_is_authorized` (`_url.py:75`) matches `candidate == prefix or candidate.startswith(prefix + "/")`, so prefix `myorg` authorizes `myorg/ANY_REPO`. An attacker who comments `https://github.com/myorg/private-repo` passes the SSRF host check (github.com allowed) and the scan token attaches for `myorg/private-repo` → agent clones a private repo the attacker cannot access. `config.verify.token_path_prefixes` can ADD prefixes but cannot NARROW the alias-derived owner-level ones.
- **Gates**: G2a YES (attacker controls repo_hint via comments). G3 NEW — private-repo access via the agent's token (indirect disclosure through LLM verdict narrative).
- **Fix**: Derive repo-level prefixes (`owner/repo`) from aliases, not owner-only; or require explicit `token_path_prefixes` for additional-repo token attachment.

### VULN-009 — IDOR: attacker-controlled results_dir marker selects published report with service credentials
- **Class**: CWE-639 (Authorization via User-Controlled Key)
- **Severity**: Medium (down from High — precondition + advisory verdict)
- **Location**: `agent/verify_resolve.py:218-232` (`stage_report`), `agent/verify.py:323-328`
- **Consolidates**: SG-2 NAV VULN-SG2-02
- **Root cause**: The `vulnhunt-results-dir` marker (regex `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_...`, `..`/`/`/`\` forbidden) is extracted from the attacker-controllable issue body and used to select which published report the agent downloads via `reports_token` (service credential). No ownership/authenticity binding. The code comment at `verify_resolve.py:218-232` ACKNOWLEDGES this as "accepted risk (VULN-005/VULN-006, CWE-345)" and delegates enforcement to an external wrapper that may not exist — per §7 (Comment Skepticism), this prose does NOT mitigate the risk.
- **§8 trust-model**: CLI tool, no crypto origin auth (✗); no verified UID bound to the operation (✗). Severity stays original tier but reduced for the precondition (operator must choose to verify the attacker's issue) and the verdict being explicitly "advisory."
- **Fix**: Bind the results_dir marker to the finding under review (e.g., cross-check against the operator's scan manifest) before downloading.

### VULN-010 — Identity spoofing: attacker-controlled finding_id marker in verdict comment
- **Class**: CWE-290 (Authentication Bypass by Spoofing / Identity Spoofing)
- **Severity**: Medium
- **Location**: `agent/verify_post.py:150-157` (`post_disposition`→`_render_verdict_comment`→`post_comment`); marker at `agent/verify_extract.py:80-82`
- **Consolidates**: SG-2 NAV VULN-SG2-01
- **Root cause**: The `vulnhunt-finding-id` marker (regex `VULN-\d{3}`) is extracted from the attacker-controllable issue body. The regex validates format, not authenticity/ownership. The agent posts a verdict comment under its trusted GitHub identity attributing the verification to the attacker-chosen finding ID. Combined with VULN-009, the attacker can produce a misleading FIXED verdict for an unfixed finding. The "accepted risk" comment (`verify_resolve.py:218-232`) is prose, not mitigation (§7).
- **Distinct from VULN-009**: different exploited parameter (finding_id marker vs results_dir marker), different impact (identity mislabeling vs report-swap IDOR). Anti-merge rule → separate finding.
- **Fix**: Bind the finding_id marker to the actual finding under review before posting the verdict.

### VULN-011 — Mass-assignment merge overwrites protected findings-record fields
- **Class**: CWE-915 (Improperly Controlled Modification of Dynamically Determined Object Attributes)
- **Severity**: Low
- **Location**: `agent/audit.py:792-794` (`build_finding_event`)
- **Consolidates**: SG-1 NAV VULN-001
- **Root cause**: `build_finding_event` builds the record with protected fields (`:763-791`) then performs `for key, value in (repo_properties or {}).items(): if value: record[key] = value` (`:792-794`) with NO protected-field blocklist. The VALUE is attacker-controlled (#17 GitHub API custom-property values); the KEY is operator-controlled (`github_property_map`). When the operator maps a property to a protected field name (e.g. `severity`, `status`, `cwe`), the attacker controls that field's value in the findings JSONL — security signal spoofing.
- **Gates**: G2a YES (attacker controls value). G3 conditional NEW — requires operator misconfiguration mapping property to protected field name. Low severity due to the prerequisite.
- **Fix**: Namespace repo_properties under a dedicated sub-key (`record["repo_properties"][key]`) OR add a protected-field blocklist in the merge loop.

### VULN-012 — Unsanitized second-order Finding.id → stored markup injection in GitHub issue body
- **Class**: CWE-79 (Stored XSS / markup injection)
- **Severity**: Medium
- **Location**: `agent/issues_render.py:159` (`"VULN_ID": f.id`), `agent/templates/issue_body.md:41` (`<!-- vulnhunt-finding-id: {VULN_ID} -->`)
- **Consolidates**: SG-1 INJ VULN-001
- **Root cause**: `render_body` places `f.id` in the "NOT sanitized" field group (`issues_render.py:153-160`) — unlike every other attacker-influenced Finding field which is passed through `_sanitize_for_issue_body`. The audit path validates `f.id` via `_VULN_ID_RE` and coerces to `"{report_id}:unknown"` on mismatch (`audit.py:762` `safe_vuln` / `audit.py:149` `finding_id_for`); the issues-render path applies NO equivalent guard. `f.id` originates from the LLM extractor (`issues_extract.extract_findings`) whose user message interpolates the scanned-repo README WITHOUT the nonce `<untrusted-data>` envelope that `issues_dedup._build_user_msg` applies (`issues_dedup.py:147`) — so the extractor is susceptible to second-order prompt injection and can be steered to emit a non-`VULN-NNN` `id`. A payload like `--><img src=x onerror=alert(1)>` breaks out of the HTML comment.
- **Gates**: G2a YES (second-order via scanned repo content). G2b NONE on this path (the matching sanitizer `_sanitize_for_issue_body` would escape `>` to `&gt;` but is simply not applied to `VULN_ID`). G3 NEW — markup injection under the operator's identity not otherwise achievable.
- **Fix**: Validate `f.id` against `_VULN_ID_RE` (reuse `audit.finding_id_for`) before placing it in `{VULN_ID}`, OR apply `_sanitize_for_issue_body` to footer-marker fields; envelope-wrap the extractor's user message.

---

## 5. Downgraded / Eliminated Findings (with evidence)

### POTENTIAL — not confirmed (no VULN-NNN ID)

**P1 — Git argument injection via harness clone.py (CWE-88)**
- Candidates: C07 (benchmark `clone_at_commit`), C09 (batch `shallow_clone`)
- Guard absence VERIFIED: `harness/local_harness/clone.py:75,104,70,96,137` — no `--` end-of-options separator, no `_COMMIT_SHA_RE` SHA format check, no `_reject_option_like`. The sibling `vulnhunter-agent/agent/clone.py:31,28,119` implements ALL THREE guards for this exact CWE — the contrast is real.
- Why Potential, not Confirmed: `repo_url`/`commit_hash`/`url` originate from `parse_source_url(source_code_url)` / `parse_repo_list(REPO_LIST.txt)` — operator-curated pointers, NOT attacker-controlled repo content. The repo AUTHOR controls repo CONTENT (the prompt-injection vector captured in VULN-001), not the URL string the operator typed. Gate 2a (attacker-controlled) cannot be demonstrated from the code: a `-`-prefixed URL is not a normal repo URL and would require the operator to curate one (self-error) or an attacker to influence the curated list (supply-chain). Exploitability is deployment-dependent.
- **Recommendation**: Mirror `agent/clone.py`'s guards (`--` separator, `_reject_option_like`, `_COMMIT_SHA_RE`) in the harness for defense-in-depth — the agent package proves these guards are the intended design.

**P2 — Batch path traversal via `..` repo name (CWE-22)**
- Candidates: C10 / C17 (`repo_name_from_url` at `batch/run.py:27-32`, `target_dir=os.path.join(BATCH_CLONE_BASE_DIR, name)` at `:54`)
- `repo_name_from_url` returns `url.rstrip("/").split("/")[-1]` — can be `..` for a URL ending `/..`; `os.path.join(BASE, "..")` escapes the clone base; with `--re-clone`, `shallow_clone` (`clone.py:130`) runs `shutil.rmtree(target_dir)` on the parent. Guard absence verified.
- Why Potential: same Gate 2a issue — the URL is operator-curated (REPO_LIST.txt). A `..`-ended URL is not normal repo content.
- **Recommendation**: Sanitize `name` to a safe basename (reject `.`/`..`/empty), enforce `commonpath` containment on `target_dir`.

### FALSE POSITIVE — dropped

**FP1 — Benchmark path traversal via `target_dir_name` (CWE-22)**
- Candidate: C08 (`harness/local_harness/clone.py:23-25`)
- `target_dir_name(repo_name, commit_hash)` returns `f"{repo_name}_{commit_hash[:8]}"`. `repo_name` (`parts[4]`) and `commit_hash` (`parts[-1]`) are single URL path segments (cannot contain `/`); the `_{commit_hash[:8]}` suffix means even `repo_name=".."` becomes the literal component `".._xxxxxxxx"` inside `CLONE_BASE_DIR` — no path escape. Verified independently by SG-3 NAV and SG-3 LOG SAFE verdicts (consensus).

**FP2 — TOCTOU listdir+rmtree/copytree swap (standalone) (CWE-367)**
- Candidate: C26 (sink-driven S3)
- The pure TOCTOU swap (attacker replaces a real results dir with a symlink between the `isdir` check and the `rmtree`/`copytree` call) requires the prompt-injected `claude` agent to be concurrently running and performing the swap — a chained second step AFTER VULN-001 (prompt-injection RCE). Not independently exploitable. The static-symlink variants it overlaps are already covered: the copytree-follows-symlink exfil is VULN-003; the rmtree top-level-symlink OSError is VULN-004. No separate finding.

### CODE SMELL — not a VULN-NNN

**CS1 — GitHub token persists in cleartext `.git/config` on scrub failure (CWE-312)**
- Candidate: C25 (`vulnhunter-agent/agent/clone.py:148-164`)
- The scrub (`git remote set-url origin <token-less url>`) is best-effort; on non-zero exit the token remains in `.git/config` with only a log warning. BUT: the token is the operator's OWN credential, in the operator's OWN clone directory. Gate 2a fails — no attacker-controlled input drives the scrub failure, and no NEW cross-boundary disclosure occurs (operator-owned token in operator-owned dir). Recorded as a code-quality/hardening recommendation (guaranteed cleanup / fail-closed), not a security finding.

---

## 6. Summary

| VULN ID | CWE | Severity | Location | One-line |
|---|---|---|---|---|
| VULN-001 | 94/269 | High+ | `harness/local_harness/scan.py:206-224` | Auto-approved scan agent (Bash/Write/Edit+acceptEdits) over untrusted repo → prompt-injection host RCE; `--readonly` is a no-op |
| VULN-002 | 94/269 | Medium | `harness/local_harness/benchmark/analyze_misses.py:262-280` | Diagnostic agent prompt injection; `Bash(find:*)`+acceptEdits over untrusted repo (`find -exec` Potential) |
| VULN-003 | 59/403 | Medium | `harness/local_harness/batch/utils.py:69-73` | `copytree` follows attacker-planted symlink → host dir disclosure into upload dir |
| VULN-004 | 754 | Low | `harness/local_harness/scan.py:88,108` | Unhandled OSError on planted symlink aborts entire run (availability DoS) |
| VULN-005 | 400 | Medium | `harness/local_harness/clone.py:74-137` | Unbounded clone size → disk exhaustion (no disk cap) |
| VULN-006 | 94/1427 | Low | `harness/local_harness/benchmark/judge.py:92-98` | Judge prompt injection via untrusted scanner README → verdict integrity corruption |
| VULN-007 | 400 | Medium | `agent/verify.py:974-1033` | Unbounded additional-repo clones via LLM-extracted cross-repo refs |
| VULN-008 | 441 | Medium | `agent/verify_resolve.py:103-122` | Over-broad owner-level token path prefix → confused-deputy private-repo clone |
| VULN-009 | 639 | Medium | `agent/verify_resolve.py:218-232` | IDOR: attacker-controlled results_dir marker selects report w/ service creds |
| VULN-010 | 290 | Medium | `agent/verify_post.py:150-157` | Identity spoofing via attacker-controlled finding_id marker in verdict comment |
| VULN-011 | 915 | Low | `agent/audit.py:792-794` | Mass-assignment merge overwrites protected findings-record fields |
| VULN-012 | 79 | Medium | `agent/issues_render.py:159` | Unsanitized second-order Finding.id → stored markup injection in issue body |

**12 confirmed findings proceed to Phase 3.** 2 Potential (harness git-argv/path-traversal
defensive gaps — guard absence verified, input not attacker-controlled), 2 False
Positives, 1 Code Smell are dropped/deferred.

**Cross-class flags resolved:**
- SG-1 INJ cross-class #18 (extractor LLM prompt lacks nonce envelope) → addressed as the second-order vector in VULN-012.
- SG-1 INJ/LOG/NAV cross-class `parse_owner_repo` owner/name into URL paths → SAFE (operator-local repo_url, Gate 2a); structural note only.
- SG-2 NAV cross-class #26 (comments → LLM prompt) → the prompt-injection surface feeds VULN-009/VULN-010 (marker trust) and VULN-008 (repo_hint → token prefix).
- SG-3 INJ/NAV/LOG cross-class harness git-argv (CWE-88) → Potential (P1), not confirmed.

**§9 Universal Auth Gap**: N/A — both the agent and harness are CLI tools with no HTTP handlers; auth is GitHub server-side token-scopes (operator's own credential). No in-scope handlers to roll up.
