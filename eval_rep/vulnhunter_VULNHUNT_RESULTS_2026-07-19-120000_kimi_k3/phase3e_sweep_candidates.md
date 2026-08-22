# Phase 3e: Sweep-candidate verification — verdicts and fix strategies

Pipeline applied to the three sweep candidates from phase3d_output.md
("Sweep candidates pending the full pipeline") per phase2b_verify.md
(Gates 0/1/2a/2b/3) → phase 3a PoC → phase 3b exploit test → phase3c_fixes.md.
Read-only audit: no exploit tests were executed; exploit-test verdicts are
static-trace assessments marked NOT RUN. IDs assigned sequentially after
VULN-017 in sweep-candidate order.

## Verification table

| Candidate | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| CANDIDATE-SWEEP-1 (RC-5) | Yes | Yes — `--no-scan --issues` flow, __main__.py:986-997 → issues_remote_report.py:140-152 | No — `RESULTS_DIR_NAME` explicitly in the NOT-sanitized group, issues_render.py:153-160 | Yes — Medium (matches VULN-005 impact class) | 2/2 sinks (footer comment issue_body.md:42; second-order `_build_report_url` issues_render.py:68-89 → issue_body.md:36) | **CONFIRMED → VULN-018 (Medium, CWE-79)** |
| CANDIDATE-SWEEP-2 (RC-11) | Yes | Yes — publish.py:343 runs on every scan+publish | N/A — fails Gate 2a: no attacker-controlled input reaches the sink | N/A | 1/1 call site (`shutil.copytree` in publish.py; publish flow has exactly one consumer) | **FALSE POSITIVE** |
| CANDIDATE-SWEEP-3 (RC-11) | Yes | Yes — `--no-scan --issues` flow, __main__.py:997,1022 → issues_extract.py:195-198 | No — zero `is_symlink` screening in agent/ (grep: no matches); `is_file()`/`read_text()` follow symlinks | Yes — Medium (LLM-mediated exfil, lossier than VULN-011's deterministic copy) | 1/1 sink (read_text at issues_extract.py:198; `download_named_report` verify twin already covered by VULN-011's fix) | **CONFIRMED → VULN-019 (Medium, CWE-59)** |

## CANDIDATE-SWEEP-1 → VULN-018 (CONFIRMED, Medium, CWE-79)

Unsanitized `RESULTS_DIR_NAME` footer field → issue body HTML injection on the
`--no-scan --issues` flow.

**Gate evidence:**
- **Gate 0 (attacker model):** publish-dest write access is an established
  attacker capability (VULN-011 threat model). An attacker commits a directory
  under `<owner>/<repo>/` whose basename matches `*VULNHUNT_RESULTS*`, sorts
  last (`~`-prefix beats alphanumerics), and contains `-->` + live HTML. Git
  pathnames permit every required character.
- **Gate 1 (reachability):** `download_latest_report` (issues_remote_report.py
  :140-152) selects it via `max(candidates, key=lambda p: p.name)`; basename
  flows verbatim to `ExtractedReport.results_dir_name` (issues_extract.py:293).
- **Gate 2a (attacker-controlled input):** the directory basename — attacker-
  authored in the dest repo.
- **Gate 2b (defenses):** none. issues_render.py:153-160 documents the field
  group as "NOT sanitized"; no shape regex anywhere on the rglob→max path.
  GitHub-side sanitization not counted (VULN-005 precedent).
- **Gate 3 (sink):** `<!-- vulnhunt-results-dir: {RESULTS_DIR_NAME} -->`
  (issue_body.md:42); `-->` closes the comment, payload renders live; POSTed
  under operator identity (issues.py:961-976). Second-order: raw basename in
  `_build_report_url` (issues_render.py:86-88) corrupts the report link at
  issue_body.md:36.
- **Distinct from VULN-005** per anti-merge rule: different exploited field
  (directory basename vs Finding.id), different delivery (publish-dest write
  vs two-hop LLM steering).

**Artifacts:** `poc/VULN-018_results_dir_name_issue_body_injection.md`;
`exploit_tests/test_vuln_018_results_dir_name_issue_body_injection.py`
(NOT RUN — static-trace PASS: render is deterministic substitution and the
field is verbatim-interpolated).

**Fix strategy:** Validate the candidate directory basename at the download
boundary with a strict identifier shape (`^[\w.-]+$` — matches the legitimate
`<repo>_VULNHUNT_RESULTS_<timestamp>` class; rejects spaces, `<`, `>`), and
pass `RESULTS_DIR_NAME` through `_sanitize_for_issue_body` at render like
every sibling field.
**Files to change:** `vulnhunter-agent/agent/issues_remote_report.py:140-152`
(shape-reject non-matching basenames in the candidate filter),
`vulnhunter-agent/agent/issues_render.py:160` (move `RESULTS_DIR_NAME` into
the sanitized group at :136-152); defense in depth: URL-encode the segment in
`_build_report_url` (issues_render.py:68-89).
**Why this works:** a basename that cannot contain `-->`, whitespace, or HTML
metacharacters kills both the comment-breakout and the URL-corruption channel
at the boundary; the render-layer sanitize covers any future producer of
`ExtractedReport.results_dir_name` that skips the download gate (root-cause
fix at the choke point, plus defense in depth).

## CANDIDATE-SWEEP-2 → FALSE POSITIVE (eliminated)

`publish.py:343` `shutil.copytree(results_dir, target)` follows symlinks —
but no attacker-controlled input ever reaches the sink as a symlink.

**Elimination reasoning (Gate 2a fail):**
1. The publish flow copies ONLY the locally-produced scan results dir:
   `publish_results` is invoked under `if scan and publish`
   (__main__.py:938-946) with `results_dir` returned by `run_vulnhunt`
   (__main__.py:910). The `--no-scan` download path never publishes.
2. That results dir is freshly created by the orchestrator itself:
   `_compute_results_dir` (runner.py:565) + `results_dir.mkdir(exist_ok=False)`
   (runner.py:618) — real directory, timestamped name unpredictable to the
   attacker, created inside the clone.
3. Pre-planting a `*VULNHUNT_RESULTS*` entry (including a symlink to an
   external dir) in the attacker-controlled source repo is rejected by
   `_check_no_prior_results(clone_dir)` (runner.py:611; PriorResultsError,
   runner.py:535-537).
4. The only writer of dir CONTENTS is the scan LLM, whose default tool
   allow-list is Read/Grep/Glob/Write/Edit with `read_only=True`
   (runner.py:505-506, 527-533). None of those tools can create a symlink —
   Write/Edit produce regular files. Symlink creation requires
   `--enable-bash`, an explicit operator opt-in that already grants the
   steered scan LLM arbitrary code execution; at that point direct file read
   + content-write into the report exfiltrates without any symlink, so the
   copytree symlink mechanism adds zero attacker capability.
5. Contrast with VULN-011 (CONFIRMED): there, copytree copies an
   ATTACKER-AUTHORED downloaded tree (verify staging from the publish dest).
   Here, copytree copies operator-produced output. The shared root cause
   (copytree follows symlinks) is only a vulnerability when the copied tree
   is attacker-writable — for publish.py:343 it is not.

Recorded as residual hardening, not a finding: `shutil.copytree(...,
symlinks=True)` or a pre-copy symlink walk on results_dir would be cheap
defense in depth against future scan-tool changes.

## CANDIDATE-SWEEP-3 → VULN-019 (CONFIRMED, Medium, CWE-59)

Symlinked `README.md` in the publish dest is followed into the extractor
prompt on the `--no-scan --issues` flow → operator-local file read with
LLM-mediated exfil into attacker-visible issue bodies.

**Gate evidence:**
- **Gate 0:** publish-dest write access (established, VULN-011 model).
- **Gate 1:** `download_latest_report` (issues_remote_report.py:112-131)
  checkouts materialize git symlinks as symlinks; selected dir flows to
  `extract_findings` (__main__.py:997,1022).
- **Gate 2a:** the symlink itself — attacker-committed to the dest repo.
- **Gate 2b:** none. `(p / "README.md").is_file()` (issues_remote_report.py
  :143) FOLLOWS symlinks, so the planted link passes the validity check;
  `read_text()` (issues_extract.py:198) follows it again and reads the
  target. Grep for `is_symlink|symlink` across `agent/` returns zero matches
  — no screening exists anywhere.
- **Gate 3:** full target-file content interpolated verbatim into the
  extractor LLM user message (issues_extract.py:200-206); extractor output
  fields render into issue bodies (issues.py:961-976) on the attacker-visible
  source repo. The render sanitizer escapes markup but preserves text, so
  quoted file content survives.
- **Severity:** Medium — same file-read primitive as VULN-011 (High) but the
  exfil channel is LLM-mediated and lossy (the model must volunteer target
  bytes into schema-constrained finding fields), not a deterministic copy.
- **Distinct from VULN-011** (sink: copytree→staged report on verify flow)
  and **from VULN-006** (same lines 195-198 but CWE-400 unbounded read/DoS,
  not CWE-59 link following) per anti-merge rule.

**Artifacts:** `poc/VULN-019_symlinked_readme_extractor_prompt.md`;
`exploit_tests/test_vuln_019_symlinked_readme_extractor_prompt.py`
(NOT RUN — static-trace PASS: both `is_file` and `read_text` follow symlinks
by default and no screening exists).

**Fix strategy:** Screen the downloaded tree for symlinks before accepting
it: after checkout, walk the matched report directory and raise
`RemoteReportError` if ANY entry is a symlink (same gate as the VULN-011 fix —
one screening helper shared by `download_latest_report` and
`download_named_report`); as defense in depth, reject a symlinked README at
the extract boundary (`readme.is_symlink()` → FileNotFoundError) before
`read_text`.
**Files to change:** `vulnhunter-agent/agent/issues_remote_report.py:140-152`
(post-checkout symlink screening of the matched tree),
`vulnhunter-agent/agent/issues_extract.py:195-198` (`is_symlink()` guard on
the README before read).
**Why this works:** no symlink survives to the read, so no out-of-tree
operator file (cloud credentials, SSH keys, broker tokens) can cross into the
extractor prompt and onward into public issue fields; sharing the screen with
the VULN-011 fix closes the whole RC-11 class at one choke point rather than
per call site.
