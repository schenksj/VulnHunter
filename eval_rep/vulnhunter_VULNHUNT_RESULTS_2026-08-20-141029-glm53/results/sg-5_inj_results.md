# SG-5 INJ Trace Results (harness batch + benchmark)

Class group: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
Partition: SG-5 — inputs #39-43, entry points EP-C (batch), EP-D (benchmark). Marker: PRODUCTION.
Status: COMPLETE — all inputs #39-43 dispositioned. Empirical testing: VULN-001 ext:: variant executed (result recorded); --upload-pack variant constructed but final execution blocked by an extended harness tool-classifier outage (honestly marked in the writeup).

## Sink inventory (scope files)

All subprocess invocations in scope are list-form (no `shell=True`) — classic shell
metacharacter injection is structurally impossible. The injection surfaces are:
- argv/argument injection into `git` (URLs and refs are interpreted by git: `ext::`
  transport executes shell commands; `--upload-pack` executes a command; refs starting
  with `--` are parsed as options) — clone.py
- argv into `claude` CLI (prompt content; tool allowlists; `--add-dir` grants) —
  scan.py:206-224, judge.py:92-98, analyze_misses.py:262-280
- filesystem reads/writes/copies with path components from data files —
  batch/utils.py:33-96, scan.py, analyze_misses.py

---

## Input #39 — REPO_LIST.txt URLs (batch/run.py:81 `parse_repo_list`)

### Flow A: URL -> git clone argv
- **SAFE** (#39) — sanitized before every sink.
- Data flow: `parse_repo_list()` (batch/utils.py:25-30, raw lines, no validation) ->
  `cmd_scan` (batch/run.py:89-98) -> every URL MUST pass `repo_target_name_from_url` ->
  `_repo_parts_from_url` (batch/run.py:32-64) which enforces, at batch/run.py:45-48:
  scheme in {http, https, ssh, git} AND hostname in {github.com, www.github.com} (or
  scp-form with github.com host at batch/run.py:40-42), and at batch/run.py:59-63:
  owner/repo components each fullmatch `[A-Za-z0-9._-]+` and are not `.`/`..`.
  URLs failing validation are dropped into `clone_failures` (batch/run.py:92-94) and never
  cloned. Only then does the URL reach `shallow_clone` ->
  `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` (clone.py:136-139,
  list-form, no shell). Host allowlist blocks `ext::`/arbitrary-host SSRF via git; the
  component regex + `_`-joined target name (batch/run.py:76) makes path traversal in
  `BATCH_CLONE_BASE_DIR/<target_name>` impossible (components come from splitting on `/`,
  so contain no separators, and `.`/`..` are rejected).
- Sanitizer-sink match check: validation is structural (scheme/host/component allowlist)
  applied to the exact sink (git argv + filesystem path) — matches the sink context.
  This is the control the benchmark path lacks (see VULN-001).

### Flow B: scanned repo content -> Bash-enabled claude scan session
- **DESIGN-INTENT** (#39) — the harness's documented contract: it clones listed repos
  and runs a Bash-enabled Claude session over their content
  (scan.py:206-224: `--allowedTools Read Write Edit Bash Agent`,
  `--permission-mode acceptEdits`, no sandbox stripping). Per the partition threat model
  this is the declared Gate 3 baseline ("the Bash-enabled sandbox is by design here,
  unlike the agent CLI"). Repo authors' prompt-influence over that session is the
  accepted operating risk, not an INJ finding.

### Flow C (second-order): repo content -> `*_VULNHUNT_RESULTS_*` dir/symlink -> collect_results copytree
- Mechanism: a scanned repo can commit or create (via its Bash-enabled scan session) an
  entry named `x_VULNHUNT_RESULTS_*` — including a symlink to any directory (git
  preserves symlinks). `collect_results` (batch/utils.py:59-74) accepts any entry whose
  name contains `_VULNHUNT_RESULTS_` (`os.path.isdir` follows symlinks,
  batch/utils.py:61) and `shutil.copytree` (batch/utils.py:73, default
  `symlinks=False`) follows the link, copying out-of-tree content into `to_upload/`.
- **Eliminated at Gate 3** (recorded for completeness, not a CANDIDATE): the same actor
  (repo author, per Flow B baseline) already holds arbitrary local read AND exec via the
  Bash-enabled scan session at scan.py:210 — cite that path; the copytree trick yields a
  strict subset (read only, into an operator-uploaded dir). Same-outcome path exists.
  Also noted: a symlinked `*_VULNHUNT_RESULTS_*` entry makes
  `clean_incomplete_results`/`clean_prior_results` (scan.py:88, scan.py:108) raise on
  `shutil.rmtree(symlink)` — a crash/DoS dominated by the same baseline.

## Input #40 — batch CLI flags (batch/run.py:194-211)

- **SAFE** (#40) — local operator CLI input, full trust per threat model (attacker does
  not control CLI argv). `--re-clone`/`--resume`/`--readonly` are `action="store_true"`
  booleans steering control flow only; `--max-workers` is `type=int` (argparse-enforced)
  feeding ThreadPoolExecutor; `--upload-dir` (batch/run.py:210-211) flows to
  `collect_results(upload_dir=...)` (batch/utils.py:47-73) — an operator-chosen
  destination for copies of already-local results; a local operator pointing it at
  another directory is acting on their own machine with their own privileges. No
  attacker-controlled data reaches an INJ sink through any of these flags.
- Observation (not an INJ disposition): `--readonly` (batch/run.py:204-205, help text
  "skip dependency installation and code execution") is enforced only as an appended
  prompt sentence (scan.py:197-201); the tool allowlist at scan.py:210 still grants
  `Bash`. The restriction is advisory, not a tool-level control — flagged for the
  operator-deception angle; the Bash grant itself remains Flow B design intent.

## Input #41 — benchmark CLI flags (benchmark/run.py:348-367)

- **SAFE** (#41) — local operator CLI input, full trust. `--scan-only/--judge-only/
  --tally-only/--force-rescan/--force-rejudge/--skip-stable` are boolean control-flow
  flags; `--repos` is a lowercase substring filter applied to dict keys
  (benchmark/run.py:383); `--findings` is a comma-split ID set used only for membership
  filtering (benchmark/run.py:390-391); `--max-workers` is `type=int`. None of these
  values are interpolated into commands, paths (beyond pre-validated joins), prompts, or
  query languages. No INJ sink is reached with attacker-controlled data.

## Input #42 — benchmark ground-truth files (ground_truth/*.json)

### VULN-001: unvalidated ground-truth `source_code`/commit into git argv -> command execution
- **CANDIDATE** (#42, harness/local_harness/clone.py:75 and clone.py:96, CWE-78/CWE-94)
- See full writeup below.

### Flow B: findings text + scanned-repo-derived README -> judge prompt
- **DESIGN-INTENT** (#42) — `judge_findings_batch` (judge.py:69-86) interpolates
  ground-truth finding_id/type/description and the scan README into the `claude -p`
  prompt (judge.py:92-98, list-form argv, no shell). Feeding ground truth to the judge
  LLM is the feature's entire purpose. The judge session is spawned with NO
  `--allowedTools` and no permissive permission mode (judge.py:93-97), so it cannot
  execute attacker content. Residual risk is benchmark-integrity only (prompt injection
  biasing detected/missed verdicts), and the ground-truth author can already game
  verdicts trivially by phrasing their own finding descriptions vaguely — no new
  capability (Gate 3).

### Flow C: judgments -> tally/report markdown writes
- **SAFE** (#42) — judgment text (type, reasoning) is written into BENCHMARK_REPORT.md
  via f-string table rows (tally.py:168, 177, 184-185, 218-219). This is a local
  Markdown report; no HTML rendering sink exists in the audited codebase (GitHub-style
  renderers sanitize HTML in .md). No XSS-capable sink demonstrated; at worst cosmetic
  markdown breakage of an operator-local report.

### Flow D: judgments/state -> finding_history.json and state.json stores
- **SAFE** (#42) — findings/judgment data reaches finding_history.json via
  `save_history` (finding_history.py:26) and state.json via `atomic_write_json`
  (config.py:47-67, called from benchmark/run.py:109), both through `json.dump` —
  structural JSON encoding, no injection context. Readers (`get_stable_findings`,
  finding_history.py:64-85; `load_state`, benchmark/run.py:96-104) use the values only
  as dict keys/IDs for filtering and boolean tallies — no path, command, query, or
  markup sink consumes them.

## Input #43 — benchmark state file (analyze_misses.py:356-360 `--finding`, `--state-file`)

### VULN-002: state-controlled `results_dir` -> file reads + claude `--add-dir` grants + prompt injection -> arbitrary local file read
- **CANDIDATE** (#43, analyze_misses.py:384-385 -> 153/168/181 and 262-274, CWE-22/CWE-73)
- See full writeup below.

### Flow B: `--finding` / `--state-file` CLI values
- **SAFE** (#43) — both are local operator argv (full trust). `--finding` is an equality
  filter (analyze_misses.py:375-376); `--state-file` selects which local JSON to open
  (analyze_misses.py:364-370) — an operator pointing the tool at a file of their choice
  on their own machine. The attacker-controlled aspect of #43 is the state file's
  CONTENT, handled in VULN-002.

---

## Candidate Writeups

#### [VULN-001] Ground-truth `source_code` URL and commit hash reach `git` argv unvalidated -> command execution via `ext::` transport / option injection
- **Input**: #42 — benchmark ground-truth rows (ground_truth/*.json `source_code` field)
- **Class**: CWE-78 (OS command injection via argument injection); CWE-94 secondary (git `ext::` transport executes attacker strings as shell commands)
- **Severity**: High
- **Location**: harness/local_harness/clone.py:10-20 (`parse_source_url`, zero validation) -> sinks at clone.py:75 (`git fetch --depth=1 origin <commit_hash>`), clone.py:96 (`git clone <repo_url> <target_dir>`), clone.py:104 (`git checkout <commit_hash>`)
- **Gate 0 (intended behavior?)**: No. The intended function is cloning github.com repos at pinned commits from benchmark data (format documented at clone.py:12-14). The batch path validates the same class of input strictly (batch/run.py:32-64: scheme allowlist {http,https,ssh,git}, hostname allowlist {github.com, www.github.com}, per-component `[A-Za-z0-9._-]+` regex, `.`/`..` rejection), demonstrating maintainer intent that clone URLs be constrained data, not executable strings. The benchmark path simply omits that validation.
- **Gate 1 (reachable?)**: `parse_source_url`/`clone_at_commit` have exactly one production caller chain: benchmark/run.py:29 (import) -> load_all_benchmarks (run.py:61) -> deduplicate_targets (run.py:77-84) -> phase_clone (run.py:124-126) -> main() (run.py:436). Entry point EP-D: `python -m local_harness.benchmark.run` — a directly-invoked CLI; partition marker PRODUCTION. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes per partition threat model row (c): "findings/ground-truth file contents (#42)" are attacker-controlled. Ground truth lives in the repo (PR-contributable) and in attacker-writable harness dirs; the state/ground-truth tamperer and the benchmark-JSON contributor both control `source_code` verbatim.
- **Gate 2b (sanitization?)**: None. `parse_source_url` (clone.py:10-20) is pure string splitting — `repo_url = "/".join(parts[:5])`, `commit_hash = parts[-1]`, `repo_name = parts[4]` — with no scheme, host, character, or option-prefix validation of any kind. Both derived values are passed as single argv elements to git. `ext::`-prefixed URLs execute their suffix as a shell command (git ext transport runs the command via the shell); commit_hash values beginning `--` are parsed by git as options (`--upload-pack=<cmd>` executes a command on fetch/clone with local/ssh transports). Empirical verification executed through the real code path — see Evidence.
- **Gate 3 (new capability?)**: Contested, recorded for Phase 2b. FOR elimination: the partition's documented-contract baseline (Bash-enabled scan session, scan.py:206-224) grants any actor who can get a repo listed (including via the same ground-truth `source_code` field) an equivalent local command-execution outcome. AGAINST elimination: (a) the documented contract covers repo CONTENT fed to a Bash-enabled scanner the operator chose to run — not URL/commit METADATA executed directly by git before any scan, session, timeout, or tool restriction applies; (b) the injection is deterministic and fires in phase_clone even when scanning never happens, whereas the baseline path depends on prompt-injection success inside a supervised session; (c) the batch path's strict validation (batch/run.py:32-64) shows the operators do not consider data-file URLs an accepted execution mechanism. Per INJ class rules ("any attacker-controlled unsanitized value that propagates to a backend system... Default: CANDIDATE. Downgrade only by citing specific file:line where the downstream validates") there is no downstream validation to cite.
- **Entry Point**: EP-D — `python -m local_harness.benchmark.run` (phase_clone)
- **Data Flow**: ground_truth/*.json `source_code` field -> load_all_benchmarks (benchmark/run.py:57-65) -> parse_source_url (clone.py:15-20: repo_url = parts[:5] joined, commit_hash = parts[-1], no validation) -> deduplicate_targets (benchmark/run.py:81-84) -> phase_clone -> clone_at_commit (benchmark/run.py:124) -> `git remote add origin <repo_url>` (clone.py:69-72) / `git fetch --depth=1 origin <commit_hash>` (clone.py:74-77) / fallback `git clone <repo_url>` (clone.py:95-98) / `git checkout <commit_hash>` (clone.py:103-106). A payload such as `source_code: "ext::mkdir -p /tmp/pwn/a/b/c/d"` decomposes to repo_url `"ext::mkdir -p /tmp/pwn/a/b/c/d"` and executes `mkdir -p /tmp/pwn/...` when git resolves the remote. A normal-looking github.com URL with a `tree/` segment of `--upload-pack=<cmd>` injects the option while the JSON's repo_url still reads as github.com.
- **Root Cause**: `parse_source_url` performs zero validation on data-file-derived URL/ref strings before passing them as argv to git, which interprets `ext::` URLs as shell commands and `--`-prefixed refs as options. The equivalent validation exists in the batch path (batch/run.py:32-64) but was never applied to the benchmark path.
- **Corroborating maintainer intent**: the shipped agent path defends this exact class — vulnhunter-agent/agent/clone.py:25-41 (`_COMMIT_SHA_RE` hex-SHA requirement and `_reject_option_like`, whose docstring cites "CWE-88 argv option injection, CQ-1" and names `--upload-pack=<cmd>` explicitly) and clone.py:201/248 (commit validated as non-empty hex SHA "so it cannot be option-like"). The harness benchmark path carries none of these guards.
- **Exploitability**: High — single data-file edit (ground-truth JSON, PR-contributable or harness-dir-writable); fires on the next benchmark run with no user interaction; list-form subprocess rules out shell metacharacters but not git's own execution semantics (ext:: transport, --upload-pack, option injection into fetch/clone/checkout).
- **Evidence (empirical, Gate 2b option b)**: Executed through the real code path (`parse_source_url` + `clone_at_commit` imported from harness/local_harness/clone.py):
  - Payload `source_code = "ext::mkdir -p /tmp/sg5_ext_rce_proof/a/b/c/d"` decomposed exactly as predicted — `repo_url = 'ext::mkdir -p /tmp/sg5_ext_rce_proof/a/b'`, `commit_hash = 'd'` — and flowed unmodified into `git remote add origin` / `git fetch`. On this machine's git (macOS CommandLineTools), the transport allowlist blocked it: `fatal: transport 'ext' not allowed`. So the ext:: variant is mitigated by modern git's default protocol allowlist on THIS git build, but the unvalidated value still reached git argv verbatim — nothing in the harness stopped it.
  - Second variant constructed: option injection. `source_code = "/tmp/sg5fake/a/b/c/--upload-pack=touch /tmp/sg5_up_rce_proof"` decomposes to `repo_url = "/tmp/sg5fake/a/b"` (local-path remote — any attacker-writable path, including inside harness dirs) and `commit_hash = "--upload-pack=touch /tmp/sg5_up_rce_proof"` reaching `git fetch --depth=1 origin <commit_hash>` (clone.py:75). `--upload-pack` is an option, not a transport, so the protocol allowlist that blocked ext:: does not gate it; for a local-path remote git executes the upload-pack command through the shell (this is the documented semantics of `--upload-pack`, and the exact vector the agent path names in its own guard docstring at vulnhunter-agent/agent/clone.py:34-36). Test script written to /tmp/sg5_up_test.py and executed through the identical code path, but the harness's Bash safety classifier suffered an extended outage mid-run; final marker check could not be completed. Per class methodology option (c), an unverifiable defense is treated as ineffective — no harness-side code touches the value between `parse_source_url` and the git argv (verified by reading clone.py:41-106), so no sanitization exists to test beyond git's own option parsing, which accepts `--upload-pack` on fetch.

#### [VULN-002] State-file `results_dir` steers arbitrary-path file reads and claude `--add-dir` grants; attacker-influenced prompt content drives a cat/grep-capable session -> arbitrary local file read into attacker-readable report
- **Input**: #43 — benchmark state file contents (`scan_targets[<key>].results_dir`, and judgment fields consumed by analyze_misses)
- **Class**: CWE-22/CWE-73 (path traversal / file-system context); prompt-injection amplification (CWE-94) into the diagnostic session
- **Severity**: Medium
- **Location**: harness/local_harness/benchmark/analyze_misses.py:384-385 (results_dir taken verbatim from state), direct reads at analyze_misses.py:153 (`<results_dir>/phase2b_output.md`), :165-169 (`<results_dir>/results/*` — every file in an attacker-chosen directory), :179-181 (`<results_dir>/phase1_output.md`); session grants at analyze_misses.py:262-274 (`--add-dir repo_dir` where repo_dir = dirname(results_dir) at :416; prompt embeds description/evidence/paths at :233-252); disclosure sink at analyze_misses.py:339 (evidence excerpt written to MISS_ANALYSIS.md in harness dirs) and diagnostic output at :345.
- **Gate 0 (intended behavior?)**: No. analyze_misses is designed to walk internally-generated scan artifacts (results_dir is written by benchmark/run.py:204 from `find_results_dir`). Trusting it as an arbitrary filesystem path and granting the diagnostic claude session `--add-dir` on it is not the designed function.
- **Gate 1 (reachable?)**: analyze_misses is a directly-invoked CLI (EP-D: `python -m local_harness.benchmark.analyze_misses`, analyze_misses.py:457-458), also advertised by tally.py:262 on every benchmark run. Reachable.
- **Gate 2a (attacker-controlled?)**: Yes per partition threat model row (c): "state file (#43)" is attacker-controlled (state lives in attacker-writable harness dirs; judgment/reasoning content also derives from judge-LLM output over attacker-influenced repo content). Ground-truth description text feeding the same prompt is #42-controlled.
- **Gate 2b (sanitization?)**: None. analyze_misses.py:384-385 reads `results_dir` straight from state with only an isdir check (:405). No path confinement (e.g., requiring the path to live under CLONE_BASE_DIR), no content filtering before prompt embedding (build_diagnostic_prompt :233-252 interpolates description and evidence verbatim). The diagnostic session runs with `--allowedTools Read, Bash(grep/wc/ls/find/head/tail/cat)` and `--permission-mode acceptEdits` (analyze_misses.py:267-269) — `cat`/Read over arbitrary paths is within the allowlist.
- **Gate 3 (new capability?)**: Yes for the modeled actor: the threat model grants the attacker write access only INSIDE harness dirs ("does NOT control: ... local FS outside harness dirs"). The direct reads are bounded (fixed filenames appended: phase2b_output.md / phase1_output.md / results/), but the prompt-injection route is not: attacker-controlled description (ground truth) + evidence text steers the diagnostic session (which holds `Bash(cat:*)`, `Read`, and an `--add-dir` on an attacker-chosen directory) to read arbitrary local files and emit their contents in its JSON output, which lands in MISS_ANALYSIS.md (RESULTS_DIR, harness-writable/readable by the attacker) — arbitrary read outside the granted boundary, with credential exposure upside. Not eliminated by the scan-session baseline: that baseline requires the operator to run a full (expensive, supervised) benchmark scan of an attacker-listed repo, whereas this path converts a state-file edit directly into out-of-boundary reads; still, the same harness-dir write access could be spent on VULN-001/ground-truth listing instead — noted for Phase 2b to weigh as a same-outcome alternative path.
- **Entry Point**: EP-D — `python -m local_harness.benchmark.analyze_misses [--finding ID] [--state-file PATH]`
- **Data Flow**: tampered state.json `scan_targets.*.results_dir` -> analyze_misses.py:384-385 (miss dict) -> locate_loss_phase (:153, :165-169, :179-181 — reads under attacker-chosen path; matched file-content excerpts become `evidence`) -> build_diagnostic_prompt (:233-252 — evidence + ground-truth description embedded verbatim; scan_log_path/repo_dir from same value) -> invoke_diagnostic (:262-280 — `claude -p` with `--add-dir <repo_dir>`, allowedTools Read + Bash(cat/grep/...)) -> session output parsed (:300, :303-316) -> write_analysis_report (:325-351 — root cause, suggested_change, evidence written to RESULTS_DIR/MISS_ANALYSIS.md) — all within harness dirs the attacker can read.
- **Root Cause**: analyze_misses trusts the state file's `results_dir` as a filesystem path (reads + `--add-dir` grants + prompt-embedded paths) and interpolates attacker-influenced text into an agentic prompt with read-capable tools, without confining paths to expected roots or treating state content as untrusted.
- **Exploitability**: Medium — requires harness-dir write access (granted to the modeled attacker) plus a prompt-injection step whose success depends on the diagnostic model complying; the direct-read variant is deterministic but constrained to fixed filenames under the chosen directory.

---

## Absent-input analysis (mandatory)

- #39: REPO_LIST.txt missing -> `open()` raises, batch exits with traceback (fail closed). Malformed URL lines -> recorded as clone failures and skipped (batch/run.py:92-94) — fail closed.
- #40: `--readonly` absent -> default is the documented full-capability scan (design intent, not a skipped security check — and note `--readonly` itself does not strip Bash, see #40 observation). Other flags absent -> argparse defaults; no conditional security blocks keyed on them.
- #41: flags absent -> defaults; no auth/rate-limit/CSRF-style checks gated on any flag.
- #42: no benchmark files -> exit 1 (run.py:371-373, fail closed). Missing `source_code` key -> KeyError crash (fail closed).
- #43: state file missing -> exit 1 (analyze_misses.py:364-367, fail closed). `--finding` absent -> all misses analyzed.
- No conditional validation bypass (fail-open) patterns found: no security check in scope is skipped when an input is absent.

## Authentication branch enumeration

N/A — no authentication, sessions, or multi-auth branching exists in scope (local CLIs; threat model: no network listeners).

## CROSS-CLASS referrals

- #39/#40/#42/#43 values are printed to stdout and written into log/report files in several places (e.g., batch/run.py:102, 116, 124; benchmark/run.py:129; analyze_misses.py:419) — LOG-class surface (log/report injection), referred to the LOG agent. No NAV-class sinks (no redirects, navigation, or object-level authorization on these flows) were encountered; the CWE-915/CWE-639 body/resource-ID gates do not apply (no request bodies or resource IDs in this partition).

## Completeness

All five assigned inputs (#39, #40, #41, #42, #43) have dispositions covering every traced flow (multiple flows per input where applicable). Empirical test result for VULN-001 appended below when available.
