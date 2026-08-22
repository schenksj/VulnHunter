# SG-7 LOG (Logic/Crypto) Trace Results — Partition SG-7

- **Agent**: LOG class group (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow)
- **Input assigned**: #39 — CLI args to `vulnhunter-fix/scripts/*.py` (argparse `--repo-root`, `--results-dir`, `--diff`, `--body`, `--branch`, `--base`, ...). Trust: local (requires shell on operator workstation). File *contents* selected by those args traced as 2nd-order scan output per the SG-6/SG-7 threat model.
- **File scope**: all 24 scripts listed in `partitions/sg-7_data.md` (every one read in full). `run-gates.py`, `preflight.py`, `build_graph.py`, `sweep-root-causes.py`, `parse_results.py`, `worktree-reset.py`, `_skill_bootstrap.py`, and `vulnhunter_fix/graph/config.py` were read for data-flow context only (they belong to other partitions).
- **Class-group fit note**: Python-only scope → prototype pollution N/A. No rate limiters, caches, credential/policy generators, threads, or async dispatch exist in scope → those LOG subclasses have no sinks here. Deserialization is `json.loads`/`jsonschema` only (no object reconstruction). Integer arithmetic is on Python bigints (no overflow). Crypto primitives in scope: `hashlib.sha256` only (strong).

---

## Inventory dispositions

### CANDIDATE

#### [VULN-001] Quadratic per-match rescan in severity-mask gate (algorithmic complexity DoS)
- **Input**: #39 — path(s) passed to `check-severity-mask.py <path> [...]`; the file *contents* (PR body / issue body, 2nd-order scan output) are the tainted data.
- **Class**: CWE-407 (Uncontrolled Recursion/Algorithmic Complexity) / CWE-400 (Resource Exhaustion) — LOG class group (ReDoS/complexity family).
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/check-severity-mask.py:64-85` (`_matches_safe_phrase`), invoked per match at `check-severity-mask.py:93-94`.
- **Gate 0 (intended behavior?)**: Scanning bodies for masked severities is the designed function; the superlinear re-scan (full-text lowercase copy + 5 full-text `find` scans *per match*) is an implementation defect, not a design choice.
- **Gate 1 (reachable?)**: Production-reachable. `run-gates.py:163-167` routes Gate 1 (`gate1_severity_mask`) to this script and `run-gates.py:208-215` lists it in `REQUIRED_GATES`; `_build_gate1_invocations` (run-gates.py:52-56) passes the PR body and issue body paths. Also documented as Gate 1 in `references/severity-mask-rule.md:3`.
- **Gate 2a (attacker-controlled?)**: Path = local CLI arg (#39). Content = PR/issue bodies. PR bodies are rendered by the fix workflow from scan-derived finding text (root causes, data flows quote target-repo code — 2nd-order attacker-influenced per the partition threat model); issue bodies in in-place mode are harvested from GitHub and were written by the scanner. Control is 2nd-order and LLM-mediated — constrained, but the threat model explicitly directs tracing file contents as 2nd-order scan output.
- **Gate 2b (sanitization?)**: None. `scan()` (line 88-102) does `path.read_text()` with no size cap, then for **each** `CRITICAL_RE` match calls `_matches_safe_phrase`, which (a) re-lowercases the **entire** text per call (`text.lower()` at line 73) and (b) runs up to 5 `str.find` scans each restarting from offset 0 (lines 76-84). No memoization, no match-count cap, no body-size limit anywhere in the path.
- **Gate 3 (new capability?)**: An adversarial body of `critical ` repeated (word boundaries required so `\bcritical\w*` yields one match per token) makes cost O(k·B): ~125k matches in a ~1.1 MB body → >10^11 char operations → minutes-to-hours of CPU. Via `run-gates.py` the 60 s timeout (run-gates.py:231, 238-241) fires → rc=-1 → delivery blocked (fail-closed workflow DoS); invoked directly (skill Bash), it hangs until the Bash timeout. The 2nd-order attacker (malicious scanned repo steering finding text) cannot otherwise consume operator CPU; the local-arg attacker gains nothing they lack (self-DoS).
- **Entry Point**: `/vulnhunter-fix` skill delivery phase — `run-gates.py --pr-body ... [--issue-body ...]` → Gate 1; or direct Bash invocation per skill prompts.
- **Data Flow**: #39 CLI path → `check-severity-mask.py:110-111` `scan(Path(arg))` → `:91` `read_text()` (no cap) → `:93` `CRITICAL_RE.finditer(text)` → per match `:94` `_matches_safe_phrase(text, ...)` → `:73` `text.lower()` (full copy per match) + `:78` `text_l.find(phrase_l, idx)` × 5 phrases × k matches → O(k·B) CPU + O(B) allocation per match.
- **Root Cause**: `_matches_safe_phrase` restarts a full-text scan (and a full-text `lower()`) for every regex match instead of precomputing the safe-phrase spans once (or intersecting two linear `finditer` passes).
- **Exploitability**: Constrained by the 2nd-order path — the body must contain ~10^5+ space-separated `critical` tokens to bite; LLM-generated reports make that hard (but root-cause/data-flow sections do embed attacker-controlled repo text verbatim). Realistic worst case is a stalled/timed-out gate, not a crash. Low severity.
- **Fix sketch**: Compute `text_l = text.lower()` once in `scan()`; collect all safe-phrase spans in one linear pass into an interval list; test each CRITICAL_RE match against that list (or sort both match lists and merge). Optionally cap input size.

### CROSS-CLASS

- **CROSS-CLASS (input #39, sink `vulnhunter-fix/scripts/validate-verification.py:100-106`, suspected class: NAV, CWE-22)** — PR-body citation paths are joined to the worktree and opened with no confinement. `CITATION_RE` (`:49`, `\(([^:()]+):(\d+)\)`) captures the file part from a PR-body table cell; `_extract_citations` (`:95-96`) feeds it to `_check_citation_exists` (`:99-107`), where `p = worktree / file` (`:100`) accepts `../` segments *and* absolute paths (`Path("/wt") / "/etc/passwd"` → `/etc/passwd`), then `p.open()` (`:104`) counts lines. A citation like `(../../etc/hosts:2)` or `(/etc/passwd:5)` "resolves" outside the worktree, so REQ-GRA-012's "cited files exist at the worktree path" guarantee is bypassable (LOG-relevant consequence: fabricated citations pass the delivery gate; disclosure is limited to a file-existence/line-count oracle). PR body is 2nd-order scan output; worktree path itself is local arg #39. No sanitizer between source and sink.
- **CROSS-CLASS (input #39, sink `vulnhunter-fix/scripts/check-scope.py:55-58`, suspected class: INJ)** — `--repo-root`, `--branch`, `--base-ref` values flow into a `git` subprocess argv (`[git, "-C", repo_root, "diff", "--name-only", f"{base_ref}...{branch}", "--"]`). No shell, and `_looks_like_ref` (`:39`, `:42`) rejects leading `-`, so practical injection is limited — but note the `..` rejection at `:25` is **vacuous** (`".. not in value.split('..', 1)[0]"` — the prefix before the first `..` can never contain `..`), so range-like refs (e.g. `foo..bar`) pass validation. Consequences I traced fail closed (invalid revision → `CalledProcessError` → rc 2), so no demonstrated impact; flagged for INJ diligence.
- **CROSS-CLASS (input #39, sink `vulnhunter-fix/scripts/check-committed-test-naming.py:55-57` (also `:80`, `:117`), suspected class: INJ)** — `--repo-root` and `--base` flow into `git` argv (`rev-parse --verify --quiet <cand>`, `diff ... f"{ref}...HEAD"`). Unlike check-scope.py, `--base` gets **no leading-dash validation** (no `_looks_like_ref` equivalent), so an option-shaped value reaches `git rev-parse` as an option. Every option-shaped value I traced ends in a git error → rc 2 (fail closed); argv-list form, no shell. No demonstrated command execution — flagged for INJ diligence.

### SAFE (input #39 — LOG-class sinks only)

- **validate-finding.py / validate-fix-plan.py / validate-result.py / validate-triage.py** — #39 path arg only reaches `json.loads` + `jsonschema` validation and stderr diagnostics. No deserialization of untrusted bytes into objects, no crypto, no unbounded allocation beyond reading the artifact (workflow-generated). Regex-free. Safe.
- **validate_findings_draft.py** — shape checks with anchored linear regexes (`^VULN-\d{3}$`, `^CWE-\d+$`); no LOG sinks. Safe.
- **validate_pr_body.py** — `_CLOSE_KEYWORD_RE` linear; issue-list arg type-validated (`isdigit`). Safe.
- **check-body-completeness.py** — heading/section checks use anchored, linear regexes; `_mask_fences` is a single O(n) pass (`list(text)` is a constant-factor memory amplification, bounded by body size which the workflow itself generates). No crypto/race/overflow sinks. Safe.
- **check-idempotency.py** — two anchored linear marker regexes. Safe.
- **anti-merge-check.py** — pure int arithmetic on Python bigints (no overflow possible); negative counts explicitly rejected (`:52-60`, the documented 12-seg S5 fix); `files_split == 0` maps to ratio 1.0 (blocks). Fail-closed. Safe.
- **cluster_score.py** — linear scoring/sort; `int(count)` on JSON values at worst raises (fail-closed crash). Safe.
- **compute-completeness-tier.py** — diff text matched against a fixed set of linear regexes (no nested quantifiers/overlap); no allocation sized by input. Safe.
- **crypto-trust-chain-checkers.py** — all patterns applied to the diff are linear (`\b`-guarded token matches, fixed alternations, fixed bit-size enumerations); the hand-rolled YAML parser (`_load_yaml_flat`) reads only the skill's **bundled** reference YAMLs (operator-owned, not attacker-controlled); every checker defaults to denial ("no approved algorithm identifier found", `:241`) — fail-closed. The script's regexes like `\s{2,}#\s` (`:73`) have O(n²) pathological forms but only over trusted reference-file lines. Safe.
- **prompt-lint.py** — `--prompts-dir` arg only selects files for substring checks. Safe.
- **pr-body-check.py** — subprocess argv is fully static (`pytest --tb=no -q --cov...`, `:53-60`); the `--body` arg only selects a file whose content is parsed with linear regexes. No attacker data reaches the command. Safe.
- **parse-tier-judgment.py** — `json.loads` + `jsonschema`; `SIDECAR_RE` (`:37-40`, lazy `.*?` with DOTALL) is O(m·n) worst case with m = occurrences of the literal `<!--TIER_JUDGMENT_SIDECAR:` prefix, but input is tier-judgment LLM output (bounded, self-produced) — noted below, not a candidate. Safe.
- **issue_intake.py** — marker regexes anchored and linear; `compute_vulnfix_key` uses SHA-256 (strong algorithm) — see DESIGN-INTENT. Safe.
- **language-detect.py** — walks the target repo via the shared permission-guarded walker; suffix counting is linear in file count. Walking a repo the operator chose to scan is the tool's designed function (Gate 0); walker internals (`vulnhunter_fix/graph/config.py:96`) belong to another partition. No symlink-loop/file-count cap is enforced *here*, but none is in this file's control. Safe for LOG sinks in this file.

### DESIGN-INTENT

- **Input #39 → issue_intake.py:183-193** — `compute_vulnfix_key` returns `hashlib.sha256(f"{location}|{primary_cwe}|{root_cause}").hexdigest()[:16]`. SHA-256 is an approved algorithm; the 16-hex-char (64-bit) truncation is the documented cross-tool idempotency *marker* format (docstring: "Same definition vulnhunter, verify, vulnhunter-fix and parse_results all use"), not a credential or capability token. Theoretical collision/forgery of a dedup marker by a 2nd-order attacker (offline hash work, impact = one conflated finding in an operator-reviewed report) does not cross a trust boundary. Design intent; no fix required for LOG class.

### NO-MATCH (input #39)

- **heading-sync-lint.py, safe-phrase-sync-lint.py, worker-preamble-sync-lint.py** — accept **no CLI arguments**; they read only the skill's own bundled templates/prompts/scripts. Input #39 never reaches them, and no other attacker-reachable input exists in these files. (Their `<!--.*?-->` DOTALL-lazy regexes have quadratic pathological forms but only over operator-owned bundled files.)
- Additionally, within the reached files, there are **no sinks** for: race conditions (one-shot CLI processes, no shared state, no check-then-act across trust boundaries), cache isolation (no caches), credential/policy scope (no artifact generation), rate-limit counters (none), integer overflow (Python bigints), prototype pollution (not JS), insecure TLS config (no network calls in scope), CWE-532 secrets-in-logs (grep for password/token/secret/key in log/print calls: only hit is a *detection regex* at crypto-trust-chain-checkers.py:256; all body-derived diagnostic output uses `!r` repr-escaping, e.g. check-severity-mask.py:101, which neutralizes terminal escape injection).

---

## Absent-input analysis (mandatory)

Input #39 gates security-critical decisions only via argparse presence checks and optional flags. Verified fail-closed behavior when inputs are omitted/null:

- All required args use `argparse` `required=True` / exact-arity checks → omission exits non-zero (usage error), never a silent pass.
- `validate-verification.py` without `--sidecars-dir` → sidecar `None` → any column-7 "yes" cell fails (`:155-156`, explicitly hardened per the in-file comment at `:270-281`); without `--result` → `routed` empty → strict match fails (`:208-217`). Fail closed.
- `run-gates.py` (context, other partition) without `--result` → `GateInputError` rc 2; required gates contributing zero invocations → rc 1 (`:300-311`).
- `anti-merge-check.py` without `--test-files-*` → only the stricter source ratio applies.
- `check-body-completeness.py` without `--enforce-strings`/`--forbid-strings` → default forbidden set still applies.
- One degradation exists: `check-committed-test-naming.py:88-111` falls back to a HEAD-only scan when no base ref resolves. This is (a) triggered by repo state (shallow/detached clone), not by attacker-controlled *input absence*, (b) loudly warned on stderr, and (c) documented in-code as a weaker-but-warned mode. Not a Conditional Validation Bypass candidate.
- **No CVB findings** in this partition.

## Observations (non-candidate, for the aggregator)

1. `issue_intake.py:41` — `_RE_RESULTS_DIR` (`([^\s<>]+)`) extracts the results-dir marker from issue bodies (2nd-order) with no `..`/absolute-path rejection; the value flows into `intake.json` and is consumed by prompt-driven Bash (`prompts/parse_issues.md:341`, `RESULTS_DIR_NAME="$(jq -r .results_dir ...)"`) to build report paths. No in-scope code sink — relayed for the NAV/SG-6 agents.
2. `check-scope.py:25` — vacuous `..` check (see CROSS-CLASS entry); latent validation logic flaw with only fail-closed consequences traced.
3. `parse-tier-judgment.py:37-40` — lazy-DOTALL sidecar regex is O(m·n) on adversarial input; input is bounded LLM output, so below candidate threshold. Same linearization fix as VULN-001 would apply if inputs ever widen.

## Completeness check

All 24 in-scope scripts were read in full and every flow of input #39 (args + 2nd-order selected file contents) was traced to a disposition above: 1 CANDIDATE (VULN-001), 3 CROSS-CLASS flags, 14 SAFE entries, 1 DESIGN-INTENT, 3 NO-MATCH scripts, plus absent-input and observation sections. No inventory row is left without a disposition.
