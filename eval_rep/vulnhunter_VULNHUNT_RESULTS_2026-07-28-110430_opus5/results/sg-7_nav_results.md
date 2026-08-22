# SG-7 — NAV class results

Partition: fix graph build + root-cause sweep (`vulnhunter-fix/`)
Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment, parameter
pollution.

**Threat-model note (from `_common.md`):** every entry point is a local CLI
process; all three auth fields are `NONE`. There are no HTTP routes, sessions,
cookies, principals, or outbound identity headers in this partition, so the
classic CSRF / IDOR / identity-spoofing / confused-deputy sinks do not exist
here. What *does* exist in this partition are **trust/verification signals**
(`confidence`, `backend`, `sweep_ok`, `sweep_incomplete`, column-7 caller
coverage) that are derived from **M**-trust (LLM-authored JSON) and
attacker-influenceable on-disk state, and consumed by `vulnhunter_fix/delivery.py`
to decide whether a fix is delivered as `FULL` / `MITIGATION` / `NEEDS_REWORK`.
Those are the in-class sinks (security-signal spoofing, conditional validation
bypass) and are where the candidates below land.

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 67 | `finding["location"/"id"/"files"]` (`scripts/build_graph.py:108-114,145`) | **SAFE** (sidecar write path) + **CANDIDATE** VULN-701 (contributes) |
| 68 | `patterns`, `graph`, `finding` (`scripts/sweep-root-causes.py:82,116,127,150`) | **CANDIDATE** VULN-701, VULN-702, VULN-703 + **CROSS-CLASS** (INJ) |
| 75 | `GRAPHIFY_PARALLEL` (`graph/build.py:51`) | **NO-MATCH** |
| 78 | target repo file tree (`graph/build.py:74`, `graph/config.py:118`) | **NO-MATCH** for NAV + **CROSS-CLASS** (LOG/INJ) |
| 79 | `symbol_name` → grep pattern (`graph/fallback.py:111-131`) | **SAFE** (pattern) / folded into VULN-701 (search root) |

---

## Candidates

### [VULN-701] Graph cache document is trusted without any binding to the graph it claims to describe — verification signals (`confidence`, `backend`, caller set) are spoofable
- **Input**: #67/#68 — `graph.json` read back by `_load_cache_if_valid` (`build.py:85`) and by `sweep-root-causes.py:_load_graph` (`:112-118`)
- **Class**: CWE-345 Insufficient Verification of Data Authenticity / CWE-290 (security-signal spoofing)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96`; `vulnhunter-fix/scripts/sweep-root-causes.py:112-118`
- **Gate 0 (intended behavior?)**: NOT exempt. Caching is intended; accepting an
  unverified document whose `confidence`/`backend` fields *are* the trust
  classification consumed downstream is the security check being skipped, not a
  feature (shared-file Gate 0 carve-out: "a feature that optionally disables
  validation is a vulnerability in the validation").
- **Gate 1 (reachable?)**: production. `build_or_load` called at `scripts/build_graph.py:127`; `_load_graph` at `sweep-root-causes.py:264`; both are the documented Phase-3 entry points (`prompts/plan.md:72`, `prompts/sweep.md:24`).
- **Gate 2a (attacker-controlled?)**: In **in-place mode** the work dir is
  `<repo>/.vulnhunter-fix/` (`build_graph.py:111`, `prompts/plan.md:70`), i.e.
  *inside the repository being analyzed*. A contributor who can land a branch/PR
  can commit `.vulnhunter-fix/cache/graph.json`. The only integrity check is
  `data["content_hash"] == _content_hash(root)` — an unkeyed SHA-256 over repo
  sources that the attacker fully controls and can compute offline with the
  public algorithm (`build.py:63-82`), and which **does not cover `graph.json`
  itself** (`.json` is absent from `SUPPORTED_LANGUAGE_SUFFIXES`,
  `graph/config.py:35-45`), so the planted file never perturbs its own key.
  Nothing binds `nodes`/`edges`/`backend`/`confidence`/`root_dir` to the repo.
- **Gate 2b (sanitization?)**: None. `GraphDocument.from_dict` (`schema.py:102-130`)
  copies every field verbatim and **fails open on omission**: `backend` defaults
  to `"ast"` and `confidence` to `"high"` (`schema.py:126-127`). No signature, no
  HMAC, no re-derivation.
- **Gate 3 (new capability?)**: Concrete outcome — a `graph.json` with
  `backend:"ast"`, `confidence:"high"`, `nodes:{}`, `edges:[]` makes:
  (1) `GraphQuery.callers_of` return `[]` (`query.py:161-170`) →
      `_build_sidecar` writes `callers_of_sink: []`, `confidence: "high"`
      (`build_graph.py:77,89`);
  (2) `delivery._column7_cell` return `"n/a"` because `graph_callers` is empty
      (`delivery.py:183-184`), so the "All call sites covered?" gate is skipped;
  (3) `pass1_symbol` return `[]` (`sweep-root-causes.py:181-185`) → `found == 0`
      → `_sweep_ok` returns `"yes (n/a)"` (`:198-207`) → `sweep_revised = False`;
  (4) `_derive_verdict` therefore reach **`FULL`** (`delivery.py:222-225`), and
      `build_graph.py` exit **0** instead of the fallback-warning **3** (`:183-186`).
  The attacker's baseline ("can publish repo content the operator scans") does
  not otherwise include suppressing the caller-coverage and sibling-sweep gates
  and forcing a `FULL` completeness tier onto a PR. Additionally, `root_dir` is
  attacker-chosen and flows to `GraphQuery._source_root` (`query.py:44`) →
  `grep_callers_of(root_abs, ...)` (`fallback.py:118,127-131`), pointing the
  recursive grep at any directory on the operator's filesystem, with matched
  `file:symbol` pairs landing in sidecars and PR bodies. **CROSS-CLASS(INJ,
  CWE-22/200) for that amplification** — reported here because it is the same
  root cause.
- **Entry Point**: EP-11 `scripts/build_graph.py`; `scripts/sweep-root-causes.py`
- **Data Flow**: attacker-committed `<repo>/.vulnhunter-fix/cache/graph.json`
  → `build_or_load` `build.py:331` → `_load_cache_if_valid` `build.py:85-96`
  (content-hash-only check) → `GraphDocument.from_dict` `schema.py:102-130`
  → `GraphQuery.__init__` `query.py:42-52` → `callers_of` `query.py:150-170`
  → `_build_sidecar` `build_graph.py:64-103` → `graph_context/VULN-NNN.json`
  → `sweep-root-causes.py:283-296` / `delivery.py:174-231` → PR verdict.
- **Root Cause**: The cache's authenticity check is a hash of the *inputs*, not
  of the *document*, and the document carries its own trust classification.
  There is no keyed integrity tag and no re-derivation of `backend`/`confidence`
  from observed facts.
- **Exploitability**: Requires the operator to run in in-place mode on a tree the
  attacker can write (contributor branch / PR / fork checkout). Fork mode places
  `graph.json` at `.work/<repo>/cache/` — a sibling of `.work/<repo>/clone`
  (`prompts/sweep.md:24`) — and is not reachable this way. Single file, no race.

### [VULN-702] `--triage-dir` omission silently disables Pass-1 sibling anchoring and fails **open** (no `sweep_incomplete`)
- **Input**: #68 — `args.triage_dir` (`sweep-root-causes.py:271`, declared optional at `:353`), absent-input analysis
- **Class**: CWE-306 / conditional validation bypass (fail-open on missing input)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/sweep-root-causes.py:271, 283-296, 337-343, 361-368`
- **Gate 0**: NOT applicable — CVB findings are immune to Gate 0 dismissal per
  `phase2_shared.md`. The skipped block is the sibling-defect check itself.
- **Gate 1 (reachable?)**: `--triage-dir` has `default=None` (`:353`); `sweep(args)` is the only path (`:357`). Invoked from `prompts/sweep.md:24` and `prompts/verify.md:512,539`.
- **Gate 2a (attacker-controlled?)**: The *omission* is the attack surface. It is
  also reachable without any attacker: `_load_triage_sidecar` returns `{}`
  whenever `triage_dir` is falsy **or** `<triage_dir>/<vuln_id>.json` is missing
  (`:144-149`), and `vuln_id` itself comes from **M**-trust result JSON
  (`:283`) — an LLM-authored result that omits/renames `vuln_id` triggers the
  same silent skip.
- **Gate 2b (sanitization?)**: None, and the code documents the gap rather than
  closing it: the module docstring says "pass-1 anchoring is only correct when
  the sidecar exists" (`:21-22`) and `:282` calls the fallback a
  "placeholder that never matches". The fallback `sink` is
  `f"{file_path}:{cwe}"` (`:287`), which cannot match a node.
- **Gate 3 (new capability?)**: The `--graph`-missing case *does* fail closed —
  `graph_ok=False` → `sweep_incomplete=True` → exit 3 (`:268, 342, 361-368`).
  The triage-dir-missing case has **no equivalent signal**: `sweep_incomplete`
  stays `False`, exit 0, and `pass1_siblings == []` → `found` shrinks →
  `_sweep_ok` returns `"yes (n/a)"` (`:198-207`), `sweep_revised=False`,
  `revised_tier=None`. Downstream `_derive_verdict` (`delivery.py:222-225`)
  then admits `FULL`. Concrete gain: unmitigated sibling defects are reported as
  swept, and the REQ-SWP-006 `FULL → MITIGATION` downgrade never fires — a
  strictly different outcome from the fail-closed graph path.
- **Entry Point**: `scripts/sweep-root-causes.py` (Phase 3c)
- **Data Flow**: absent `--triage-dir` → `args.triage_dir = None` `:353` →
  `triage_dir = None` `:271` → `_load_triage_sidecar` early-returns `{}` `:144-145`
  → `sink` = never-matching placeholder `:284-288` → `pass1_symbol` returns `[]`
  `:181-185/296` → `found`/`remaining` `:302-312` → `sweep_ok` `:333` →
  `delivery._derive_verdict` `delivery.py:204-231` → `FULL`.
- **Root Cause**: An input the code itself calls "required for reliable Pass-1
  anchoring" (`:354`) is declared optional and its absence degrades silently
  instead of setting `sweep_incomplete` the way the sibling `--graph` check does.
- **Exploitability**: Trivially reachable — a single omitted flag, a
  missing sidecar file, or an M-authored result whose `vuln_id` does not match a
  sidecar filename. No privileges beyond reaching the entry point.

### [VULN-703] Unrecognized `cwe` in a result JSON routes Pass-2 to `None` and silently skips the entire pattern sweep
- **Input**: #68 — `finding["cwe"]` from `<results-dir>/*_result.json` (**M**-trust, `sweep-root-causes.py:127,277`)
- **Class**: CWE-306 / conditional validation bypass via attacker-selected routing key (authorization-scope-selection pattern)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/sweep-root-causes.py:277-278, 299-300`
- **Gate 0**: NOT applicable — CVB; the skipped block is the Pass-2 regex sweep.
- **Gate 1 (reachable?)**: `sweep()` is the sole code path, invoked from `main` `:357`; wired into `prompts/sweep.md:24` and `prompts/verify.md:512`.
- **Gate 2a (attacker-controlled?)**: `finding` is parsed from `*_result.json`
  written by the fix worker (**M**, derived from **U** repo content per
  `_common.md` trust legend). The `cwe` string is copied through unvalidated —
  `_cwe_int` only requires the `CWE-\d+$` *shape* (`:47-49`).
- **Gate 2b (sanitization?)**: Shape validation only, which per the shared file's
  sanitizer-sink match rule does not constitute an authorization/routing check.
  Note the **asymmetry**: a *missing/malformed* `cwe` falls back to the real class
  `"config"` (which exists — `references/sweep-patterns.md:81`), but a
  *well-formed but unmapped* CWE yields `CWE_CLASS_ROUTING.get(...) → None`
  (`:278`), and `patterns_by_class.get(None, [])` returns `[]` (`:299`).
- **Gate 3 (new capability?)**: With `patterns == []`, `pass2_pattern` iterates
  the whole tree and matches nothing (`:252-258`) → `pass2_hits == []`. Combined
  with an empty Pass-1, `found == 0` → `_sweep_ok` = `"yes (n/a)"` (`:198-207`),
  `sweep_revised=False`, `revised_tier=None`, and `sweep_incomplete` stays
  `False` so the run exits 0 and reports success. The output row still claims
  `"pattern": "graph+regex"` (`:319`). Outcome the attacker gains: a fix whose
  sibling defects were never scanned is reported as fully swept, with no warning
  — not obtainable from the baseline "can reach the entry point".
- **Entry Point**: `scripts/sweep-root-causes.py`
- **Data Flow**: `*_result.json` `cwe` field → `_load_results` `:121-134` →
  `_cwe_int` `:277` → `CWE_CLASS_ROUTING.get` → `None` `:278` →
  `patterns_by_class.get(None, [])` `:299` → `pass2_pattern(..., [])` `:300`
  → `found=0` `:302` → `sweep_ok="yes (n/a)"` `:333` → `delivery._derive_verdict`.
- **Root Cause**: An unmapped routing key resolves to `None` and is treated as
  "no work to do" rather than as an error; the routing table has no default and
  no unmapped-key branch.
- **Exploitability**: One field in one JSON file. Also fires accidentally on any
  legitimate CWE outside the 30-entry table (`:34-44`) — e.g. `CWE-798`,
  `CWE-770`, `CWE-88`.

---

## Non-candidates (with reasons)

**SAFE (#67) — sidecar write path, `build_graph.py:173`.**
The Resource ID Gate applies (`finding["id"]` selects the output filename), but
the value is not used raw: `VULN_ID_RE = re.compile(r"VULN-\d+")` `.search()`es
the value and only `m.group(0).upper()` is used (`:39, 67-70`). The result can
only ever be `VULN-<digits>`, so `sidecar_dir / f"{vuln_id}.json"` cannot escape
`graph_context/`, and a finding with no matching id raises `ValueError` and is
collected into `errors` (`:69, 170-171`). No traversal, no overwrite outside the
sidecar dir. Note this is the *correct* pattern that VULN-702's
`_load_triage_sidecar` lacks.

**Request Body Gate (CWE-915) — executed for #67, result: no mass assignment.**
(a) `finding` dicts are deserialized only at `build_graph.py:145` and
`sweep-root-causes.py:127`. (b) Sensitive-ish fields: `id`, `location`, `sink`,
`files`, `cwe`, `sink_symbol`, `status`, `files_modified`,
`callers_routed_through_fix`. (c/d) The mapper is **not** a catch-all: both
`_build_sidecar` (`build_graph.py:92-103`) and the sweep `row` builder
(`sweep-root-causes.py:315-334`) construct their output dict **field-by-field**
from an explicit list; there is no `**finding`, `dict(finding)`, or `update()`
anywhere in the partition. Every emitted field is either a literal, a computed
value, or an explicitly-named read. (e) No cross-endpoint asymmetry — there is
only one consumer per body type. Conclusion: **no CWE-915 candidate**. The
trust-signal fields that *do* pass through (`status`, `files_modified`, `cwe`)
are covered as signal-spoofing/CVB in VULN-701/703 rather than mass assignment.

**Resource ID Gate (CWE-639) — executed for #67/#68, result: no IDOR.**
`vuln_id`, `sink_symbol`, `file_path`, and `root_dir` are all resource selectors,
but there is no authenticated caller, no per-principal resource scoping, and no
outbound call carrying a credential anywhere in this partition (grep: no
`requests`, `urllib`, `httpx`, `gh`, or token handling under
`vulnhunter-fix/vulnhunter_fix/graph/` or the three partition scripts). Gate step
(b) is vacuous — no downstream service, therefore no confused deputy. The
traversal risk on `vuln_id` is a filesystem-path issue, recorded as CROSS-CLASS
below, not an IDOR.

**SAFE (#79) — `symbol_name` → grep pattern, `fallback.py:119,127-131`.**
Verified all three recon sub-questions: (a) `re.escape(symbol_name)` is applied
on the single construction site `:119`, and `grep_callers_of` has only two
callers (`query.py:159`, `sweep-root-causes.py:177`), both of which pass through
`:119`; (b) the pattern is a distinct element of the argv **list** passed to
`subprocess.run` with no `shell=True` — no shell metacharacter path; (c) option
injection (CWE-88) is not reachable: the pattern is always prefixed with the
literal `\b`, and separately `re.escape` escapes `-` to `\-`, so the argument can
never begin with `-`. `--include=` globs and `-E` precede it. `timeout=30` bounds
runtime. The **search root** is the one unsafe component and is covered by
VULN-701's `root_dir` amplification, not by this input.

**NO-MATCH (#75) — `GRAPHIFY_PARALLEL`, `build.py:51-56`.**
The value is lowercased/stripped and compared against two literal allow-lists
(`("1","true","yes")` / `("0","false","no")`); everything else falls through to
`sys.platform != "darwin"`. The only consumer is the boolean `parallel=` kwarg at
`:142`. It selects a boolean, never a worker count, so the recon lead's
"unbounded value → resource exhaustion" hypothesis does not hold. **E**-trust
(AP-C, same privilege as running the binary) and it reaches no NAV-class sink.

**NO-MATCH (#78) for NAV — repo tree `rglob`/`read_bytes`.**
`safe_walk_files` (`graph/config.py:96-133`) and `_content_hash`
(`build.py:63-82`) touch no authorization or identity decision. See CROSS-CLASS.

**Backend selection (`graph/config.py`) — not attacker-influenced.**
Checked per the recon lead. `check_backend_isolation` (`:64-70`) reads a fixed
tuple of five env-var *names* (`:24-30`) and only returns which are set; the
value never reaches an import or a subprocess. The `graphify` import at
`build.py:116-117` is a hardcoded module name — no dynamic `importlib`,
`__import__`, or module name from data anywhere in the partition. `Backend` is a
closed `Literal` (`schema.py:45`) and `build_graph.py:90` clamps
`graph_backend` to `("ast","grep","none")` before emitting it.

**`scripts/cluster_score.py` — no NAV sink.**
Scores are computed by `weight_for` from a fixed weight table with a safe default
of 1 (`:34-41, 63-70`); the only rejection path is the generic-cluster-name
regex (`:52-60, 120-128`). A model-authored `severity_breakdown` can inflate a
cluster's rank (`recommended: True`, `:143`), but the outcome is which cluster is
*offered first* in an `AskUserQuestion` — the developer still selects, so no
security decision is made without human confirmation and no trust boundary is
crossed. Recorded as **DESIGN-INTENT**.

---

## Cross-class referrals

- **CROSS-CLASS (input #68, `scripts/sweep-root-causes.py:146`, suspected class: INJ)**
  `_load_triage_sidecar` builds `triage_dir / f"{vuln_id}.json"` where `vuln_id`
  is `finding.get("vuln_id", "")` (`:283`) taken verbatim from an **M**-trust
  `*_result.json` with **no** `VULN-\d+` normalization — unlike the correct
  handling at `build_graph.py:67-70`. A `vuln_id` of `../../../etc/passwd` (or
  any absolute-ish traversal) reads an arbitrary `.json` file; the parsed
  `sink_symbol` then flows into the sweep row and the rendered verification
  table. CWE-22 (path traversal on read) with a CWE-200 tail.
- **CROSS-CLASS (input #68, `scripts/sweep-root-causes.py:252-258`, suspected class: INJ/LOG)**
  `_load_patterns` (`:73-109`) parses regexes out of a markdown patterns file and
  `pass2_pattern` applies each via `re.finditer(pat, text)` against every source
  file, once per finding. `re.error` is caught (`:257`) but **catastrophic
  backtracking is not** — Python's `re` has no timeout. A model-authored or
  attacker-influenced patterns file yields ReDoS/CPU exhaustion. The
  `MAX_SWEEP_FILE_BYTES = 1_000_000` cap (`:215, 244-246`) bounds input size but
  not exponential blowup on a 1 MB string. CWE-1333.
- **CROSS-CLASS (input #78, `vulnhunter_fix/graph/config.py:118` and `build.py:74-79`, suspected class: LOG/INJ)**
  `safe_walk_files` uses `root.rglob("*")` and every consumer then calls
  `read_bytes`/`read_text` on the yielded paths. `Path.is_file()` and the read
  both **follow symlinks**, and there is no `is_symlink()` check and no
  `resolve()`-within-root containment check anywhere in `safe_walk_files`,
  `iter_source_files`, `_content_hash`, or `build_fallback_graph`. A symlink in
  an untrusted target repo pointing at a file outside the repo is read; in
  `pass2_pattern` its matched line numbers are emitted into `pass2_hits`
  (`:256`) which reaches the sweep output and the PR body. CWE-59 / CWE-200.
  Separately, `_content_hash` (`build.py:74-79`) reads whole files with **no**
  size cap (unlike `pass2_pattern`, which caps at 1 MB) — memory/CPU exhaustion
  on a hostile tree. CWE-400.
- **CROSS-CLASS (input #67/#68, `vulnhunter_fix/graph/build.py:85`, suspected class: INJ)**
  The `root_dir` amplification of VULN-701 — poisoned `graph.json` `root_dir`
  → `query.py:44` → `fallback.py:118,127-131` recursive `grep` against an
  operator-chosen-by-attacker directory. CWE-22/CWE-200. Reported in full under
  VULN-701 because it shares that root cause; listed here so the INJ partition
  can dedupe by file:line.

---

## Mandatory post-trace audits

**Absent-input analysis (all inputs).** Performed. Results:
- `--triage-dir` absent → **fails open**, no `sweep_incomplete` → **VULN-702**.
- `--graph` absent/unparseable → **fails closed** correctly: `graph_ok=False`,
  `sweep_incomplete=True`, stderr diagnostic, exit 3
  (`sweep-root-causes.py:264-268, 342, 361-368`). SAFE.
- `--findings` absent → `build_graph.py:136-137` returns 0 after building the
  graph only; no sidecars written, nothing bypassed. SAFE.
- `finding["location"]` and `finding["sink"]` both absent →
  `_sink_symbol_from_finding` falls back to `files[0]`, then returns `None`
  (`build_graph.py:54-61`); `_build_sidecar` then skips the query block entirely
  (`:75-87`) and emits `sink_symbol: None`, `callers_of_sink: []`. This is a
  **fail-open degradation** on the same axis as VULN-702, but it is not
  independently exploitable: the sidecar is still written and downstream
  `_column7_cell` returns `"n/a"` for an empty caller list either way. Folded
  into VULN-701's impact rather than raised separately.
- `finding["id"]` absent → `ValueError`, finding skipped, recorded in `errors`
  and printed (`build_graph.py:67-69, 170-171, 177-181`). Fails closed. SAFE.
- `GRAPHIFY_PARALLEL` absent → platform default. SAFE.
- Cloud-LLM env vars absent → `check_backend_isolation` returns `[]`, meaning
  isolation *is* guaranteed; the AST build proceeds. Correct direction. SAFE.

**Authentication branch enumeration.** N/A — no multi-auth entry point exists in
this partition; there is no authentication of any kind (consistent with the
all-`NONE` threat model).

**Authorization helper coverage audit (CWE-862/306).** Performed across the
partition's modules. No sibling asymmetry found: neither
`scripts/build_graph.py`, `scripts/sweep-root-causes.py`,
`scripts/cluster_score.py`, nor any module under `vulnhunter_fix/graph/` defines
or invokes any `Can*` / `Has*Permission` / `check*Access` / `require*Role` /
`authorize*` helper — the set is uniformly empty rather than inconsistently
applied, so there is no handler that skips a check its siblings perform. The
closest analogues are the *integrity* helpers `_load_cache_if_valid`
(`build.py:85`) and `check_backend_isolation` (`config.py:64`), and the
asymmetry that does exist among them — `--graph` fails closed while
`--triage-dir` and an unmapped `cwe` fail open — is raised as VULN-702 and
VULN-703.

**Missing Auth Assessment (all-NONE threat model).** Applied. Every entry point
in this partition is a local CLI invocation operating on the invoking operator's
own filesystem: no cross-principal reads, no cross-principal state changes, no
bearer-less identifiers used as access control. Per the assessment's
"NOT a finding" clause these are self-service operations where the caller **is**
the subject. No CWE-306 endpoint findings.

**Completeness.** All five assigned inputs (#67, #68, #75, #78, #79) carry a
disposition. Both mandatory input gates (Request Body, Resource ID) were executed
and their results recorded above.
