# SG-10 — NAV class trace results

**Repo root:** `/Users/schenksj/tmp/x/vulnhunter`
**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security signal spoofing, mass assignment, parameter pollution.
**Scan mode:** READ-ONLY static analysis.

## Scope note

This partition has **no HTTP surface, no sessions, no principals, no outbound identity
headers**. Entry points are two CLI scripts (`build_graph.py`, `sweep-root-causes.py`) plus
the `vulnhunter_fix.graph.*` library. Consequently CSRF (CWE-352), IDOR (CWE-639),
confused-deputy, and outbound identity-header spoofing have **no sink** in this partition.

What DOES exist here is a **trust/verification decision surface**: these scripts compute
`confidence`, `graph_backend`, `sweep_ok`, `sweep_revised`, and `revised_tier`, which drive
the FULL -> MITIGATION downgrade and the 9-column verification table
(`references/verification-table-rules.md:53`, `prompts/verify.md:520`,
`references/sweep-algorithm.md:44-60`). Those are **security signals**, and the NAV class
file's "Security Signal Spoofing" and "Conditional Validation Bypass" rules apply to them
directly. All three candidates below are on that surface.

---

## Candidates

### [VULN-SG10-N01] Repo-plantable graph cache poisons every downstream trust signal
- **Input**: F-79 — on-disk `graph.json` cache (`vulnhunter_fix/graph/query.py:35`,
  `graph/build.py` `_load_cache_if_valid`); also F-56 `--graph` JSON.
- **Class**: CWE-290 (Security Signal Spoofing) — secondary CWE-345.
- **Severity**: High
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/build.py:84-95` (`_load_cache_if_valid`);
  `vulnhunter-fix/scripts/sweep-root-causes.py:109-116` (`_load_graph`);
  `vulnhunter-fix/scripts/build_graph.py:88-101` (`_build_sidecar`).
- **Gate 0 (intended behavior?)**: NOT exempt. Loading a cache is intended; deriving the
  `confidence: "high"` / `graph_backend: "ast"` **trust classification** from unauthenticated
  file content is not. Per shared Gate 0, "a security check being conditionally skipped"
  is never design-intent, and the NAV file exempts security-signal spoofing outright.
- **Gate 1 (reachable?)**: Production. `build_or_load` called at
  `scripts/build_graph.py:126`; invoked by `prompts/plan.md:72`. `_load_graph` called at
  `scripts/sweep-root-causes.py:262`; invoked by `prompts/sweep.md:23` and
  `prompts/verify.md:511`.
- **Gate 2a (attacker-controlled?)**: YES. `prompts/plan.md:70` states in-place work-dir is
  **`<repo>/.vulnhunter-fix/`**, so `<repo>/.vulnhunter-fix/cache/graph.json` lives inside the
  scanned repo — trust level **repo-controlled** per the SG-10 trust key. The content-hash
  guard does not stop the plant: `_content_hash` (`build.py:63-79`) hashes only files whose
  suffix is in `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:33-43`); `.json` is **not** in that
  set, so planting `graph.json` does not perturb the hash. The hash covers only the
  attacker's own source files and is a deterministic, public sha256 the repo author can
  precompute offline. `.vulnhunter-fix` is also absent from `_EXCLUDED_DIR_PARTS`
  (`config.py:51-53`), so nothing filters it. On the sweep path the guard is absent
  entirely: `_load_graph` json-parses the file and does **zero** validation.
- **Gate 2b (sanitization?)**: NONE. No signature, no MAC, no provenance field, no
  ownership/authorship check. `GraphDocument.from_dict` (`schema.py:100-129`) copies
  `backend`, `confidence`, `graphify_version`, `nodes`, `edges` verbatim. `_load_graph`
  accepts any JSON dict. The content-hash is an *integrity-vs-drift* check, not an
  *authenticity* check, and per Gate 2b it does not match the sink context.
- **Gate 3 (new capability?)**: AFFIRMATIVE. A repo author's baseline (threat model, G1/G8)
  is "publish a repo and get it scanned" — nothing more. Poisoning the graph gets them:
  (1) `build_graph.py:98-100` stamps `confidence: "high"` + `graph_backend: "ast"` on every
      sidecar because `doc.backend` came from their file — a forged high-confidence
      provenance signal that `references/triage-schema.json:47-94` treats as authoritative;
  (2) `query.callers_of` (`query.py:196-212`) returns an attacker-chosen (e.g. empty) caller
      list, which populates verification-table **column 7 "All call sites covered?"**
      (`prompts/verify.md:527`) — the table asserts full call-site coverage with none;
  (3) `pass1_symbol` (`sweep-root-causes.py:141-176`) walks the forged `edges` (setting
      `"backend":"ast"` also keeps `fallback_only` False, so the row reads `graph+regex`
      at full confidence), yielding zero siblings -> `sweep_ok: "yes (n/a)"`,
      `sweep_revised: false`, `revised_tier: null` -> the REQ-SWP-006 FULL->MITIGATION
      downgrade never fires;
  (4) `blast_radius` (`query.py:99-115`) is likewise attacker-authored.
  Net: the scanned repo controls the tool's own assessment of how thoroughly it was
  scanned. No existing path grants that.
- **Entry Point**: `build_graph.py` (Phase 2 Plan) and `sweep-root-causes.py` (Phase 3c).
- **Data Flow**:
  `<repo>/.vulnhunter-fix/cache/graph.json` (repo-controlled)
  -> `build.py:87` `json.loads` -> `:90-92` hash/schema check (bypassable, see 2a)
  -> `:94` `GraphDocument.from_dict` -> `schema.py:100-129` verbatim copy of
     `backend`/`confidence`/`nodes`/`edges`
  -> `build_graph.py:126` `doc` -> `:98-99` `confidence`/`graph_backend`
  -> `:170` sidecar written to `<work-dir>/graph_context/<VULN>.json`
  and, independently:
  `--graph <path>` -> `sweep-root-causes.py:109-116` `_load_graph` (**no validation at all**)
  -> `:262` `graph` -> `:298` `pass1_symbol` -> `:313-334` `remaining`/`sweep_revised`/`sweep_ok`
  -> `--out` sweep_summary.json -> `render_verification_table` column 8.
- **Root Cause**: A security-relevant document is read back from an attacker-writable
  location and its self-declared `backend`/`confidence` fields are trusted as provenance.
  The cache key proves the graph matches *some* source tree; it proves nothing about **who
  wrote the graph**.
- **Exploitability**: High. Single commit adding `.vulnhunter-fix/cache/graph.json` to the
  repo (plus a precomputed `content_hash` for the build path; not even needed for the sweep
  path). No timing, no race, no credentials.

### [VULN-SG10-N02] Sweep Pass-1 anchoring fails OPEN on missing triage sidecar (CVB)
- **Input**: F-56 — result JSON `vuln_id`; F-52 `--triage-dir`.
- **Class**: CWE-306 (Conditional Validation Bypass, per NAV class file).
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/sweep-root-causes.py:119-136` (`_load_triage_sidecar`),
  `:283-289` (sink fallback chain), `:196-204` (`_sweep_ok`), `:355-359` (fail-closed branch).
- **Gate 0**: NOT applicable — CVB findings are immune to Gate 0/DESIGN-INTENT per shared
  rules, and this is precisely "a security check skipped based on input presence." Not
  env-gated, so the non-production exception does not apply.
- **Gate 1 (reachable?)**: Production. Called at `:283`; script invoked at
  `prompts/sweep.md:23` and `prompts/verify.md:511`.
- **Gate 2a (attacker-controlled?)**: YES, two independent ways.
  (a) `--triage-dir` is `default=None` (`:367-368`) — **optional**, despite its own help text
      saying "required for reliable Pass-1 anchoring." Omit it and `_load_triage_sidecar`
      returns `{}` at `:130` for every finding.
  (b) Even when supplied, the lookup key is `finding.get("vuln_id","")` taken **verbatim**
      from worker result JSON (trust level *model* — second-order untrusted, tainted by repo
      content; the threat model lists all LLM output AP-1..AP-56 under attacker controls).
      `build_graph.py:74` **uppercases** the id (`m.group(0).upper()`) when naming the
      sidecar `VULN-1.json`, but `sweep-root-causes.py:131` does **no normalization**. A
      result emitting `"vuln_id": "vuln-1"` misses the sidecar on any case-sensitive
      filesystem. Directory drift compounds it: `_load_triage_sidecar`'s docstring (`:122`)
      claims sidecars live at `<work-dir>/triage/`, while `build_graph.py:157` writes them to
      `<work-dir>/graph_context/`.
- **Gate 2b (sanitization?)**: NONE, and the fail-open is explicit. Every miss path
  (`:126` no dir, `:129-130` no file, `:133-134` parse error, `:135` non-dict) returns `{}`.
  The sink chain at `:284-288` then degrades to
  `f"{finding.get('file_path','')}:{finding.get('cwe','')}"` — a placeholder the module's own
  docstring (`:19-21`) admits "never matches." `pass1_symbol` returns `[]`, `found` counts
  only Pass-2 regex hits, and `_sweep_ok(0, 0)` returns **`"yes (n/a)"`** (`:202-203`).
  Contrast `:355-359`, where a missing **graph** correctly sets `sweep_incomplete` and
  returns exit 3. The identical failure on the **sidecar** sets no flag and exits 0.
- **Gate 3 (new capability?)**: AFFIRMATIVE. Silently disables the sibling-defect sweep —
  REQ-SWP-006's FULL->MITIGATION downgrade never fires (`:328-331`), column 8 reports a
  clean bill of health, and unfixed sibling vulnerabilities are shipped as `VERIFIED_FULL`.
  Nothing else in the pipeline re-derives `sink_symbol`, so there is no compensating path.
- **Entry Point**: `sweep-root-causes.py` (Phase 3c), `prompts/verify.md:511`.
- **Data Flow**: `--triage-dir` omitted OR `result.vuln_id` case/spelling drift
  -> `:131` `triage_dir / f"{vuln_id}.json"` miss -> `:130` `{}`
  -> `:284-288` placeholder sink -> `:298` `pass1_symbol` -> `[]`
  -> `:313` `found=0` -> `:334` `_sweep_ok(0,0)="yes (n/a)"`, `:329` `sweep_revised=False`
  -> `--out` -> verification table column 8 = "yes (n/a)".
- **Root Cause**: The sweep fails closed on a missing graph but fails open on a missing
  triage sidecar, and `_sweep_ok` conflates "no siblings found" with "anchoring never ran."
- **Exploitability**: High. Triggers on an ordinary operator omission of an optional flag, or
  on a one-character case difference in a model-produced `vuln_id`.

### [VULN-SG10-N03] `files_modified` / `callers_routed_through_fix` are self-asserted mitigation claims
- **Input**: F-53 — result JSON `files_modified`, `callers_routed_through_fix`, `status`.
- **Class**: CWE-290 (Security Signal Spoofing) / parameter-pollution-style role confusion —
  a system-derived fact accepted from an untrusted payload.
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/sweep-root-causes.py:290-315`, `:96-107`
  (`_load_results`).
- **Gate 0**: NOT exempt — this is a verification signal, not a caller-serving feature.
- **Gate 1 (reachable?)**: Production. `:308-311` computes `mitigated`; consumed by
  `render_verification_table` (`prompts/verify.md:520`).
- **Gate 2a (attacker-controlled?)**: YES. `_load_results` (`:99`) globs `*_result.json` and
  gates only on `status in (VERIFIED, VERIFIED_FULL, VERIFIED_MITIGATION,
  VERIFIED_WORKAROUND)` (`:104-106`) — a self-declared field. `files_modified`,
  `callers_routed_through_fix`, and `status` are all authored by the worker LLM (trust
  *model*), which reads repo-controlled content.
- **Gate 2b (sanitization?)**: PARTIAL AND ONE-DIRECTIONAL. The only cross-check is
  `scripts/check-scope.py:65-77`, which computes `diff_files - allowed` — it rejects files
  **touched but not declared**, and is silent about files **declared but not touched**.
  Over-declaration therefore passes every gate. `callers_routed_through_fix` (`:289`) has no
  cross-check at all. Per the sanitizer-sink match rule this defense does not cover the
  sink's direction.
- **Gate 3 (new capability?)**: AFFIRMATIVE. Padding `files_modified` with the files where
  siblings live makes `:308-311` count them as Path-A "amended into the PR," driving
  `remaining` (`:312`) to 0 -> `sweep_revised=False` (`:313`) -> `sweep_ok="yes"` (`:334`).
  Padding `callers_routed_through_fix` removes callers from `siblings_pass1` at `:152`/`:174`
  before they are ever counted. Either way an unmitigated sibling is reported as mitigated
  and the tier downgrade is suppressed. `check-scope.py` cannot catch it (see 2b).
- **Entry Point**: `sweep-root-causes.py` (Phase 3c).
- **Data Flow**: `<results-dir>/*_result.json` -> `:99-107` `_load_results`
  -> `:289-290` `routed`, `files_modified` -> `:298` `pass1_symbol(routed=...)` filter at
  `:152`/`:174` -> `:308-311` `mitigated` -> `:312-313` `remaining`/`sweep_revised`
  -> `:334` `sweep_ok` -> verification table column 8 / tier.
- **Root Cause**: "Which files this fix actually changed" and "which callers actually route
  through the fix" are derivable from the git diff and the graph, but are instead read from
  an untrusted, over-declarable manifest.
- **Exploitability**: Medium — requires the worker result artifact to be influenced (the
  documented second-order LLM-output taint path), not a direct external request.

---

## Per-input dispositions

| Input | Disposition | Reasoning |
|---|---|---|
| **F-35** `--repo-root` / `--work-dir` (`build_graph.py:108-114`) | **SAFE (NAV)** | Operator-supplied per threat model ("Attacker does NOT control ... every CLI flag, F-35..F-51"). `:117-121` `.resolve()` + `is_dir()` check. No principal, no authz scope selected. Path-shape concerns are INJ. |
| **F-36** `--findings` JSON payload (`build_graph.py:145-159`) | **SAFE (NAV — Request Body Gate executed)** | (a) Only `build_graph.py:_build_sidecar` deserializes this shape. (b) Fields: `id`/`vuln_id`, `location`/`sink`, `files`. (c)+(d) Mapper at `:100-111` is **explicit, not catch-all**: it constructs the sidecar field-by-field. (e) The sensitive fields — `confidence`, `graph_backend`, `graphifyy_version` (`:98-99`, `:106-108`) — are derived from `doc`, **never** from the finding. No unfiltered field passthrough, so no CWE-915 here. (The same trust fields ARE forgeable one hop upstream via the graph document — that is VULN-SG10-N01.) |
| **F-37** finding `location`/`sink`/`files[0]` -> `sink_symbol` (`build_graph.py:54-70`) | **CROSS-CLASS** (`vulnhunter_fix/graph/fallback.py:118-131`, suspected **INJ**) | Reaches a `subprocess.run` argv via `grep_callers_of`. NAV assessment: `re.escape` at `:112` and list-argv (no shell); pattern always begins `\b` so no option-injection at the `-E` operand. No NAV sink. Full argv/ReDoS analysis belongs to INJ. |
| **F-38** finding `id` (regex-narrowed, `build_graph.py:67-70`) | **SAFE** | `VULN_ID_RE` (`:37`) narrows to `VULN-\d+` and `:74` uppercases before use as a filename at `:170`. No traversal, no identity assertion. |
| **F-52** `--repo-root`/`--results-dir`/`--graph`/`--patterns`/`--out`/`--triage-dir` (`sweep-root-causes.py:348-353`) | **CANDIDATE — see VULN-SG10-N02** (for `--triage-dir`); SAFE (NAV) for the rest | `--triage-dir` is optional and its absence silently skips Pass-1 anchoring instead of failing closed. The other five are operator-supplied and select no authorization scope. |
| **F-53** result `cwe`, `sink_symbol`, `callers_routed_through_fix`, `files_modified`, `file_path`, `status` (`:276-285`) | **CANDIDATE — see VULN-SG10-N03** | Request Body Gate executed: `_load_results` reads a dict and `:284-315` consumes `callers_routed_through_fix`/`files_modified`/`status` **unfiltered** into the mitigation arithmetic. These are exactly the "should be system-derived, is caller-declared" fields the gate targets. |
| **F-54** result `vuln_id` (`:281`) | **CANDIDATE — see VULN-SG10-N02**; also **CROSS-CLASS** (`sweep-root-causes.py:131`, suspected **INJ**, CWE-22) | NAV: case/spelling drift silently disables anchoring (N02). Separately, `triage_dir / f"{vuln_id}.json"` interpolates an unvalidated string into a path — unlike `build_graph.py:74` there is no `VULN-\d+` narrowing here, so `../../` traversal reads arbitrary JSON. Path traversal is INJ-class; routing it there. |
| **F-55** patterns markdown (`:74-105`) | **CROSS-CLASS** (`sweep-root-causes.py:243-248`, suspected **LOG/resource**) | Regexes from `sweep-patterns.md` are `re.finditer`'d over repo text; `references/sweep-patterns.md` is listed under "Attacker does NOT control." Catastrophic-backtracking/DoS is a resource-class concern. No NAV sink. |
| **F-56** target-repo file text (<=1 MB) + graph JSON (`:249`, `:116`, `:155-192`) | **CANDIDATE — see VULN-SG10-N01** | Graph JSON half is the poisoning vector. Repo *text* half reaches only regex matching -> `pass2_hits` (`:250-253`), a counted/reported value with no NAV sink. |
| **F-74** env `VULNFIX_SKILL_REEXEC` (`_skill_bootstrap.py:61`) | **SAFE** | Absent-input analysis performed. Setting it to `"1"` suppresses the venv re-exec (`:66-77`), but the re-exec is an **ABI/interpreter-compatibility** guard, not a security check — skipping it yields `ModuleNotFoundError`, i.e. fails closed loudly. `_VENV_PY` (`:47-51`) derives from `__file__`, not from any input, so no interpreter substitution. |
| **F-75** env `GRAPHIFY_PARALLEL` (`graph/build.py:51`) | **SAFE** | `_graphify_parallel()` (`:33-58`) selects a `ProcessPoolExecutor` toggle only. No security check gated on it, no authorization scope selected. |
| **F-76** env `ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MOONSHOT_API_KEY` (`graph/config.py:24-30,69`) | **SAFE (fails closed)** | Absent-input analysis performed. `check_backend_isolation` (`config.py:64-71`) returns set vars; `build.py:103-111` treats any hit as a reason to **abandon** the AST build and degrade to grep + `confidence: "low"`. Presence tightens, absence is the permissive-but-intended state; the isolation claim (REQ-GRA-004) is about *this* process not calling out, which it never does. Not a CVB — the gated block is a downgrade, not a check. Values are only tested for truthiness, never read or transmitted. |
| **F-77** `os.environ.copy()` + `GIT_TEMPLATE_DIR=""` (`scripts/preflight.py:209-210,335-344`) | **NO-MATCH (NAV)** — **CROSS-CLASS** (`scripts/preflight.py:209-210`, suspected **INJ**) | Environment assembled for a git subprocess. `GIT_TEMPLATE_DIR=""` is a hardening measure (suppresses hook templates). Nothing here asserts or spoofs an identity and no auth decision reads it. Subprocess-env concerns belong to INJ. |
| **F-78** target-repo file bytes/lines (`graph/fallback.py:55-108`) | **NO-MATCH (NAV)** | Repo text -> `CALL_PATTERN_LANG` regex (`:29-35`) -> `Node` name/file/line -> graph document. Second-order readers traced per shared rule (d): all consumers are `query.py` primitives (`callers_of`, `blast_radius`, `god_nodes`) returning descriptive strings. Node *names* are attacker-chosen, but the fabricated-graph impact is already captured, at higher fidelity, by VULN-SG10-N01 (a planted `graph.json` beats a regex-derived one). No distinct NAV sink; fixing N01 does not fix a *separate* sink here, because there is none. |
| **F-79** on-disk `graph.json` cache (`graph/query.py:35`) | **CANDIDATE — see VULN-SG10-N01** | `load_graph` / `_load_cache_if_valid` / `_load_graph` all reconstitute a trust-bearing document from an attacker-writable path with no authenticity check. |

**Completeness:** all 12 assigned inputs (F-35..F-38, F-52..F-56, F-74..F-79) have a
disposition.

---

## Mandatory absent-input (CVB) analysis

Performed across both entry points. Every input gating a decision-relevant block:

| Gated block | Guarded input | Behavior when absent | Verdict |
|---|---|---|---|
| Pass-1 sibling anchoring (`sweep:283-298`) | `--triage-dir`, `result.vuln_id` | **FAILS OPEN** — `{}` -> placeholder sink -> `found=0` -> `sweep_ok="yes (n/a)"` | **CVB — VULN-SG10-N02** |
| Sweep completeness (`sweep:262-265,355-359`) | `--graph` | **Fails closed** — `graph_ok=False`, `sweep_incomplete=True`, exit 3 | SAFE (and is the correct model N02 should follow) |
| Sidecar emission (`build_graph:133-134`) | `--findings` | Returns 0 without sidecars; caller supplies it explicitly (`plan.md:72`) | SAFE — not a security block |
| AST-vs-grep backend (`build:103-111`) | cloud-LLM env vars | Absent = AST mode, the intended state; present = degrade to grep | SAFE — fails toward the restrictive mode |
| Venv re-exec (`_skill_bootstrap.py:60-77`) | `VULNFIX_SKILL_REEXEC`, `.venv` presence | Absent venv = dev-flow no-op; loop guard set = import error | SAFE — compatibility guard, not security |
| Result inclusion (`sweep:104-106`) | `result.status` | Absent/other = finding silently excluded from sweep, but also never delivered | SAFE — no bypass (excluded findings do not ship) |

**Companion-input pattern:** checked. The only companion pair is (`--graph`, `--triage-dir`).
`--graph` is validated unconditionally and fails closed; `--triage-dir` is used
unconditionally at `:283` but validated nowhere. That asymmetry is VULN-SG10-N02.

---

## Mandatory post-trace audit: authorization-helper coverage

Grepped `scripts/build_graph.py`, `scripts/sweep-root-causes.py`, and
`vulnhunter_fix/graph/` for `Can*` / `Has*Permission` / `check*Access` / `require*Role` /
`authorize*`. **Zero authorization helpers exist in this partition** — the only match,
`check_backend_isolation` (`config.py:64`), is an env-var probe, not an authorization check.
With no sibling handler invoking an authz helper, the comparative-absence test yields no
CWE-862 finding: there is no asymmetry to detect. Recorded, not flagged.

## Missing Auth Assessment (all-NONE threat model, G8)

Both entry points are **NOT findings** under the NAV class file's exclusions:
- `build_graph.py` and `sweep-root-causes.py` are locally-invoked CLI tools. The caller IS
  the subject (self-service initiation) — the operator analyzing their own checkout.
- They read and write only under operator-supplied `--work-dir` / `--out` paths. No resource
  is scoped to a distinct principal, so there is no cross-principal read or state change and
  no bearer-less identifier used as access control.
- Threat model G8 already records app-layer auth as `NONE` with "process invocation is the
  only gate"; per the all-NONE constraint the baseline is exactly "can cause this entry point
  to run against content they control." VULN-SG10-N01 is reported precisely because it
  exceeds that baseline.

## Explicit non-findings for this class group

- **CSRF (CWE-352)** — no HTTP request handling anywhere in scope.
- **IDOR (CWE-639)** — Resource ID Gate executed on every ID-shaped input (`vuln_id`,
  `sink_symbol`, `file_path`, `--repo-root`). No ID selects a record scoped to another
  principal; there is exactly one principal (the operator). The IDs' path-interpolation risk
  is routed CROSS-CLASS to INJ (F-54).
- **Confused deputy / outgoing credentials** — Outgoing Credential Analysis performed. The
  only subprocess in scope is `grep` (`fallback.py:113-118`), invoked with no credential and
  no outbound network call. No token, header, or identity assertion leaves this partition.
- **Mass assignment (CWE-915)** — Request Body Gate executed on both structured payloads.
  `build_graph.py`'s findings payload passes (explicit field-by-field mapper, trust fields
  never caller-sourced). `sweep-root-causes.py`'s result payload **fails** -> VULN-SG10-N03.

## Cross-class referrals

- **CROSS-CLASS (F-54, `vulnhunter-fix/scripts/sweep-root-causes.py:131`, suspected INJ,
  CWE-22)** — `triage_dir / f"{vuln_id}.json"`; `vuln_id` taken verbatim from result JSON
  with no `VULN-\d+` narrowing, unlike `build_graph.py:67-74`. Traversal-capable.
- **CROSS-CLASS (F-37, `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:118-131`, suspected
  INJ)** — model-controlled `sink_symbol` into `subprocess.run` argv (appears mitigated by
  `re.escape` + list argv; INJ to confirm).
- **CROSS-CLASS (F-55/F-56, `vulnhunter-fix/scripts/sweep-root-causes.py:243-248`, suspected
  LOG/resource)** — repo-controlled text regex-scanned once per finding; ReDoS / repeated-IO
  amplification.
- **CROSS-CLASS (F-79, `vulnhunter-fix/vulnhunter_fix/graph/schema.py:101-113`, suspected
  LOG/resource, CWE-248)** — `nd["kind"]`/`nd["name"]`/`nd["file"]` and
  `e.get("from") or e["src"]` raise **KeyError**, which `_load_cache_if_valid`
  (`build.py:86-88`) does not catch (it catches only `OSError`/`JSONDecodeError`). A
  repo-planted malformed `graph.json` crashes `build_graph.py` — availability, not NAV.
- **CROSS-CLASS (F-78, `vulnhunter_fix/graph/config.py:120-151`, suspected INJ)** —
  `safe_walk_files` uses `rglob` with no symlink guard and `_EXCLUDED_DIR_PARTS` omits
  `.vulnhunter-fix`; a repo symlink could steer the walk outside the clone.
