# SG-1 — NAV Class Results (App 1: vulnhunter-agent)

**Partition:** SG-1 (scan/clone)
**Class group:** NAV (CSRF, IDOR, auth bypass, conditional-validation bypass, identity
spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution)
**Scope:** READ-ONLY audit. Codebase: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent`

## Threat-model framing (applies to whole partition)

No inbound network listener; the agent is a CLI tool run by a trusted operator. There
is **no application-layer request surface**, so the classic NAV sinks — CSRF, HTTP-route
IDOR, request-body mass assignment, session/JWT auth bypass — have **no entry point**
and are recorded NO-MATCH by construction. All outbound HTTP is to GitHub using the
operator's `scan`/`reports` tokens; there is no end-user identity to forward, so
confused-deputy / downstream-authorization concerns reduce to "is the trust *signal*
forgeable by the attacker whose repo/issues we process?" The attacker baseline (per
partition data): can get their own repo cloned+scanned and can author a GitHub issue on
the target repo.

---

## CANDIDATES

### [VULN-001] Forgeable dedup `vulnfix-key` marker suppresses legitimate findings
- **Input**: #19 — open GitHub issue bodies fetched for dedup (`issues_fetch.py:55-129` →
  `issues_dedup.py`)
- **Class**: CWE-290 (Security-Signal Spoofing) / CWE-345 (Insufficient Verification of
  Data Authenticity)
- **Severity**: Medium
- **Location**: `agent/issues_dedup.py:40` (`_KEY_RE`), `:99-115` (`_extract_keys` /
  `_key_pass`); consumed at `agent/issues.py:920,943-958` (duplicate → skip POST)
- **Gate 0 (intended?)**: NO. Dedup is a feature, but the `vulnfix-key` marker is an
  integrity signal the design assumes only VulnHunter itself writes ("every issue body
  posted by this stage carries `<!-- vulnfix-key: <hash> -->`"). An attacker forging it
  to suppress a finding is not intended behavior. NAV Gate-0 exemption for security-signal
  spoofing applies.
- **Gate 1 (reachable?)**: `dedup()` is called unconditionally in `post_issues`
  (`issues.py:920`); `_key_pass` runs first pass. Production-reachable.
- **Gate 2a (attacker-controlled?)**: YES. `_extract_keys` regexes the **body** of every
  open issue returned by `fetch_open_issues_with_label`, which filters by **label only,
  no author filter** (`issues_fetch.py:92-111`). An attacker who can open/author a
  labeled issue supplies the body.
- **Gate 2b (sanitization/authentication?)**: NONE. `vulnfix_key =
  _compute_vulnfix_key(location, cwe, root_cause)` is a plain SHA-256 prefix over
  `location|cwe|root_cause` with **no secret/HMAC** (`issues_extract.py:115-121`), so it
  is computable offline for any predictable finding. The key-pass performs no authenticity
  check that the marker originated from a VulnHunter-authored issue.
- **Gate 3 (new capability?)**: YES. By posting an issue carrying
  `<!-- vulnfix-key: <precomputed-hash> -->`, the attacker causes the matching real
  finding to be classified `via="key"` duplicate and **never filed** — suppressing a
  security report (e.g., hiding a vulnerability the attacker planted). This outcome is
  not otherwise available to the attacker.
- **Entry Point**: `agent --mode=scan <repo-url>` → issues stage → dedup key-pass.
- **Data Flow**: attacker-authored issue body → `issues_fetch._coerce` (`issues_fetch.py:170-183`)
  → `issues_dedup._extract_keys` (`:99-100`) → `_key_pass` match against
  `f.vulnfix_key` (`:112-114`) → `issues.py:943` skip POST.
- **Root Cause**: An unauthenticated, offline-computable marker is trusted as a
  deduplication/idempotency signal while being read from attacker-authorable content.
- **Exploitability**: Constrained. Requires the attacker to (a) know/predict the target
  finding's `location|cwe|root_cause`, and (b) get an issue carrying the forged marker
  into the `dedup_label` pool (default `"vulnhunter"`, `config.py:638`) — applying that
  label needs triage/write on the repo, so the practical actor is a low-privilege
  collaborator/insider. Impact is finding *suppression* (process-integrity), not direct
  data access — hence Medium.

---

## CROSS-CLASS

- **CROSS-CLASS (input #8 LLM-extracted `Finding.id`, sink `agent/issues_render.py:159`,
  suspected class: INJ / CWE-79)**: `VULN_ID = f.id` is written **unsanitized** into the
  `<!-- vulnhunt-finding-id: {VULN_ID} -->` marker (comment on lines 153-154 explicitly
  keeps machine markers unsanitized). `f.id` derives from the Haiku extractor over the
  attacker-controlled clone README (prompt-injectable), so a crafted id containing `-->`
  can break out of the HTML comment and inject arbitrary markdown/HTML into the
  operator-posted issue body — stored markup injection. Primary sink capability is
  content injection (INJ), not a NAV trust decision. NAV note: the *marker-spoofing*
  dimension is largely mitigated downstream — `verify_extract.extract_markers`
  (`verify_extract.py:77-145`) re-parses markers with strict anchored regexes
  (`VULN-\d{3}`, 16-hex, canonical results-dir shape) plus a `..`/`/`/`\` forbidden-token
  check and body-reconstruction on edited issues — so it is not carried as a NAV candidate.

- **CROSS-CLASS (input #9 clone `.git` origin URL, sink audit `repo_slug`/`target_sha`,
  suspected class: LOG)**: attacker-controlled `.git/config` origin (`runner.py:296-328`)
  is normalized (basic-auth stripped) then flows to audit attribution fields. It drives no
  authorization/routing decision (issue-post target repo comes from CLI `#1`, publish
  destination from operator config), so this is at most audit-attribution integrity (LOG),
  not a NAV auth boundary.

- **CROSS-CLASS (input #18 GitHub custom-property values / #6 PoC filenames, sinks audit
  findings-event metadata, suspected class: LOG)**: repo-owner-controlled property values
  (`repo_properties.py`) and clone filenames feed audit metadata only; no NAV
  authorization decision consumes them.

---

## SAFE / DESIGN-INTENT / NO-MATCH (per assigned input)

| # | Input | Disposition | Reason |
|---|-------|-------------|--------|
| 1 | `repo_url` CLI positional | DESIGN-INTENT (NAV) | Operator-chosen target; token attach is host-scoped HTTPS to github.com and `.git/config` is scrubbed post-clone (`clone.py:145-164`). No user-identity forwarding → no confused deputy. |
| 3 | CLI flags `args.*` | NO-MATCH (NAV) | Operator-supplied local config; no auth boundary. |
| 4 | clone URL → dirname | SAFE | `_derive_repo_name` sanitizes to `[A-Za-z0-9._-]` (`clone.py:44-53`). Confused-deputy token guard `inject_token` is host+path scoped and well-formed (`_url.py:80-126`); target repo intentionally uses `allowed_path_prefixes=None` (trusted operator input). |
| 5 | clone README → Haiku | CROSS-CLASS (INJ/LOG) | Prompt-injection into extractor is an LLM-injection concern, not NAV. (Its downstream `f.id` marker breakout captured above.) |
| 6 | PoC/exploit filenames | SAFE (NAV) | Parsed by `VULN[-_](\d+)` + int-cast (`issues_extract.py:69,124-146`); no NAV sink. Filename string → audit only (LOG). |
| 7 | results-dir discovery / `RESULTS_DIR_NAME` marker | SAFE | Scan flow refuses to start if a `*_VULNHUNT_RESULTS_*` dir is pre-planted (`_check_no_prior_results`, `runner.py:411-431`); the dir name is agent-generated from the sanitized repo name (`runner.py:400-408`). Not attacker-controlled → the unsanitized `RESULTS_DIR_NAME` marker (`issues_render.py:160`) is not a live vector; downstream also strict-validated. |
| 8 | LLM Finding fields | mostly SAFE / one CROSS-CLASS | Human-visible fields HTML+markdown-escaped via `_sanitize_for_issue_body` (`issues_render.py:104-118`, CWE-79 handled). `f.vulnfix_key`/`SCAN_DATE` are format-safe (hex / `\d{4}-\d{2}-\d{2}`). Only unsanitized attacker-influenceable field is `f.id` (CROSS-CLASS above). |
| 9 | clone git metadata | CROSS-CLASS (LOG) | See above; audit attribution only. |
| 18 | GitHub custom properties | CROSS-CLASS (LOG) / SAFE | Values coerced to strings, emitted as optional audit/findings metadata (`repo_properties.py`); no NAV decision. |
| 19 | open issues for dedup | **CANDIDATE (VULN-001)** + SAFE(semantic) | Key-pass forgeable (VULN-001). Semantic-pass content is nonce-enveloped and output-allow-listed to chunk-present issue numbers (`issues_dedup.py:64-96,315-334`) — residual prompt-injection is an INJ/LLM concern, not a NAV auth bypass. |
| 20 | config + env `VULNHUNT_*` | NO-MATCH (NAV) | Operator-owned config; no attacker path. |
| 21 | broker token files | SAFE (NAV) | Read from operator-controlled `broker_token_dir` (`token_client.py:96-112`); requires only non-empty `token` string. Not attacker-reachable. Confused-deputy: `BrokerTokenAuth` re-resolves per request; role fixed by call site, not by input. |
| 22 | `--commit` SHA | SAFE | Hex-validated `^[0-9a-f]{7,40}$` before any git argv (`clone.py:28,205-208`); operator-supplied. |

### Absent-input / conditional-validation-bypass analysis
No security-critical check in this partition is gated on the *presence* of an
attacker-suppliable header/cookie/param (there is no request surface). The token
attach in `inject_token` fails **closed** (`allowed_path_prefixes` empty ⇒ deny all,
`_url.py:97-119`). No CVB candidate.

### Authorization-helper coverage audit
N/A for a no-request-surface CLI: there are no sibling request handlers to compare;
all GitHub writes uniformly carry the operator's `scan` token via `BrokerTokenAuth`.

---

## Observations (non-NAV, noted for completeness)
- **`agent/config.py:775-783`**: the `token_path_prefixes=tuple(...)` generator is
  missing its closing `)`, producing a hard `SyntaxError` at line 783 (verified via
  `ast.parse`). This is a functional break (module fails to import), not a NAV
  vulnerability — but note it would prevent the confused-deputy scoping config from
  loading at all if the module otherwise imported. Flagged for the LOG/build reviewers.
