# Phase 3 — Batch 1 (VULN-001 … VULN-009)

**Target**: `/Users/schenksj/tmp/x/vulnhunter` — branch `main`, commit `8c2e20a`
**Mode**: READ-ONLY. No dependency was installed, no project code was executed,
and **no exploit test in this batch was run**. Every PoC is a static source→sink
trace plus the literal payload that would trigger it; every test file carries a
`!!! NOT RUN !!!` header. All nine findings were re-read against production
source before any artifact was written.

**Scope**: VULN-001 … VULN-009 only. VULN-010 … VULN-036 belong to other agents
and no file was written for them.

---

## Assignment table

| VULN-NNN | Severity | CWE | Sink (file:line) | PoC | Exploit test |
|---|---|---|---|---|---|
| VULN-001 | Medium | CWE-1427 | `vulnhunter-agent/agent/issues_extract.py:199-206` | `poc/VULN-001.md` | `exploit_tests/test_vuln_001.py` |
| VULN-002 | Medium | CWE-116 | `vulnhunter-agent/agent/issues_render.py:158-164` → `templates/issue_body.md:41` | `poc/VULN-002.md` | `exploit_tests/test_vuln_002.py` |
| VULN-003 | Medium | CWE-345 | `vulnhunter-agent/agent/issues_dedup.py:113-114` | `poc/VULN-003.md` | `exploit_tests/test_vuln_003.py` |
| VULN-004 | Low | CWE-706 | `vulnhunter-agent/agent/clone.py:52` (→ `:81`, `:83-85`) | `poc/VULN-004.md` | `exploit_tests/test_vuln_004.py` |
| VULN-005 | Medium | CWE-345 | `vulnhunter-agent/agent/verify_extract.py:228-232` | `poc/VULN-005.md` | `exploit_tests/test_vuln_005.py` |
| VULN-006 | Medium | CWE-441 | `vulnhunter-agent/agent/_url.py:75` (→ `:123`) | `poc/VULN-006.md` | `exploit_tests/test_vuln_006.py` |
| VULN-007 | Low | CWE-290 | `vulnhunter-agent/agent/verify_post.py:80`, `:190-199` | `poc/VULN-007.md` | `exploit_tests/test_vuln_007.py` |
| VULN-008 | Low | CWE-345 | `vulnhunter-agent/agent/_body_reconstruct.py:75-80` | `poc/VULN-008.md` | `exploit_tests/test_vuln_008.py` |
| VULN-009 | Low | CWE-1284 | `vulnhunter-agent/agent/_github_verify.py:410`, `:427` | `poc/VULN-009.md` | `exploit_tests/test_vuln_009.py` |

Row count = 9 = the batch assignment. No finding was dropped or merged.

### Test convention

Each test file contains two kinds of assertion, both clearly labelled:

- **`test_exploit_*`** — documents the *current* behaviour. Expected to PASS
  today and FAIL once the finding is fixed. These are the exploitability proof.
- **`test_<security requirement>`** — asserts the *secure* behaviour. Expected to
  **FAIL against current code and PASS once fixed**, per the batch brief. These
  are written at the level of the vulnerability class, not the specific payload,
  so a fix that only blocks the sample payload will not turn them green.

Several files also carry a *regression guard* asserting the legitimate path still
works after the fix (e.g. `test_legitimate_paths_still_authorized` in
`test_vuln_006.py`, `test_agent_authored_history_still_reconstructs` in
`test_vuln_008.py`).

### Chain structure within the batch

Three findings form a single kill chain, and each link is independently
exploitable and independently fixable:

```
VULN-001 (prompt injection, no nonce envelope)
   -> attacker controls every extractor output field, including `id`
VULN-002 (unsanitized `id` breaks out of the marker comment)
   -> attacker plants a well-formed `<!-- vulnfix-key: … -->` marker
VULN-003 (planted marker accepted as proof of duplication)
   -> a genuine finding is permanently, silently suppressed; run exits 0
```

A second, shorter chain runs through the verify path:

```
VULN-005 (unattributed comment steers the verdict)
   -> VULN-007 (LLM-authored comment + reopen published as the operator)
```

VULN-004 and VULN-006 both widen the verifier's trusted read root, feeding
VULN-007's disclosure surface. VULN-008 and VULN-009 are deliberately **not**
merged: different sinks, disjoint fixes (identity verification vs. window
completeness), and fixing either leaves the other fully exploitable.

---

## Fix strategies

> Descriptions only — **no edits were applied to the target codebase.**
> Each strategy targets the vulnerability *class*, not the sample payload.

### VULN-001 — extractor prompt has no nonce envelope (CWE-1427)

**Strategy**: Extract the nonce-envelope construction that already exists in
`issues_dedup.py:137-162` into a single shared helper in `_llm.py` (e.g.
`_llm.wrap_untrusted(payload, *, label) -> str`), and route *every* prompt that
interpolates untrusted content through it. Pair it with a shared
data-only directive appended to each system prompt.

**Files to change**:
- `vulnhunter-agent/agent/_llm.py` — new `wrap_untrusted()` helper +
  `UNTRUSTED_DATA_DIRECTIVE` constant.
- `vulnhunter-agent/agent/issues_extract.py:200-206` — replace the fixed
  `----- BEGIN/END REPORT -----` literals with the helper.
- `vulnhunter-agent/agent/issues_extract.py:72-105` — append the directive to
  `_EXTRACTOR_SYSTEM`.
- `vulnhunter-agent/agent/issues_dedup.py:137-162` — refactor to call the shared
  helper (behaviour-preserving), so the two sites cannot drift again.

**Why this works**: A `secrets.token_hex(8)` nonce generated per call is not
present in the attacker's repository at the time they author the README, so no
README can reproduce the closing delimiter. This eliminates *delimiter breakout*
as a class rather than blocking one literal. Centralizing it means the next
prompt-building site inherits the control by construction — the root cause here
is a per-site omission, and a shared helper is what removes the opportunity to
omit. Residual risk remains (semantic injection inside a correctly-delimited data
region is not fully solvable), which is why the following two fixes matter
independently.

**Defense in depth**: validate the extractor's output against the finding schema
before use, and treat a sudden drop to zero findings on a repo that previously
had findings as an anomaly to surface rather than a clean scan.

---

### VULN-002 — unsanitized `Finding.id` in the marker comment (CWE-116)

**Strategy**: Make `Finding.id` a *validated* type rather than a free string.
Normalize and constrain it at the trust boundary in `_coerce_finding` — reuse the
`canonical` value the function already computes and currently throws away — and
reject any finding whose id does not match `^VULN-\d{3}$` after normalization.
Independently, harden the renderer so no field can alter the body's marker
structure.

**Files to change**:
- `vulnhunter-agent/agent/issues_extract.py:151-163` — set `id=canonical` (or
  reject when the regex does not match) instead of storing raw `fid`.
- `vulnhunter-agent/agent/issues_render.py:153-160` — apply a
  marker-safe encoder to `VULN_ID`, `IDEMPOTENCY_KEY` and `RESULTS_DIR_NAME`.
  A dedicated `_sanitize_for_marker()` that strips `-->`, `<!--`, CR/LF and
  anything outside `[A-Za-z0-9._:-]` preserves exactness for legitimate values
  while making breakout impossible.
- `vulnhunter-agent/agent/issues_render.py:162-170` — after substitution, assert
  each marker appears exactly once and raise (not warn) on mismatch.

**Why this works**: The current comment at `:153-154` — *"NOT sanitized so the
footer markers stay exact"* — states a real requirement, and the fix honours it:
values that are already well-formed pass through byte-identical, so downstream
readers are unaffected. The vulnerability class is *"an unconstrained string
determines document structure"*, and constraining the value at its origin closes
it for all three markers and any marker added later. The post-render structural
assertion is the layer that catches a future field being added to the unsanitized
block, which is exactly how this bug arose.

---

### VULN-003 — dedup marker accepted with no provenance (CWE-345)

**Strategy**: Two independent changes. (a) Require provenance: only honour a
`vulnfix-key` marker found in an issue whose author is the agent's own GitHub
identity. (b) Tighten the reader: make `_KEY_RE` length-exact and share one
regex across all three consumers.

**Files to change**:
- `vulnhunter-agent/agent/issues_fetch.py:170-183` — capture the issue author
  login (and ideally `author_association`) on `OpenIssue`.
- `vulnhunter-agent/agent/issues_dedup.py:103-115` — in `_key_pass`, skip issues
  not authored by the agent's own account before harvesting keys.
- `vulnhunter-agent/agent/issues_dedup.py:40` — `[0-9a-f]{16}`, moved to a shared
  module alongside `verify_extract.py:77-78` and `issue_intake.py:35` so the three
  readers cannot disagree again.
- `vulnhunter-agent/agent/issues.py:943-958` — log suppressed findings at
  WARNING with the matched issue number, so a suppression is always visible.

**Why this works**: Marker presence answers *"does this string appear?"*; the
security question is *"did this tool write it?"* Binding the marker to the
author identity that GitHub itself attests answers the actual question and closes
the self-feeding-pool problem — an attacker cannot author an issue as the agent's
account. The label filter is not a substitute, because agent-created issues carry
the label by default, so the poisoned issue is inside the trusted pool.

**Stronger alternative (recommended if operationally feasible)**: sign the key —
`HMAC(operator_secret, location|cwe|root_cause)[:16]` — and verify the MAC on
read. This removes the derivability that makes the forgery cheap and does not
depend on author metadata. It requires a key-rotation story and invalidates
existing markers, so it is the follow-on rather than the immediate fix.

---

### VULN-004 — `_derive_repo_name` permits `..`; owner dropped (CWE-706)

**Strategy**: Two defects, two fixes. (a) Remove `.` from the safe charset in
`_derive_repo_name` and reject any result that is empty or dot-only. (b) Key the
clone directory on the *full* `owner/repo`, not the last segment, and verify on
reuse that the existing clone's `origin` matches the requested URL.

**Files to change**:
- `vulnhunter-agent/agent/clone.py:44-53` — charset `[^A-Za-z0-9_-]` (matching
  `verify._sanitize_clone_subdir`, which already gets this right), plus a
  `SHA-256`-prefix fallback for empty results.
- `vulnhunter-agent/agent/clone.py:81` — derive the name from owner *and* repo.
- `vulnhunter-agent/agent/clone.py:83-85` — before returning a reused clone,
  assert `target` is strictly inside `base` (`target.resolve().is_relative_to(base)`)
  and that its `origin` remote matches `repo_url`.

**Why this works**: The containment assertion is the class-level control — it
holds regardless of what the name-derivation function does, so a future
regression in the charset cannot re-open the traversal. The correct sanitizer
already exists 40 lines away in `verify._sanitize_clone_subdir` and its docstring
documents this exact bug; the fix is to apply the same rule at the layer that
actually builds the path. Keying on `owner/repo` plus an origin check turns clone
reuse from name-based (spoofable) into identity-based.

---

### VULN-005 — comment bodies trusted with no author check (CWE-345)

**Strategy**: Carry authorship into the narrative and make it a first-class input
to the verifier's evaluation. Request `author_association` from the GitHub API,
store it on `IssueComment`, and render it in each comment header. Add an
operator-configurable minimum association for comments admitted as *fix
narrative* (default: `OWNER`/`MEMBER`/`COLLABORATOR`); comments below the
threshold are either excluded or rendered in a clearly-separated
"unverified third-party comments" section.

**Files to change**:
- `vulnhunter-agent/agent/_github_verify.py:86-94` — add
  `author_association: str` to `IssueComment`.
- `vulnhunter-agent/agent/_github_verify.py:298-308` — populate it from the REST
  payload's `author_association` field (already returned by the API; currently
  discarded).
- `vulnhunter-agent/agent/verify_extract.py:216-232` — filter or partition on
  association; include it in the section header, e.g.
  `### Comment from @user [association: NONE] (ts)`.
- `vulnhunter-agent/agent/verify_extract.py:279-288` — extend the untrusted-content
  directive to instruct the model to weight claims by association and never accept
  a `NONE`-association claim as evidence of a fix.
- `vulnhunter-agent/agent/config.py` — new `verify.min_comment_association`.

**Why this works**: The class is *"input admitted to a decision with no
authenticity signal."* The existing `BEGIN/END UNTRUSTED USER CONTENT` markers
are a genuine and well-built prompt-injection control, but they tell the model the
text is user-supplied — which is exactly what it expects, since the narrative is
*supposed* to be the developer's. They convey nothing about whether this
particular commenter has any relationship to the repository. Association is data
GitHub already attests and already returns; the fix is to stop discarding it.
Partitioning rather than hard-filtering preserves the legitimate case of a
genuine external contributor while removing the unattributed-claim confusion.

**Defense in depth**: the design already requires that a FIXED verdict rest on
code evidence rather than narrative claims — enforce that structurally by
requiring the disposition's `evidence` block to cite the target commit, and
rejecting a FIXED verdict whose only support is narrative.

---

### VULN-006 — dot-segment bypass of the token path allow-list (CWE-441)

**Strategy**: Apply RFC-3986 dot-segment removal inside `_normalize_repo_path`
so the guard evaluates the same path the consumer will request, and additionally
*reject* rather than merely normalize any path containing a `..` segment
(normalizing silently would let a hostile URL through as a different repo).

**Files to change**:
- `vulnhunter-agent/agent/_url.py:51-60` — after `strip("/")` and the `.git`
  strip, split on `/` and reject the path outright if any segment is `.` or `..`
  (also reject percent-encoded `%2e%2e`, since `urlparse` does not decode).
- `vulnhunter-agent/agent/_url.py:63-77` — `_path_is_authorized` returns `False`
  on a rejected path.
- `vulnhunter-agent/agent/clone.py:98-109` — as a second layer, re-derive the
  effective path from the *post-injection* URL and assert it is still under an
  authorized prefix before the URL reaches the git argv.

**Why this works**: The class is a *parser-differential*: the guard and git
disagree about what a path means, and the token is granted on one reading and
spent on the other. Making the guard's normalization match RFC-3986 — which is
what git/libcurl implement — removes the differential. Rejecting rather than
normalizing is the stronger choice because it fails closed: an operator who
authorized `acme` never intended `acme/../anything` to be a meaningful input, so
there is no legitimate traffic to preserve. The rest of `inject_token` (host
equality, userinfo pre-emption, empty-tuple deny-all) is correct and unchanged.

**Note on reachability**: on stock config the prefix tuple is empty and denies
all attachment, so this is conditional today. It should still be fixed at
priority, because the guard exists precisely to make the cross-repo feature safe
and currently does not — the bug goes live the moment the feature is enabled.

---

### VULN-007 — LLM verdict comment posted verbatim; verdict drives reopen (CWE-290)

**Strategy**: Stop treating LLM-authored prose as publishable content. Render the
verdict comment from a **server-owned template** with bounded slots, and defang
the free-text narrative: strip code fences, autolinks and `@`-mentions, cap
length, and place the remainder inside a blockquote or fenced block so it renders
as inert quoted text rather than active markdown.

**Files to change**:
- `vulnhunter-agent/agent/verify_post.py:55-80` — replace the bare
  `f"{banner}\n\n{issue_comment_md}"` concatenation with template rendering plus
  a `_defang_narrative()` transform.
- `vulnhunter-agent/verify_disposition.schema.json:110-114` — add `maxLength`
  and drop the "Posted verbatim" language from the description, so the schema
  stops advertising the property that makes this exploitable.
- `vulnhunter-agent/agent/verify_post.py:190-199` — require corroboration for the
  reopen: only reopen when the disposition's `gates`/`evidence` block carries a
  concrete code citation, not on the verdict enum alone.

**Why this works**: The existing banner is real defense — it is server-owned,
bounded, unspoofable from the narrative, and it is why this sits at Low. But it
is *presentation*: a blockquote above the payload constrains nothing about what
the payload contains or how it renders. Defanging attacks the class — *"model
output becomes active content under a trusted identity"* — by removing the
capabilities (executable-looking fences, live links, mentions) that give a
published comment its phishing value, independent of what the model was
persuaded to write. Gating the reopen on evidence rather than the enum removes
the state-change primitive from pure model control.

---

### VULN-008 — oldest edit trusted as the original body (CWE-345)

**Strategy**: Verify the editor identity before treating a snapshot as the
authoritative original. Pass the editor login through to `reconstruct_original`
(it is currently dropped at the call boundary) and accept the oldest snapshot
only when its editor is the agent's own account. When it is not, either abort per
the module's existing §14 hard-stop policy or downgrade the archival comment's
language so it stops asserting authenticity it cannot support.

**Files to change**:
- `vulnhunter-agent/agent/verify.py:556-562` — include `"editor": e.editor` in the
  projection instead of dropping it, and pass the agent's own identity.
- `vulnhunter-agent/agent/_body_reconstruct.py:43-92` — accept an
  `expected_editor` parameter; raise `DiffApplyError` when the oldest snapshot's
  editor does not match.
- `vulnhunter-agent/agent/verify_post.py:44-52` — soften `_ARCHIVAL_HEADER` to
  state who authored the snapshot, so the published claim matches what was
  verified.

**Why this works**: The information needed for the check is already fetched
(`_github_verify.py:531-538`) and already logged (`verify.py:545-554`) — it is
simply never used in a predicate, and is explicitly discarded one line before the
sink. The class is *"a value is published under an authenticity claim the code
never established."* Either establish the claim (identity check) or stop making
it (header rewording); the fix does both.

**Root-cause alternative (stronger)**: the agent authored the original body, so
it can record a hash of what it posted at issue-creation time (in the issue's own
marker footer, or in the audit log) and verify any reconstruction against it.
That removes the dependency on GitHub's edit history entirely and also closes
VULN-009. Recommended as the durable fix.

---

### VULN-009 — edit window clipped at 100 with no detection (CWE-1284)

**Strategy**: Make truncation *observable*, then handle it. Add
`pageInfo { hasNextPage endCursor }` and `totalCount` to both GraphQL queries and
follow the cursor to completion; where full pagination is undesirable, return an
explicit completeness signal so the caller can refuse rather than guess. Apply
the same treatment to the byte-budget `break`.

**Files to change**:
- `vulnhunter-agent/agent/_github_verify.py:406-420` and `:422-436` — add
  `pageInfo`/`totalCount` to the selection set and an `$after: String` cursor
  variable.
- `vulnhunter-agent/agent/_github_verify.py:439-544` — loop on `hasNextPage`;
  return a result object carrying `edits` plus `complete: bool` rather than a
  bare list. Set `complete=False` at the `max_total_bytes` break
  (`:523-531`), which currently logs a warning the caller cannot branch on.
- `vulnhunter-agent/agent/verify.py:519-562` — when `complete` is False, raise
  `DiffApplyError` rather than reconstructing from a partial window.
- Optionally request `userContentEdits(last: N)` for the reconstruction use case,
  since the *oldest* nodes are what this consumer needs.

**Why this works**: Today the defect is not that truncation is mishandled — it is
that truncation is **unobservable**, because `pageInfo` is not even selected.
Selecting it converts a silent wrong answer into a detectable condition, which is
the prerequisite for any correct handling. The failure mode being fixed is
*confidently returning the wrong body*, and a system that cannot detect its own
truncation can never avoid it. The `first: 100` cap is a legitimate CWE-400
resource control and is kept — the fix separates *bounding* from *pretending the
bound was not reached*.

This is a genuinely distinct fix from VULN-008: pagination does not authenticate
an editor, and an editor check does not detect a clipped window. Both are
required.

---

## Cross-cutting observations

Three patterns recur across this batch and are worth addressing structurally
rather than per-finding:

1. **Available authenticity metadata is fetched and discarded.**
   `author_association` (VULN-005), `UserContentEdit.editor` (VULN-008),
   `pageInfo` (VULN-009), and the issue author on `OpenIssue` (VULN-003) are all
   either returned by the API and dropped, or captured and used only for logging.
   Four of the nine findings would not exist if identity/completeness metadata
   were carried to the decision point as a matter of course. A useful rule:
   *if a value is logged for diagnostic purposes at a trust boundary, ask why it
   is not also checked there.*

2. **The correct control exists elsewhere in the same codebase.** VULN-001's
   nonce envelope is implemented in `issues_dedup.py`; VULN-004's `.`-stripping
   sanitizer is implemented in `verify._sanitize_clone_subdir` — with a docstring
   describing this exact bug. Both are per-site omissions, not design positions.
   Extracting these into shared helpers (as proposed above) converts "remember to
   apply the control" into "the control is applied by construction."

3. **Warnings used where rejections are required.** `issues_render.py:165-169`
   warns about unfilled placeholders and returns the body anyway;
   `_github_verify.py:523-531` warns about truncation and returns a list
   indistinguishable from a complete one; `clone.py:156-164` warns when token
   scrubbing fails. A log line is not a control — nothing downstream can branch
   on it. Where the invariant is security-relevant, these should raise.
