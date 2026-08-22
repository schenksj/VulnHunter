# SG-6a — LOG class trace results

**Partition:** SG-6a — fix gate dispatch chain (`run-gates.py` + dispatched gate scripts)
**Class group:** LOG (race conditions, cache isolation, credential scope, resource exhaustion,
prototype pollution, crypto issues, integer overflow)
**Repo:** `/Users/schenksj/tmp/x/vulnhunter` @ `main` / `8c2e20a` — READ-ONLY static analysis.

## Disposition summary

| # | Disposition | Note |
|---|---|---|
| 65 | **CANDIDATE** → VULN-601 | `result["files_modified"]` splatted into gate-3 argv; injects `--base-ref` → Gate 3 (scope) bypass. Also **CROSS-CLASS (INJ, CWE-88)**. |
| 65 | SAFE (other branches) | Gate 2/5/6/7 builders fail closed — see "Gate builders proven safe" below. |
| 69 | **CANDIDATE** → VULN-604 | citation-regex `file` reaches `Path.__truediv__` + `open()` with no traversal/absolute guard (`validate-verification.py:99-107`). Low; Gate 3 partially self-cancelling — documented. |
| 72 | **CANDIDATE** → VULN-603 | quadratic-complexity scan of attacker-shaped body in `check-severity-mask.py` (CWE-407/1333). Low. |
| 72 | SAFE (other consumers) | `check-body-completeness.py`, `check-idempotency.py`, `validate_pr_body.py`, `pr-body-check.py` — linear regexes, no sinks. |
| 73 | **CANDIDATE** → VULN-602 | diff-derived TLS/crypto trust-chain checker fails open (`crypto-trust-chain-checkers.py:315-333`). |
| 73 | SAFE (ReDoS) | Every diff-matched regex in `compute-completeness-tier.py` / `crypto-trust-chain-checkers.py` audited: no nested quantifiers, no overlapping alternation. No catastrophic backtracking. |
| 77 | **SAFE** | `VULNFIX_SKILL_REEXEC` — see analysis below. |

---

## Candidates

### [VULN-601] LLM-authored `files_modified` injects gate-script options, bypassing the Gate 3 scope control

- **Input**: #65 — `result["files_modified"]` from the worker's `group-NNN_result.json` (trust **M**, LLM-authored, derived from AP-A repository content)
- **Class**: CWE-88 (argument injection) → CWE-693 / logic-flaw: security-control bypass
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/run-gates.py:84-91` (builder) → `vulnhunter-fix/scripts/check-scope.py:42-59` (sink)
- **Gate 0 (intended behavior?)**: No. Gate 3 exists specifically to *catch* files the model changed but did not declare (`check-scope.py:2-6`, REQ-GAT-004). A path that lets the declaring party disable the check is a validation being conditionally skipped — explicitly outside Gate 0.
- **Gate 1 (reachable?)**: Production. `run-gates.py` is the mandated pre-delivery step — `vulnhunter-fix/prompts/verify.md:531-543` (Step 8), enforced by `prompts/deliver.md:485,490` before any `gh` call. `GATE_ROUTING["gate3_scope"]` (`run-gates.py:172-176`) is unconditional and `gate3_scope` is in `REQUIRED_GATES` (`run-gates.py:211`).
- **Gate 2a (attacker-controlled?)**: Yes. `files_modified` is written by the fix worker LLM into `group-NNN_result.json`; that model's context is the untrusted target repository (AP-A). `_load_json` (`run-gates.py:218-228`) does `json.loads` only — no schema check at this point. The result schema itself (`vulnhunter-fix/references/result-schema.json:137-141`) constrains `files_modified` to `{"type":"string","minLength":1}` — **no `pattern`, no leading-`-` prohibition, no `maxItems`** — and `validate-result.py` runs at Step 9, *after* the gates.
- **Gate 2b (sanitization?)**: **None on this path.** `run-gates.py:88` does `["--repo-root", …, "--branch", ctx.branch, "--files-modified", *files]` — `*files` is the trailing splat, so argparse's `nargs="*"` (`check-scope.py:88`) stops at the first element that looks like an option and hands it to the parser as a real flag. The authors clearly anticipated flag-shaped input — `_looks_like_ref` (`check-scope.py:23-25`) guards `--branch`/`--base-ref` — but nothing validates the `files_modified` *elements* before splatting them.
  Compounding defect: `_looks_like_ref`'s traversal clause is a **tautology** —
  `".." not in value.split("..", 1)[0]` inspects only the substring *before* the first `..`, which by construction can never contain `..`. The check never rejects anything. Only the leading-`-` test is live.
- **Gate 3 (new capability?)**: Yes, and it is not obtainable otherwise. Without the injection the model must enumerate every touched file in `files_modified`, which is persisted in the result artifact and rendered into the PR body — i.e. the extra file is *visible*. With the injection the model lists one innocuous path and silently nulls the comparison, so an undeclared modification ships in a PR opened under the **operator's** GitHub identity with no artifact ever naming it. Per `_common.md`'s Gate-3 baseline, "emit content under the operator's GitHub identity" is not in AP-A's baseline capability.
- **Entry Point**: EP-11 `scripts/run-gates.py`, invoked from `prompts/verify.md` Step 8.
- **Data Flow**:
  1. Worker LLM writes `.work/<repo>/.vulnfix-manifests/group-NNN_result.json` (AP-A-influenced).
  2. `run-gates.py:267` `_load_json(..., strict=True)` → `ctx.result` (`run-gates.py:276`).
  3. `run-gates.py:85` `files = ctx.result.get("files_modified") or []`.
  4. `run-gates.py:87-88` `args = [..., "--files-modified", *files]` — no per-element validation.
  5. `run-gates.py:293` `subprocess.run([sys.executable, "check-scope.py", *argv_tail])`.
  6. `check-scope.py:88-90` argparse consumes `--base-ref` out of the `nargs="*"` run.
  7. `check-scope.py:29` `base_ref = args.base_ref`; `:42` `_looks_like_ref(base_ref)` passes for any non-`-` value.
  8. `check-scope.py:55-59` `git -C <root> diff --name-only <base_ref>...<branch> --`.
- **Exploit shape**: `"files_modified": ["src/auth.py", "--base-ref", "<branch-name>"]`.
  Step 7 yields `git diff --name-only <branch>...<branch>` → empty stdout → `diff_files = set()` (`check-scope.py:64`) → `unexpected = {} - allowed` is empty (`:69`) → `return 0`. Gate 3 reports pass over a diff it never examined. `--repo-root` and `--test-file` are injectable by the same mechanism (`--repo-root` to a clean unrelated checkout is an equivalent primitive).
- **Root Cause**: A list of untrusted strings is splatted into the *trailing* position of a child process's argv with no `--` separator and no per-element `-`-prefix rejection, so list elements are promoted to option flags of the very gate they are supposed to be checked by.
- **Exploitability**: Single artifact write, fully deterministic, no race. The only prerequisite is influence over the worker LLM's result JSON — the partition's stated trust level for this input.
- **CROSS-CLASS**: (input #65, `run-gates.py:88` → `check-scope.py:55`, suspected class: **INJ**, CWE-88 argument injection). The argv-construction defect itself belongs to INJ; reported here because its realised effect is a logic/security-control bypass.

---

### [VULN-602] Crypto trust-chain "transport encrypted" checker fails open on the standard TLS-disabling idioms

- **Input**: #73 — unified diff (`--diff <path>` or stdin), trust **M**
- **Class**: CWE-295 (improper certificate validation) detection bypass / CWE-1287 improper validation of specified type of input
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:315-333`
- **Gate 0 (intended behavior?)**: No. `TRANSPORT_DENIED` is an explicit deny-list whose stated purpose (module docstring `:11`, `:305-320`) is to force `transport_encrypted=False` when the fix disables TLS. It failing to fire on the mainstream idioms is a defect in the control, not a feature.
- **Gate 1 (reachable?)**: Production. `crypto-trust-chain-checkers.py` is the mechanical populator of the sidecar's `crypto_trust_chain` object (REQ-CWE-009); that object is consumed at `compute-completeness-tier.py:131-136`, where any `False` among the four booleans raises `mitigation.crypto_trust_chain_incomplete` and forces the MITIGATION tier. Tier then drives Gate 2's required-section set (`run-gates.py:60`, `check-body-completeness.py:111-112`).
- **Gate 2a (attacker-controlled?)**: Yes — the diff is the fix the worker LLM wrote, AP-A-influenced.
- **Gate 2b (sanitization?)**: None; the deny-list *is* the control and it is incomplete:
  - `r"insecure_skip_verify\s*:\s*true"` (`:319`) is snake_case with **no `re.IGNORECASE`**. Go's actual field is `InsecureSkipVerify: true` → no match. Meanwhile `r"tls\.Config\{"` is in `TRANSPORT_APPROVED` (`:310`), so `tls.Config{InsecureSkipVerify: true}` returns **`(True, "approved transport: tls.Config{")`**.
  - `r"verify=False"` (`:318`) is a literal with no whitespace tolerance — `requests.get(u, verify = False)` does not match, and any `https://` elsewhere in the diff then satisfies `TRANSPORT_APPROVED[0]`.
  - Python's `ssl._create_unverified_context()` / `ssl.CERT_NONE` / `check_hostname = False` are absent from the deny-list entirely.
  Related fail-open in the same module: `_weak_key_parameter` (`:198`) enumerates modulus sizes as a literal alternation `(512|768|1024|2048|3072|4096|8192)`, so a non-listed weak size (e.g. `1536`) never trips `rsa_min_bits`; and `check_key_source_approved` (`:266-283`) — unlike `check_algorithm_approved`, which strips comments at `:224` — does **not** call `_strip_line_comment`, so an approved key-source term (`vault`, `aws_kms`, …) appearing in a code comment green-lights `key_source_approved`.
- **Gate 3 (new capability?)**: Yes. The outcome is that a fix which ships with certificate verification disabled is classified `transport_encrypted=True`, the `mitigation.crypto_trust_chain_incomplete` signal never fires (`compute-completeness-tier.py:131-136`), and the remediation is reported to the operator as a complete (FULL-eligible) crypto fix with no `## Residual Risk` section required. There is no other code path in the pipeline that re-checks TLS verification — this checker is the sole mechanical control (docstring `:9-11`).
- **Entry Point**: `scripts/crypto-trust-chain-checkers.py --diff -` (REQ-CWE-009 sidecar population), consumed downstream by `compute-completeness-tier.py`.
- **Data Flow**: fix diff → `_read_diff` (`:117-120`) → `_added_lines` (`:123-130`) → `check_transport_encrypted` (`:323-333`) → `TrustChainResult.transport_encrypted` (`:347`) → sidecar `crypto_trust_chain` → `compute-completeness-tier.py:131-136` → tier → `run-gates.py:60` → `check-body-completeness.py:111`.
- **Root Cause**: A security deny-list written as case-sensitive, whitespace-exact literals against source text whose real-world spellings differ by case and spacing, combined with an allow-list (`tls.Config{`) that matches the *container* of the insecure setting.
- **Exploitability**: Deterministic; no race, no timing. Requires only that the fix diff contain the idiomatic Go/Python TLS-disable spelling.

---

### [VULN-603] Quadratic-complexity severity-mask scan on an attacker-shaped artifact body

- **Input**: #72 — PR/issue body markdown, trust **M**
- **Class**: CWE-407 (inefficient algorithmic complexity) / CWE-1333, CWE-400
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/check-severity-mask.py:64-102`
- **Gate 0 (intended behavior?)**: No — an unbounded-cost scan is not a feature.
- **Gate 1 (reachable?)**: Production. `GATE_ROUTING["gate1_severity_mask"]` (`run-gates.py:163-167`) with `_build_gate1_invocations` (`:52-56`) passing both `--pr-body` and `--issue-body` paths; `gate1_severity_mask` is in `REQUIRED_GATES` (`:209`).
- **Gate 2a (attacker-controlled?)**: Yes — the body is rendered by the LLM from AP-A repository content.
- **Gate 2b (sanitization?)**: None. No length cap on the body is applied anywhere before `path.read_text()` (`:91`).
- **Gate 2b detail — the complexity**: `scan()` iterates every `\bcritical\w*` match (`:93`) and per match performs:
  - `_matches_safe_phrase(text, …)` → `text_l = text.lower()` **inside the function** (`:73`), i.e. a full O(len(text)) lowercase per match; then, for each of 5 safe phrases, a `str.find` walk advancing by 1 from index 0 (`:76-85`) that re-scans all prior occurrences.
  - `text[:m.start()].count("\n")` (`:96`) — an O(m.start()) prefix copy per match.
  With N matches over a body of length L, total work is O(N·L) for the lowercasing alone. A ~1 MB body of repeated `criticality ` (N ≈ 10^5) yields ~10^11 character operations plus O(N²) `find` steps.
- **Gate 3 (new capability?)**: Bounded but real. Under `run-gates.py` the `_run` timeout of 60 s (`:231,238`) converts the hang into `rc=-1` → `all_pass=False`, so delivery **fails closed** — the gained capability is 60 s of pinned CPU per invocation, not a bypass. `check-severity-mask.py` also has a standalone `main()` (`:105-116`) with **no timeout**, where the hang is unbounded. Classified Low on that basis.
- **Entry Point**: EP-11 `run-gates.py` Gate 1; also direct CLI (`check-severity-mask.py <path> ...`).
- **Data Flow**: LLM-rendered `.work/delivery/pr-body-VULN_NNN.md` → `run-gates.py:53-56` → `check-severity-mask.py:111` `scan(Path(arg))` → `:91` `read_text()` → `:93` `finditer` → `:94` `_matches_safe_phrase` → `:73` per-match `text.lower()`.
- **Root Cause**: An invariant computation (`text.lower()`) placed inside a per-match helper instead of being hoisted, plus a linear-rescan containment test, over an uncapped attacker-shaped input.
- **Exploitability**: Requires steering the model to emit a large repeated-token body; contrived but within the stated AP-A/M threat model. Fails closed under the orchestrator.

---

### [VULN-604] Verification-table citation path escapes the worktree (traversal + absolute path)

- **Input**: #69 — `file` capture from the citation regex in an LLM-authored PR body, trust **M**
- **Class**: CWE-22 (path traversal) / CWE-23
- **Severity**: **Low**
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:49` (regex), `:95-96` (extract), `:99-107` (sink)
- **Gate 0 (intended behavior?)**: No. `_check_citation_exists` is a containment assertion — the docstring (`:8`) says "Cited files exist **at the worktree path**". Resolving outside the worktree defeats the stated contract.
- **Gate 1 (reachable?)**: Production. `GATE_ROUTING["gate6_verification_table"]` (`run-gates.py:184-187`); `_build_gate6_invocations` passes `--worktree <repo-root>` (`:132`); `gate6_verification_table` is in `REQUIRED_GATES` (`:213`).
- **Gate 2a (attacker-controlled?)**: Yes — the PR body is LLM-rendered from AP-A repo content.
- **Gate 2b (sanitization?)**: **None.** `CITATION_RE = r"\(([^:()]+):(\d+)\)"` (`:49`) excludes only `:`, `(`, `)` — `/`, `.`, and a leading `/` all pass. `_check_citation_exists` (`:99-107`) does `p = worktree / file` with no `resolve()`, no `is_relative_to(worktree)` check, and no leading-separator rejection. Because `pathlib.Path.__truediv__` discards the left operand on an absolute right operand, `(/etc/hosts:1)` resolves to `/etc/hosts` outright; `(../../../../etc/hosts:1)` traverses. `p.open()` then counts lines (`:104-105`). Contrast `_load_sidecar_for_vuln` (`:110-113`), whose `vuln_id` is digit-constrained by `VULN-(\d+)` (`:249`) and is therefore safe.
- **Gate 3 (new capability?)**: **Weak — documented honestly.** Two effects, both partly pre-existing:
  (a) *Gate bypass*: a fabricated `yes` cell can be justified by an out-of-tree citation. But the same outcome is already reachable in-tree — `_check_citation_exists` verifies only **existence and line count, never content**, so citing `README.md:1` already satisfies any `yes` cell. Gate 3 elimination applies to this half, cited at `validate-verification.py:104-105`.
  (b) *Filesystem existence + line-count oracle outside the worktree*, surfaced through the pass/fail and the stderr diagnostic at `:264-266`. The authoring agent is a Claude Code skill with local Read tools, so this is largely redundant with its existing access.
  Reported rather than dropped because the missing containment check is unambiguous and cheap to fix; Phase 2b should decide whether (b) clears Gate 3.
- **Entry Point**: EP-11 `run-gates.py` Gate 6.
- **Data Flow**: PR body → `run-gates.py:132` argv → `validate-verification.py:235` `read_text` → `:240` `_parse_table` → `:262` `_extract_citations` (`:95-96`, regex `:49`) → `:263` `_check_citation_exists` → `:100` `worktree / file` → `:104` `p.open()`.
- **Root Cause**: A regex that constrains only the delimiter characters, joined to a base path with no post-join containment assertion.
- **Exploitability**: Trivial to trigger; impact limited by what the check reveals (boolean existence + a line-count threshold).

---

## Proven-safe / no-match analysis (LOG sinks only)

**#77 — `VULNFIX_SKILL_REEXEC` (`_skill_bootstrap.py:52,56`) — SAFE.**
Import-time `os.execv` at `:57`. Gate 2a: the execv *target* `_VENV_PY` is derived purely from `__file__` (`:33-35`), **not** from the env var or from `argv` — the env var only decides *whether* the re-exec happens. Setting `VULNFIX_SKILL_REEXEC=1` suppresses the re-exec, leaving the script on the ambient `python3`; the documented consequence (`:9-13`) is `ModuleNotFoundError` on `rpds.rpds`, i.e. a crash, not a bypass. Gate 3: causing execution of a different binary requires writing `<skill-root>/.venv/bin/python3`, which is the same filesystem-write capability that already permits editing the gate scripts themselves — no new capability. Also note `_VENV_PY` is guarded by `os.path.isfile` (`:50`) and `_same_interpreter` compares `realpath` (`:38-43`). No race window: the check and the `execv` are in the same import-time block with no intervening user-controlled operation, and winning it would require the same filesystem write. Not a TOCTOU candidate.

**Gate builders proven safe (input #65, other branches) — argv injection does not generalise:**
- **Gate 2** (`run-gates.py:59-81`): `tier` is bound by `choices=("FULL","MITIGATION","WORKAROUND")` (`check-body-completeness.py:149`) and `sweep_ran` by `choices=("true","false")` (`:151`); a flag-shaped `status` makes argparse error with "expected one argument" → non-zero rc → `all_pass=False`. Fails closed.
- **Gate 5** (`run-gates.py:101-120`): `--files-grouped`/`--files-split` are `type=int` (`anti-merge-check.py:39-42`) and negatives are explicitly rejected (`:52-60`); a flag-shaped value errors → rc 2 → `all_pass=False`. Fails closed. No integer-overflow candidate: Python ints are arbitrary-precision and the ratio at `:62` is guarded against `files_split == 0`.
- **Gate 6/7** (`run-gates.py:132-137,154-157`): argv is built from `--pr-body`, `--repo-root`, `--sidecars-dir`, `--default-branch` — all AP-C operator CLI arguments, not model output. `check-committed-test-naming.py:63-82` passes `--base` into `git rev-parse --verify --quiet` without a `--` separator, but the value's origin is the operator's own `--default-branch`, so Gate 2a fails. **NO-MATCH.**
- **Gate 1** (`run-gates.py:52-56`): positional body paths, operator-supplied. Only the *content* is model-controlled → VULN-603.

**#72, remaining consumers — SAFE.** `check-body-completeness.py` (`_fence_ranges`/`_mask_fences`/`_find_section_content`, `:42-97`) is O(headings × len(text)) — linear, ~8 passes; `re.escape` on the heading (`:88`) means no injectable pattern. `check-idempotency.py:20-21` regexes are anchored on literal HTML comments with bounded classes. `validate_pr_body.py:44-47` and `pr-body-check.py:31-45` use simple alternation/`\d+` — no nested quantifiers. None of these reach a crypto, deserialization, allocation-sizing, or subprocess sink.

**#73, remaining paths — SAFE.** Every diff-driven regex in `compute-completeness-tier.py` (`:103,107,111,114,125,128,147,148`) and `crypto-trust-chain-checkers.py` (`:133-155,197-216,286-320`) was inspected for catastrophic backtracking: no nested quantifiers, no overlapping alternation under a quantifier, no unbounded `(a+)+` shape. `_load_yaml_flat` (`:79-114`) parses only the repo's own `references/*.yaml`, never attacker input. `int(v)` at `:113` and `int(m.group(1))` at `:199,214` are Python arbitrary-precision — no integer overflow (CWE-190) is possible.
`sys.stdin.read()` at `compute-completeness-tier.py:58` / `crypto-trust-chain-checkers.py:119` is an uncapped whole-input read (CWE-400 shape), but the diff is the pipeline's own `git diff` output on a local CLI process — the operator DoS-ing their own machine gains nothing over the Gate-3 baseline. **DESIGN-INTENT.**

**Race conditions — none found.** All twelve scripts in scope are single-threaded, synchronous, fire-and-return: no threads, no `asyncio`, no executors, no queues, no shared mutable store. `run-gates.py:286-295` dispatches gates strictly sequentially. The only check-then-act shapes are `path.is_file()` → `read_text()` (`run-gates.py:219-224`, `validate-verification.py:101-105,111-115,122-124`); the window is local-filesystem-only and any writer already has the operator's privileges — no trust boundary is crossed. **No candidates.**

**Cache/state isolation — N/A.** No cache, no memoisation, no persisted authorization decision anywhere in the partition.

**Credential/policy scope — N/A.** No credential, token, IAM policy, or scope artifact is generated in this partition. No secret is logged: the only variables reaching `print`/stderr are paths, refs, counts, and body excerpts (`run-gates.py:295` echoes `args`, which never contains a token).

**Prototype pollution — N/A.** Python only; no recursive merge.

**Absent-input analysis (mandatory).** Reviewed each input for fail-open on omission:
- `--result` **fails closed** by design: `_load_json(..., strict=True)` at `run-gates.py:267` with the rationale spelled out at `:262-265`. Correct.
- `--sidecar` / `--sidecars-dir` absent → `{}` / `None`. Gate 5 becomes a no-op (`:109-110`) — intentional and excluded from `REQUIRED_GATES` (`:203-207`). Gate 6 with `sidecars_dir=None` still runs `_check_column7`, which fails closed on any `yes` cell it cannot substantiate (`validate-verification.py:155-157`, `:270-281`). Correct — this was a previously-fixed fail-open, per the comment at `:271-278`.
- `--issue-body` absent → Gates 1/2/4 simply skip the issue scope; the PR-body invocation still runs, so the required-gate check at `:300-303` is still satisfied. No bypass.
- `--default-branch` absent → Gate 7 falls back to a HEAD-only scan, which is a **narrowed** check, but it warns loudly on stderr (`check-committed-test-naming.py:104-110`) and only after exhausting `origin/HEAD`, `origin/main`, `origin/master`, `main`, `master` (`:75-78`). Degradation is operator-visible and the input's origin is AP-C (the operator), not an attacker. Not a CVB.
- `result["files_modified"]` absent/empty → `check-scope.py:30-38` returns 1 with an explicit "fabricated result artifact" diagnostic. **Fails closed** — which is precisely why VULN-601 must retain one real path in the list.
No Conditional Validation Bypass candidates.

## Cross-class referrals

- **CROSS-CLASS** (input #65, `vulnhunter-fix/scripts/run-gates.py:88` → `check-scope.py:55`, suspected class group: **INJ**, CWE-88 argument injection). Reported in full above as VULN-601 because its realised impact is a logic/security-control bypass; INJ should evaluate the argv-construction defect (missing `--` separator, missing `-`-prefix rejection on splatted list elements) on its own terms. Note the same missing-`--` pattern recurs at `check-committed-test-naming.py:80` (`git rev-parse --verify --quiet <base>`), though that input is AP-C-controlled.
