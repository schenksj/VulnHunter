# Gap-closing trace — AP-28 .. AP-34 (LLM-output / SDK-event surface)

**Target:** `capitalone/vulnhunter` @ `main [4042d34]` — READ-ONLY static scan.
**Class groups applied:** INJ + NAV + LOG (all three, per the gap assignment).
**Trust level of all seven inputs:** *model* — second-order untrusted. The scan/verify
models read attacker-authored repo text (VULN-019, VULN-027, VULN-035, VULN-080), so
their output inherits that taint. Gate 2a is satisfied for AP-28..AP-32 on that basis
and fails for AP-33/AP-34 (SDK-transport-generated values, no attacker path).

## Disposition summary

| # | Input | Location | Disposition |
|---|---|---|---|
| AP-28 | LLM raw text, pre-parse | `_llm.py:306` | **SAFE (overlap)** — every consumer already dispositioned; no new sink |
| AP-29 | LLM text echoed in error message | `_llm.py:448,453-454` | **SAFE** — `!r` repr + JSON encoding neutralize both log and audit sinks |
| AP-30 | SDK `AssistantMessage` prose | `_stream_events.py:250-256` | **SAFE** — `_redact` applied; `splitlines()` prefixes every line; no parser |
| AP-31 | `ToolUseBlock.input` | `_stream_events.py:89-115` | **CANDIDATE → VULN-126** (Low, CWE-117) |
| AP-32 | `TaskStartedMessage.description` | `_stream_events.py:168-174` | **SAFE** — `_truncate(first, 60)` redacts, escapes `\n`, caps length |
| AP-33 | `ResultMessage` cost / turns / duration | `_stream_events.py:459-466` | **SAFE** — not attacker-controlled (Gate 2a); reporting-only, no budget gate |
| AP-34 | `SystemMessage.data` | `runner.py:1226-1253` | **SAFE** — SDK transport control-plane; only affects retry/abort (Gate 2a) |

Sinks audited across all seven: no `eval`/`exec`/`pickle`/`yaml.load` anywhere in
`vulnhunter-agent/agent/` (grep, 0 hits), so no code-evaluation sink exists on any of
these paths. No SQL, no subprocess, no filesystem-path construction from these values.

---

## AP-28 — LLM raw text before parsing (`_llm.py:306`)

`return "".join(text_parts)` in `_send_prompt`. Traced forward through every hop.

**Immediate consumer (`_llm.py:446-455`).** `_extract_json_block(text)` →
`json.loads`. The extractor (`_llm.py:203-247`) strips an optional fence with
`re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)` and then walks brace depth
with a string-literal-aware scanner. LOG review of that regex: the lazy `.*?` is
anchored by a literal fence prefix, so the scan is O(fences × n) with n bounded by the
model's max output — not catastrophic backtracking, no nested quantifiers, no
demonstrable ReDoS. `json.loads` is a safe parser (no object hooks, no `parse_constant`
override). Not a sink.

**Downstream consumers — all four `call_json` / `call_json_with_fallback` call sites
were traced independently:**

1. `verify_refs.py:145` → `_coerce_sources` (`:163-200`) → `repo_hint` →
   `_process_clone_request` → clone. Already dispositioned: **VULN-006**
   (dot-segment token-path bypass), **VULN-010** (ssh hint bypasses the token-path
   guard), **VULN-045/047** (host allow-list glob admits attacker domains),
   **VULN-090**. No new sink; `claim_excerpt` is `[:200]`-capped, `reason` is
   free text that lands in the same already-covered narrative.
2. `issues_extract.py:209` / `:247` → `_coerce_finding` (`:149-178`). Every field is
   `str(...).strip()`; `fid` is the only one with structure, and the id → issue-body /
   marker path is **VULN-007** (vuln-id issue-body injection), **VULN-086**
   (unsanitized `RESULTS_DIR_NAME`/`SCAN_ID` in bodies), **VULN-087** (no cap on
   finding count / field length). Prompt-envelope absence is **VULN-008**.
3. `issues_dedup.py:259` / `:292` → `_semantic_matches` (`:316-334`) → `duplicate_map`
   → skip-create at `issues.py:927-945`. Numeric issue numbers are constrained to
   `n in chunk_numbers` with an explicit `bool` exclusion (`:326-332`), so the model
   cannot invent an issue number. The suppression capability itself is
   **VULN-084** (forgeable `vulnfix-key`), and `results/sink_driven_results.md:256-258`
   already records the semantic second pass as considered-and-not-raised (per-call
   `secrets.token_hex(8)` nonce envelope at `issues_dedup.py:129-155` is a real
   mitigation, and the residual risk is documented in-code).
4. The `parsed` dict is never stored, never persisted, never re-read — no
   second-order store boundary to exhaust.

**Disposition: SAFE (overlap).** Every reachable effect of this value is already an
existing VULN-NNN. Recorded as overlap rather than a new candidate per the
no-duplication rule; no PoC written.

## AP-29 — model text echoed in the error message (`_llm.py:448,453-454`)

```python
raise LLMError(
    f"{model} returned non-JSON (or malformed JSON): {exc}; "
    f"first 200 chars: {text[:200]!r}"
) from exc
```

Two sinks for the resulting message string:

- **Logs** — `_llm.py:462-472` (`logger.warning("...surfacing: %s", exc)`),
  `issues_dedup.py:271-276`, `verify_refs.py:154-158`. `!r` is `repr()`, which escapes
  `\n` as `\\n` and `\r` as `\\r`, so the CWE-117 vector that makes AP-31 a finding is
  neutralized here — this is the sanitizer-sink match check passing, not an assumption.
  Length is capped at 200 chars.
- **Audit stream** — `str(exc)` into `build_model_fallback(reason=...)`
  (`issues_dedup.py:283-291`) and `build_model_unavailable` (`:303-311`). `audit.py`
  emits JSON records, so the value is JSON-string-encoded at the boundary; no
  delimiter injection into the audit stream.

Credential leakage was checked and does not apply: this is the tool-less JSON path
(`_send_prompt` sets no tools), so the text is model prose that never saw a tokenized
URL. **Disposition: SAFE** (escaped by `repr` for the log sink, JSON-encoded for the
audit sink, 200-char cap).

## AP-30 — SDK `AssistantMessage` prose (`_stream_events.py:250-256`)

```python
for line in text.rstrip().splitlines() or [""]:
    logger.info("  assistant: %s", _redact(line))
```

Attacker-influenced (Gate 2a passes). But: `_redact` (`_url.py:29-49`, four passes —
basic-auth userinfo, `Authorization:` header, `?access_token=`/`&token=`, and raw
`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`/`sk-ant-` prefixes) is applied, and
`splitlines()` runs **before** logging, so each physical line becomes its own record
and therefore carries the formatter's `asctime/levelname/name` prefix plus the literal
`  assistant: ` marker. Forged content can never start at column 0.

Gate 3: no automated consumer. The harness's `extract_cost_from_log` and
`_had_rate_limit` (`harness/local_harness/scan.py:139-172`, `:126-135`) parse the
Claude CLI `stream-json` JSONL log (`benchmark_scan.log`, written by the
`subprocess.Popen(..., stderr=subprocess.STDOUT)` capture at `scan.py:221`), which is a
different stream from this Python logger — no path was found where `agent.runner`
output is machine-parsed. **Disposition: SAFE.** (Unbounded line count is model-output
bounded; not a DoS.)

## AP-31 — `ToolUseBlock.input` (`_stream_events.py:89-115`) → **CANDIDATE VULN-126**

`_tool_brief` routes most inputs through `_truncate` (`:75-84` — the module's only
neutralizer: `_redact` + `"\n"` → `"\\n"` + length cap) but returns four field sets
**verbatim**: `Read`/`Edit`/`Write` `file_path` (`:95-96`), `Grep` `pattern`+`path`
(`:100-103`), `Glob` `pattern` (`:104-105`), `WebFetch` `url` (`:110-111`). The value
is logged at `:261` (default verbosity) and `:265`.

Because `logging` prefixes the **record**, not each physical line
(`__main__.py:379-383`), an embedded newline emits subsequent lines with no prefix at
all — byte-indistinguishable forged `agent.runner` records. This is the delta over
AP-30, which cannot produce an unprefixed line.

Full gate analysis, data flow and fix: `poc/VULN-126_tool_brief_log_record_forgery.md`.
Exploit test: `exploit_tests/test_vuln_126_tool_brief_log_record_forgery.py`
(written, **not executed** — read-only scan).

#### [VULN-126] `_tool_brief` logs four tool-input fields verbatim — unescaped newlines forge whole log records
- **Input**: AP-31 — SDK `ToolUseBlock.input` (model-generated, second-order untrusted)
- **Class**: CWE-117 (Improper Output Neutralization for Logs); secondary CWE-532
- **Severity**: **Low** (log injection tier; operator deception, no proven machine consumer)
- **Location**: `vulnhunter-agent/agent/_stream_events.py:95-96, 100-103, 104-105, 110-111` (sink at `:261`, `:265`)
- **Gate 0**: Not intended — `_truncate:76-79`'s own comment states redaction/escaping is the module invariant for logged untrusted values; four branches omit it while five neighbours apply it.
- **Gate 1**: Reachable. `_tool_brief` called at `:261` and `:265` in `_log_assistant_message`, reached via `stream_event` from `runner.py` (scan) and `verify_runner.py` (verify). The `_verbosity == 0` branch is the default (`:60`). Production, both modes, non-test.
- **Gate 2a**: Attacker-controlled second-order — repo text → scan model → tool input. Chain already established by VULN-019/027/035/080.
- **Gate 2b**: None on these branches. `_truncate` (the newline escaper at `:81` and `_redact` caller at `:80`) is bypassed. Context match confirmed: the sink is a line-oriented log, and newline replacement is the control that matters.
- **Gate 3**: New capability = log records with **no** timestamp/level/name prefix. The adjacent `TextBlock` path (`:250-255`) splits lines first, so every forged line there retains `  assistant: ` + a real prefix. No other path in the module emits an unprefixed physical line.
- **Entry Point**: `runner.py` scan session / `verify_runner.py` verify session — any `/vulnhunt` run over an attacker-authored repository.
- **Data Flow**: repo file content → scan model prompt → `AssistantMessage.content[ToolUseBlock].input["pattern"|"file_path"|"url"]` → `_stream_events.py:259-260` → `_tool_brief` `:100-103` (no escaping) → `logger.info` `:261` → `logging.Formatter` `__main__.py:380-383` → operator log.
- **Root Cause**: Four early-return branches added to a dispatcher whose contract is "return an escaped, redacted, capped brief" skip the shared neutralizer.
- **Exploitability**: Requires the model to be steered into one tool call with a newline in a string field — well within an already-demonstrated prompt-injection surface. Impact ceiling is operator deception, hence Low.

**Recorded but eliminated (not separate findings):** the same four branches also skip
`_redact` (CWE-532) and apply no length cap. The redaction bypass fails Gate 3 — an
attacker who can steer that tool call has already exfiltrated by making it, and
**VULN-083** already places the same secrets in cleartext subprocess argv. Both are
folded into VULN-126's fix section as defense-in-depth.

## AP-32 — `TaskStartedMessage.description` (`_stream_events.py:168-174`)

```python
desc = (getattr(message, "description", "") or "").strip()
if desc:
    first = desc.splitlines()[0].strip()
    if first:
        return _truncate(first, 60)
```

Sub-agent descriptions are model-authored, so Gate 2a passes — but the value is
`splitlines()[0]`-reduced *and* `_truncate`d (redacted, `\n`-escaped, 60-char cap)
before reaching the label. The label is used for per-turn usage logs and
task-lifecycle logs only; it is not a key, path, or identity. **Disposition: SAFE**
(sanitized; the exact defense AP-31 lacks is present here).

## AP-33 — `ResultMessage` cost / turns / duration (`_stream_events.py:459-466`)

`accumulate_result` folds `total_cost_usd` (running max), `duration_api_ms` and
`num_turns` (sums) into `SessionTotals`, all through `float()`/`int()` coercion with
`or 0.0` / `or 0` null guards.

- **Gate 2a fails.** These are SDK-computed billing/usage values from the API
  response envelope; no model token and no repo content can set them. The taint
  premise of this gap batch does not extend here.
- Traced the consumers anyway: `log_session_totals` (`:469-482`, log only) and
  `_SessionResult(cost_usd=…, num_turns=…)` (`runner.py:1209-1214`) → run summary
  (`issues.py:1048`) and audit records (`audit.py:485-505`, `:584-601`
  `scan_cost_usd`). Grepped for any enforcement use: **no cost cap, budget check, or
  abort threshold reads `cost_usd` anywhere** in `vulnhunter-agent/agent/`, so the
  `if cost_now > totals.cost_usd` running-max (which would under-report against a
  summed baseline) has no security consequence — it is a reporting choice documented
  at `:441-447`.

**Disposition: SAFE** (not attacker-controlled; reporting-only).

## AP-34 — `SystemMessage.data` (`runner.py:1226-1253`)

`_is_auth_failure` (`:1225-1233`) and `_is_rate_limit_system_message` (`:1235-1253`)
read `data["error_status"]` / `data["api_error_status"]` / `data["error"]` behind an
`isinstance(data, dict)` guard, and hand the status to `_transient.classify`. Consumed
at `runner.py:1094-1106` to increment `consecutive_auth_failures` (raising
`AuthRejectedError` at the threshold) and to emit a transient-signal warning.

- **Gate 2a fails.** `SystemMessage` is a control-plane message the SDK transport
  synthesizes from the CLI/HTTP layer. No attacker-reachable write path exists into
  it: repo content and model output both travel in `AssistantMessage`/`UserMessage`.
- Behavioural review of the consumers found no fail-open: a missing/non-dict `data`
  returns `False` from both predicates, which means *no auth-failure counted* and *no
  transient restart* — i.e. the run continues normally rather than skipping a
  security check. Absent-input analysis therefore raises nothing (there is no security
  gate here; auth is enforced at the token layer).
- One adjacent observation, **not a new finding**: `_log_system_message`
  (`_stream_events.py:374-390`) reports `/vulnhunt is loaded ✓` whenever any entry of
  `data["slash_commands"]` merely `startswith("vulnhunt")`. Under **VULN-080** (scan
  session loads settings/skills from the attacker clone) a repo-planted command would
  satisfy that check, so the "loaded ✓" line is a false assurance signal. This is an
  effect of VULN-080, not an independent capability — noted as overlap.

**Disposition: SAFE.**

---

## ID collision — resolved

This finding was drafted as `VULN-088`, colliding with Phase 3's provisional appendix
numbering (`phase3_output.md:112` assigned `VULN-088` to the SG-2 NAV Low row "dedup key
markers trusted with no author check", now re-labelled **LOW-03** in the final README).
Because every ID in `VULN-088..VULN-125` is already cited in README.md with that old
appendix meaning, the finding was published as **VULN-126** — the first genuinely unused
identifier — and both artifacts were renamed accordingly.

> **READ-ONLY SCAN.** Static analysis only against `main [4042d34]`. No dependency was
> installed, no target code was executed, and the target repository was not modified.
> The exploit test above was written but **not run**; its expected-PASS status is a
> static prediction.
