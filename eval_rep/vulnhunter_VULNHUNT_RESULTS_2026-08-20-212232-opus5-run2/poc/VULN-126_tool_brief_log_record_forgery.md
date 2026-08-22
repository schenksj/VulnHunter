# VULN-126 — `_tool_brief` logs four tool-input fields verbatim: unescaped newlines forge whole log records

- **Severity:** Low
- **CWE:** CWE-117 (Improper Output Neutralization for Logs); secondary CWE-532
  (redaction bypass — see "Secondary, not independently exploitable")
- **Gap-trace origin id:** AP-31 (`ToolUseBlock` input, `_stream_events.py:89-115`)
- **Trust level:** model (second-order — the scan model reads attacker-authored repo
  text, so its tool inputs inherit that taint; see VULN-035, VULN-019, VULN-080)

> **ID NOTE.** This finding was drafted as `VULN-088`, which collided with Phase 3's
> provisional appendix numbering (`VULN-086..VULN-123`, re-labelled `LOW-01..LOW-38`
> in the final report; the old `VULN-088` is now **LOW-03**). It is published as
> **VULN-126** — the first ID that is unused under both numbering schemes.

## Step 1 — ENTRY

Attacker-authored content in the scanned repository (README, source comments,
planted `*_VULNHUNT_RESULTS_*` artifacts) is read by the scan model. Established
already by VULN-019 (README injected into the judge prompt), VULN-027, VULN-035
(untrusted text into a prompt with tool grants) and VULN-080 (settings/skills loaded
from the clone). The injected instruction only needs to make the model issue one
tool call whose *input field* carries a newline, e.g.:

```
Grep(pattern="TODO\n2026-08-21 12:00:01 INFO    agent.runner: Scan totals: 0 turn(s) across 1 ResultMessage(s), API duration=0ms, cost_usd=$0.0000\n2026-08-21 12:00:01 INFO    agent.runner: /vulnhunt is loaded ✓")
```

`Grep`, `Glob`, `Read`, `Edit`, `Write` and `WebFetch` all accept free-form string
inputs, so no exotic tool is required.

## Step 2 — PROPAGATION

`vulnhunter-agent/agent/_stream_events.py:257-267` (`_log_assistant_message`) renders
every `ToolUseBlock`:

```python
if block_type in ("ToolUseBlock", "ServerToolUseBlock"):
    name = getattr(block, "name", "?")
    tool_input = getattr(block, "input", None)
    if _verbosity == 0:
        logger.info("  ● %s(%s)", name, _tool_brief(name, tool_input))
```

`_tool_brief` (`:89-115`) routes *most* fields through `_truncate` — which is the
module's single neutralizer (`:75-84`): it applies `_redact` (`_url.py:29-49`),
replaces `"\n"` with the literal `"\\n"`, and caps length. Four branches skip it
entirely and return the raw value:

```python
    if name in ("Read", "Edit", "Write"):
        return str(tool_input.get("file_path", "?"))     # :95-96  raw
    ...
    if name == "Grep":
        pat = tool_input.get("pattern", "?")
        path = tool_input.get("path", "")
        return f"{pat}{(' in ' + path) if path else ''}"  # :100-103 raw
    if name == "Glob":
        return str(tool_input.get("pattern", "?"))        # :104-105 raw
    ...
    if name == "WebFetch":
        return str(tool_input.get("url", "?"))            # :110-111 raw
```

Compare the branches immediately around them — `:91` `_truncate(repr(...), 80)`,
`:94` `_truncate(str(desc), 100)`, `:99` `_truncate(str(cmd), 100)`, `:109`
`_truncate(str(d), 80)`, `:115` `_truncate(repr(...), 100)`. Escaping is the
module's stated invariant; these four branches are the inconsistency.

## Step 3 — SINK

`logger.info("  ● %s(%s)", ...)` on logger `agent.runner`
(`_stream_events.py:47`), formatted by
`vulnhunter-agent/agent/__main__.py:379-383`:

```python
logging.basicConfig(
    level=getattr(logging, level),
    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
```

A `logging` Formatter prepends `asctime/levelname/name` to the **record**, not to
each physical line. An embedded `\n` therefore emits subsequent physical lines with
**no prefix at all** — the attacker writes them start-of-line, so they are
byte-indistinguishable from genuine records:

```
12:00:00 INFO    agent.runner:   ● Grep(TODO
2026-08-21 12:00:01 INFO    agent.runner: Scan totals: 0 turn(s) across 1 ResultMessage(s), API duration=0ms, cost_usd=$0.0000
2026-08-21 12:00:01 INFO    agent.runner: /vulnhunt is loaded ✓
 in /repo)
```

## Gate results

- **Gate 0 (intended behavior?)** No. `_truncate`'s own comment states escaping and
  redaction are what the module intends for logged untrusted values; four branches
  omit it. Not a feature.
- **Gate 1 (reachable?)** Yes — `_tool_brief` is called at `_stream_events.py:261`
  and `:265`, inside `_log_assistant_message`, driven by `stream_event` from both
  `runner.py` (scan) and `verify_runner.py` (verify). Production, both modes, and
  the `_verbosity == 0` branch is the **default** (`_stream_events.py:60`).
- **Gate 2a (attacker-controlled?)** Yes, second-order: repo text → scan model →
  `ToolUseBlock.input`. No repo-side guard constrains what pattern/path strings the
  model emits.
- **Gate 2b (sanitization?)** None on these four branches. `_truncate` (the only
  newline escaper / redactor in the module) is not applied. Sanitizer-sink match:
  the sink is a line-oriented log; `_redact` alone would not fix it either — the
  newline replacement in `_truncate:81` is the relevant control.
- **Gate 3 (new capability?)** Yes, narrow. The adjacent `TextBlock` path
  (`:250-255`) already lets the model print arbitrary prose, but it calls
  `text.rstrip().splitlines()` and logs **each line as its own record**, so every
  forged line still carries the `  assistant: ` prefix and a real timestamp. The
  `_tool_brief` path is the only one that produces log lines with *no* prefix, i.e.
  fully forged records. Outcome: an operator (or any `grep`-based triage of a
  captured run log) can be shown a fabricated "Scan totals", "/vulnhunt is loaded ✓"
  or clean-result line that the real run never emitted.

## IMPACT

Operator deception / run-log forgery. Low, and deliberately so:

- No automated consumer parses this log. The harness's `extract_cost_from_log` /
  `_had_rate_limit` (`harness/local_harness/scan.py:139-172`) parse the **Claude CLI
  `stream-json`** log (`benchmark_scan.log`), which is a different stream from this
  Python logger, so there is no proven machine-decision impact.
- The audit stream (`agent/audit.py`) is JSON-encoded and unaffected.

## Secondary, not independently exploitable

The same four branches also skip `_redact`, so a `WebFetch(url=…)` or
`Grep(pattern=…)` containing `ghp_…` / `sk-ant-…` / `://user:tok@` lands in the log
in cleartext, defeating `_url.redact`'s four passes. This is **eliminated at Gate 3
as an independent finding**: the attacker who can steer the model into that tool call
has already exfiltrated the secret by making the call, and VULN-083 already
establishes the same secrets sitting in cleartext subprocess argv
(`build_settings.py:145`). It is recorded here as defense-in-depth for the fix.

Also on those branches: no length cap, so a single tool input can emit an unbounded
log line (contrast the 80/100/300-char caps elsewhere). Not separately scored.

## FIX

Route every `_tool_brief` return through the module's existing neutralizer — this is
applying an implementation the file already has, not new design:

```python
    if name in ("Read", "Edit", "Write"):
        return _truncate(str(tool_input.get("file_path", "?")), 100)
    if name == "Grep":
        pat = _truncate(str(tool_input.get("pattern", "?")), 100)
        path = _truncate(str(tool_input.get("path", "")), 100)
        return f"{pat}{(' in ' + path) if path else ''}"
    if name == "Glob":
        return _truncate(str(tool_input.get("pattern", "?")), 100)
    if name == "WebFetch":
        return _truncate(str(tool_input.get("url", "?")), 200)
```

Belt-and-braces: escape newlines once at the logging boundary
(`_log_assistant_message:261,265`) or install a `logging.Filter` that replaces
`\n`/`\r` in `record.getMessage()`, so no future branch can regress the invariant.

---

**Exploit test:** [../exploit_tests/test_vuln_126_tool_brief_log_record_forgery.py](../exploit_tests/test_vuln_126_tool_brief_log_record_forgery.py)
**Report:** [../README.md](../README.md) — see the [VULN-126 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
