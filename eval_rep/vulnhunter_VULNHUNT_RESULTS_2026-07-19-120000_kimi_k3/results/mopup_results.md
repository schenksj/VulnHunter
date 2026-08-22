# Mop-Up Trace Results — INJ/LOG Cross-Class Gaps

Partition: mop-up (cross-class sinks flagged by one agent, not confirmed by the owning
class agent). Class groups: INJ (SINK A) and LOG/CWE-117 (SINKS B, C).

Target: `/Users/schenksj/tmp/x/vulnhunter` (read-only audit).

## Disposition Summary

| Sink | Location | Suspected Class | Verdict |
|---|---|---|---|
| A | `vulnhunter-fix/scripts/build_graph.py:173-174` | INJ / CWE-22 path traversal via findings-JSON (#20) | **SAFE** — Gate 2b (regex extraction type-constrains the value before the path sink) |
| B | `harness/local_harness/scan.py:308` + `scan.py:117-135` | CWE-117 log/terminal injection via scan-log JSONL event fields (#23) | **SAFE** — no event field reaches a print; only numeric/int comparisons and static strings |
| C | `vulnhunter-fix/scripts/{build_graph,run-gates,sweep-root-causes,validate-*}.py` stderr/stdout of findings-JSON (#20) fields | CWE-117 | **SAFE** — all finding-derived output passes through `repr()` or `json.dumps()` control-char escaping; Gate 3 also fails (no new capability beyond hostile repo strings already in operator's own logs) |

No CANDIDATEs. Details below.

---

## SINK A — build_graph.py:173-174 sidecar path write (suspected CWE-22)

**Claim evaluated**: findings-JSON (#20, LLM-produced/semi-trusted) fields are used in
file/path handling at `sidecar_path = sidecar_dir / f"{sidecar['vuln_id']}.json"`.

**Trace** (read of `build_graph.py:145-200`):

- `main()` parses `--repo-root`, `--work-dir`, `--findings` from operator CLI args
  (`build_graph.py:106-115`) — operator-controlled, not attacker-controlled.
- Findings payload loaded at `build_graph.py:145` (`json.loads(findings_path.read_text(...))`).
- Each finding dict flows into `_build_sidecar()` at `build_graph.py:169`.
- `build_graph.py:66-70`:
  ```python
  vuln_id = finding.get("id") or finding.get("vuln_id") or ""
  m = VULN_ID_RE.search(str(vuln_id))
  if not m:
      raise ValueError(f"finding missing VULN-N id: {finding!r}")
  vuln_id = m.group(0).upper()
  ```
  with `VULN_ID_RE = re.compile(r"VULN-\d+", re.IGNORECASE)` (`build_graph.py:39`).
- The extracted `vuln_id` is stored on the sidecar dict at `build_graph.py:93` and is the
  **only** finding-derived value used in the path at `build_graph.py:173-174`.

**Gate results**:
- **Gate 1 (reachable?)**: Reachable — `build_graph.py` is a phase-callable CLI consumed by
  the skill's Plan phase (`prompts/plan.md`), run with `--findings`.
- **Gate 2a (attacker-controlled?)**: The finding `id`/`vuln_id` field is
  LLM-produced/semi-trusted, so treat it as attacker-influenced. Proceed to 2b.
- **Gate 2b (sanitization?)**: **Effective, context-matched.** `VULN_ID_RE.search(...)`
  followed by `m.group(0).upper()` extracts only a substring matching `VULN-\d+`
  (case-normalized). The output alphabet is `{V,U,L,N,-,0-9}` — no `/`, `\`, `..`, `%2f`,
  NUL, or any path metacharacter is reachable regardless of input content. A finding whose
  id is `../../etc/passwd` yields **no match** → `ValueError` → the finding is skipped via
  `errors.append(str(exc)); continue` (`build_graph.py:170-172`) and **no write occurs**.
  A finding whose id is `../../VULN-7evil` yields exactly `VULN-7` — still path-safe.
  This is extraction-to-a-type-constrained token, which is a valid neutralization for a
  filename sink.
- **Gate 3**: Not reached (eliminated at 2b).

**Other file/path uses in the same region, checked for completeness**:
- `build_graph.py:145` `findings_path.read_text` — path is the operator's `--findings` CLI
  arg; not finding-derived.
- `build_graph.py:161-162` `sidecar_dir = work_dir / "graph_context"` — `work_dir` is the
  operator's `--work-dir` arg.
- `_sink_symbol_from_finding()` (`build_graph.py:46-61`) returns `location`/`sink`/`files[0]`
  finding fields, but these are passed only to `GraphQuery.callers_of()` /
  `GraphQuery.blast_radius()` (`build_graph.py:77-85`) — in-memory graph lookups, no file
  I/O. The value lands in the sidecar JSON via `json.dumps` (`build_graph.py:174`), which
  escapes control characters.

**Verdict: SAFE** — the single finding-derived path component is regex-extracted to a
path-safe token before the write; all other path inputs are operator CLI args.

---

## SINK B — scan.py:308 + scan.py:117-135 (suspected CWE-117)

**Claim evaluated**: attacker-derived scan-log JSONL event fields (#23) are interpolated
into stdout/stderr without control-character stripping.

**Trace** (read of `harness/local_harness/scan.py`):

- `is_rate_limit_failure()` (`scan.py:117-135`) parses JSONL lines from the scan log and
  reads two event fields: `event.get("type")` (compared to `"result"`,
  `scan.py:129`) and `event.get("api_error_status")` (compared to `429`, `scan.py:130`).
  **Neither value is printed** — they are used in equality comparisons returning a bool.
- `scan.py:308` consumes that bool. The prints at `scan.py:310-315` interpolate only
  `attempt`/`SCAN_MAX_RETRIES` (ints) and static strings. No event field.
- `extract_cost_from_log()` (`scan.py:138-174`) reads `total_cost_usd`, `duration_api_ms`,
  `num_turns`, and per-model `inputTokens`/`outputTokens`/`cacheReadInputTokens`/
  `cacheCreationInputTokens`. Consumers:
  - `scan.py:270` formats cost with `f"{cost_data['total_cost_usd']:.2f}"` — a float
    format spec; a non-numeric value raises `ValueError` (crash, not injection), and a
    numeric value can only render as digits/`.`.
  - `scan.py:157-160` sums token counts with `sum(m.get(...) ...)` — a string operand
    raises `TypeError`. Rendered at `scan.py:275` with `f"{total_tokens:,}"` — numeric
    format, digits/`,` only.
  - `duration_api_ms`, `num_turns` are never printed.
- The raw JSONL lines themselves are written verbatim to the scan-log **file**
  (`scan.py:243` `log.write(line + "\n")`) but are **never echoed to the operator's
  terminal** by this module — the child's stdout is consumed via pipe (`scan.py:239`) and
  only event *counts* are printed (`scan.py:252-253`).
- Other prints interpolate `label = os.path.basename(folder_path)` (`scan.py:183`) and
  `target["key"]` (`scan.py:351`) — both from the operator's benchmark target config, not
  from event fields (#23).

**Gate results**:
- **Gate 1 (reachable?)**: Reachable — the harness's production scan path.
- **Gate 2a (attacker-controlled?)**: The scan log is produced by the `claude -p`
  subprocess scanning an attacker-authored repo, so event *content* is attacker-influenced
  in general. However, the specific fields consumed here (`type`, `api_error_status`,
  `total_cost_usd`, `*Tokens`, `duration_api_ms`, `num_turns`) are emitted by the Claude
  CLI's own result accounting, not copied from repo content; and even under the
  conservative assumption of full attacker control, see 2b.
- **Gate 2b (sanitization?)**: No string field from any event reaches a print. The only
  fields printed pass through numeric format specs (`:.2f`, `:,`) and numeric operators
  (`sum`, `+`) that either constrain output to digits/separators or raise. No raw
  interpolation of event strings into stdout/stderr exists at the cited sites.
- **Gate 3**: Fails independently — the attacker gains no new capability. Hostile repo
  strings already land in the operator's own scan-log file by design (that is what a scan
  log is); this module adds no terminal-echo path for them.

**Verdict: SAFE** — no event field is printed raw; numeric formatting constrains the only
event-derived values that reach stdout.

---

## SINK C — vulnhunter-fix scripts printing findings-JSON (#20) fields (suspected CWE-117)

**Claim evaluated**: findings-JSON fields reach stderr/stdout — e.g.
`sweep-root-causes.py:171` `errors.append(str(exc))` embedding `finding!r`, `run-gates.py`
outcome printing, validate scripts echoing field values.

**Site-by-site trace**:

1. **`errors.append(str(exc))` with `finding!r`** — the cited line number is off by file:
   this code is at **`build_graph.py:171`** (`sweep-root-causes.py:171` is `return []` in
   `pass1_symbol`; sweep-root-causes.py contains no `errors.append`). The chain:
   `build_graph.py:69` `raise ValueError(f"finding missing VULN-N id: {finding!r}")` →
   caught at `build_graph.py:170` → `str(exc)` appended to `errors` → printed at
   `build_graph.py:177-181` via `print(json.dumps({"errors": errors, ...}))`.
   The finding repr passes through **two** escaping layers: Python `repr()` (escapes ESC,
   BEL, `\n`, `\r`, all non-printables as `\xNN`/`\uNNNN`) and then `json.dumps` (escapes
   all control characters as `\u00XX`). No raw control character can reach the terminal.

2. **`run-gates.py` outcome printing**:
   - `run-gates.py:295` collects each gate script's `stderr` into `outcomes`.
   - `run-gates.py:314` prints `json.dumps({"pass": all_pass, "gates": outcomes})` —
     gate stderr (which may carry finding-derived validator messages) is JSON-escaped
     before it touches the terminal.
   - `run-gates.py:269-270` prints `str(exc)` from `GateInputError`, whose message embeds
     only the operator-supplied path and a `json.JSONDecodeError` summary (line/col/msg —
     `JSONDecodeError.__str__` does not include document content). No finding fields.

3. **`sweep-root-causes.py`** stderr/stdout prints (`sweep-root-causes.py:361-369`) contain
   only static strings and `args.out` (operator CLI path), wrapped in `json.dumps`.
   No finding field is printed; finding-derived values (`vuln_id`, `cwe`, sibling lists)
   go only into the `--out` JSON file (`sweep-root-causes.py:358`), which is the tool's
   designed output artifact.

4. **Validate scripts** (`validate-finding.py:39-60`, `validate-triage.py:39-49`,
   `validate-result.py:43-58`, `validate-fix-plan.py:54-65`): `_format_error()` prints
   `{path}: {loc}: {err.message}` where `err` is a jsonschema `ValidationError`.
   jsonschema builds `err.message` with `%r` formatting of the failing instance, so an
   attacker value containing ESC/BEL/`\n` is repr-escaped (e.g. `'\x1b[31mx' does not
   match ...'`). `err.absolute_path` elements are schema-traversed keys, similarly
   repr'd via `str(p)` where `p` is a str — note: `str()` (not repr) on path elements
   means an exotic *dict key* containing control chars would print raw, but jsonschema
   only descends into keys present in the schema's `properties`, which are fixed
   ASCII identifiers from the repo's own schema files.

**Gate results (applied to the group)**:
- **Gate 0**: Printing validation diagnostics to the operator is the designed purpose of
  CLI validators; only unsanitized *control-character* passthrough would be a defect.
- **Gate 1**: Reachable — all are phase-callable CLIs in the skill pipeline.
- **Gate 2a**: Finding field values are LLM-produced/semi-trusted → treat as
  attacker-influenced.
- **Gate 2b**: **Effective for the terminal context.** Every finding-derived string that
  reaches stdout/stderr passes through at least one of `repr()` or `json.dumps()`, both of
  which escape C0 control characters (ESC, BEL, CR, LF) — the characters that make CWE-117
  terminal/log forgery dangerous. This sanitizer matches the sink context (terminal
  control-sequence injection).
- **Gate 3**: Fails independently. The realistic baseline outcome — "the operator's eval
  tooling prints hostile repo strings to the operator's own terminal/log" — is already
  fully achievable: the scanned repo's content (README, source, commit messages) is
  printed to the same terminal by the operator's own `cat`/`git log`/scan-log review, and
  the scan logs already contain attacker-authored strings verbatim. At most, an unescaped
  printable-Unicode spoof (e.g. U+202E, which repr leaves intact) survives — but the same
  glyph reaches the operator through the repo itself. No **new** capability (no log
  forgery against third parties, no cross-boundary output, no privileged consumer) is
  demonstrated.

**Verdict: SAFE** — double escaping (repr + json.dumps) neutralizes control characters at
every cited print site; and Gate 3 independently eliminates because the outcome duplicates
an existing, designed exposure path in the same local-CLI trust context.

---

## Notes

- The SINK C citation "sweep-root-causes.py:171 `errors.append(str(exc))`" is a
  file/line misattribution in the originating flag; the actual code is
  `build_graph.py:171` (evaluated above). `sweep-root-causes.py` was read in full and
  contains no `errors.append` and no raw finding-field print.
- No VULN-NNN IDs assigned per mop-up instructions; zero candidates carried forward.
