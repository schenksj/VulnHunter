# VULN-029 — Unescaped `|` / newline in the verification-table row producer (`" | ".join`)

> **NOT EXECUTED.** READ-ONLY scan. No code was run. Static trace only.

| | |
|---|---|
| **Severity** | Medium |
| **CWE** | CWE-93 (Improper Neutralization of CRLF/Delimiter Sequences) / CWE-1236 |
| **Sink** | `vulnhunter-fix/vulnhunter_fix/delivery.py:246` |
| **Attacker** | AP-A via trust-M |
| **PoC file** | `poc/VULN-029.md` |
| **Test** | `exploit_tests/test_vuln_029.py` |

## Pairing note

**VULN-029 is the PRODUCER half of VULN-025** (`validate-verification.py:71-72`,
handled by another agent — the consumer that *silently drops* any row whose cell
count differs from the header, with no `else` branch). The two are separate sinks
with separate fixes, and each is exploitable on its own merits:

- **VULN-029 (this finding)** — the producer emits a structurally corrupt row.
- **VULN-025** — the consumer swallows that row without an error.

Chained, they yield the complete primitive: a finding row that appears in the
human-readable PR body but is **invisible** to the gate that is supposed to
adjudicate it. Fixing only one leaves the other exploitable (escaping the
producer still leaves the validator silently dropping hand-authored or
third-party-authored tables; hardening the validator still leaves the producer
emitting rows that break every other Markdown consumer).

## The defect

```python
# delivery.py:234-246
def render_verification_row(index, vuln_id, cells6, graph_callers=None,
                             routed_callers=None, sidecar_confidence="high"):
    stated_closed, test_real, fail_closed, residual_doc, sweep_ok, _placeholder = cells6
    col7 = _column7_cell(graph_callers, routed_callers, sidecar_confidence)
    data_cells = (stated_closed, test_real, fail_closed, residual_doc, col7, sweep_ok)
    verdict = _derive_verdict(data_cells)
    return "| " + " | ".join([str(index), vuln_id, *data_cells, verdict]) + " |"   # <-- :246
```

No `|` escaping (`\|`), no newline stripping, no length bound — on **any** of the
eight interpolated values. The Markdown pipe table is a *structural* format: `|`
is the column separator and `\n` is the row separator.

`col7` is the most attacker-reachable cell, because `_column7_cell` (`:191`, `:197`)
builds it by interpolating caller identifiers straight from the graph layer:

```python
listed = " ".join(f"({c})" for c in ordered)
```

Those `c` values are `"<file_rel>:<symbol>"` strings produced by
`vulnhunter_fix/graph/fallback.py:150  hits.append(f"{file_rel}:{symbol}")`, where
`file_rel` is a **repo-relative path of a file the attacker committed**. POSIX
filenames permit `|` and (on Linux) `\n`. `vuln_id` and the five yes/no/n-a cells
are LLM-authored (trust-M) and equally unescaped.

## Concrete attacker payloads

**Payload A — extra columns via `|` in a committed filename (pure AP-A, no LLM needed):**

Attacker commits a source file named:

```
src/a|b|c.py
```

containing a function that calls the sink symbol under remediation.

**Payload B — row termination via a newline in an LLM-authored cell (AP-A via trust-M):**

```
sweep_ok = "yes\n| 99 | VULN-999 | yes | yes | yes | yes | n/a | yes | FULL |"
```

**Payload C — cell forgery via `|` in `vuln_id`:**

```
vuln_id = "VULN-001 | yes | yes | yes | yes | n/a | yes | FULL"
```

## Source → sink trace (Payload A)

1. **ENTRY**: attacker commits `src/a|b|c.py` to the repository under remediation.
   → in-place mode roots the work dir at `<repo>/.vulnhunter-fix/` (`SKILL.md:62`);
     the repo tree is the grep root.

2. **PROPAGATION — path becomes a caller identifier**:
   → `sweep-root-causes.py:296  pass1_symbol(graph or {}, sink, routed, repo_root=repo_root)`
   → `sweep-root-causes.py:177  callers = grep_callers_of(Path(repo_root), bare)`
   → `graph/fallback.py:127-131  subprocess.run([grep, "-rIin", "--include=*.py", ...])`
   → `graph/fallback.py:135-141` — `line.split(":", 2)`, `abs_path.relative_to(root_abs)`
     ⇒ `file_rel == "src/a|b|c.py"` (no character filtering anywhere)
   → `graph/fallback.py:150  hits.append(f"{file_rel}:{symbol}")`
     ⇒ `"src/a|b|c.py:handler"`

3. **PROPAGATION — identifier becomes a table cell**:
   → `delivery.py:249 render_verification_table(rows)` → `:260 render_verification_row(...)`
     with `graph_callers=r.get("graph_callers")`
   → `delivery.py:243  col7 = _column7_cell(graph_callers, routed_callers, sidecar_confidence)`
   → `delivery.py:191  listed = " ".join(f"({c})" for c in ordered)`
     ⇒ `col7 == "yes (src/a|b|c.py:handler)"`

4. **SINK**:
   → `delivery.py:246  return "| " + " | ".join([...]) + " |"`
   → Literal emitted row:
     ```
     | 1 | VULN-042 | yes | yes | yes | n/a | yes (src/a|b|c.py:handler) | yes | FULL |
     ```
   → Markdown/parser column count is now **11**, not the required 9.

5. **IMPACT (consumer side — the VULN-025 pairing)**:
   → `validate-verification.py:56 _parse_table` → `:70 cells = [c.strip() for c in line.strip("|").split("|")]`
     ⇒ `len(cells) == 11`
   → `validate-verification.py:71-72`:
     ```python
     if len(cells) == len(header_cells):
         rows.append(cells)
     ```
     No `else`. The row is **silently discarded**.
   → With every row corrupted, `rows == []`, `errors` stays empty, `validate()`
     returns **0** — the REQ-GRA-011/012/013/014 gate passes on a table it never
     examined. No uncited-cell check, no verdict derivation, no call-site
     coverage check runs for that finding.

   Payload B additionally terminates the row early, letting the attacker append
   a fully-forged `FULL`-verdict row with an arbitrary `vuln_id`.

6. **ATTACKER GOAL ACHIEVED**: a finding whose fix is incomplete passes the
   verification gate — either because its row was invisible to the validator, or
   because a forged `FULL` row was injected alongside it.

## Why this is not merely a code smell

There is no escaping layer between `render_verification_row` and
`validate-verification.py`; the table is passed as raw Markdown text through the
PR body (`prompts/verify.md:524` names `render_verification_table` as the
assembler and `validate-verification.py` as the gate). Nothing normalizes cells
in between.

---

**Exploit test:** [`exploit_tests/test_vuln_029.py`](../exploit_tests/test_vuln_029.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
