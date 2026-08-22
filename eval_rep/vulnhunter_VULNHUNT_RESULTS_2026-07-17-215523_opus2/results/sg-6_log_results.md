# Partition SG-6 — LOG class trace results

Class group: Race conditions, cache isolation, credential scope, resource
exhaustion (ReDoS/DoS), prototype pollution, crypto, integer overflow,
deserialization, CWE-532.

## Dispositions

### B1 — README content + argv (parse_results.py)
- **SAFE** (LOG): No catastrophic ReDoS. Empirically timed the suspect regexes
  (`parse_summary_table` CWE column `[\d,\s\w/-]+?` adjacent to `\s*`;
  `_parse_smells_per_section_format` field_re; `SMELL_HEADING_RE`) — all
  linear/mild-polynomial (50k chars ≈ 15 ms). No exponential blowup.
- **DESIGN-INTENT** (crypto): `compute_vulnfix_key` SHA-256[:16] is a cross-tool
  idempotency correlation marker, not a security/auth token; truncation is by
  design. Not a crypto weakness.
- Its real risks are downstream: markdown injection (see B10, INJ) and file
  discovery path handling (see B2, NAV).

### B2 — poc/exploit_tests dir listing (parse_results.py:129-173)
- **CROSS-CLASS** (B2, parse_results.py:136-171, suspect: NAV). `f.name` from
  dir listing used with `str(f)` path building; traversal/injection when names
  build paths is a NAV concern, not LOG.

### B3 — GitHub issue body markers (issue_intake.py:56-83)
- **NO-MATCH** (LOG). Anchored, bounded regexes (`{16}`, `\d{3}`, `[^\s<>]+`);
  no nested quantifiers → no ReDoS. Extracted `results_dir` is returned as a
  string (path use, if any, is NAV).

### B4 — GraphQL edits/snapshot (issue_intake.py:93-123)
- **NO-MATCH** (LOG). `reconstruct_original` sorts edits and returns oldest
  snapshot string; no crypto/deserialization/allocation sink. (Docstring notes
  it is currently unused.)

### B5 — CLI + findings JSON (build_graph.py:106-159)
- **SAFE** (LOG). `json.loads` is safe deserialization (no object reconstruction/
  code exec). Type-guarded payload shape. Graph build reads repo files = the
  tool's core purpose (Gate 0 design-intent), not unbounded-allocation abuse.

### B6 — finding location → sink_symbol (build_graph.py:46-61)
- **SAFE** (LOG). Flows to `query.callers_of`/`blast_radius`; under grep backend
  reaches `grep_callers_of`, where `symbol_name` is `re.escape`'d before the
  regex (fallback.py:119) and grep runs argv-list (no shell) with timeout=30.
  Confirmed HARDENED per partition guard notes.

### B7 — repo file contents (graph/build.py)
- **DESIGN-INTENT / SAFE** (LOG). `_content_hash` reads all source bytes to key
  the cache; reading the repo is the graph builder's function. Cache key =
  content_hash of source (per-workdir); no authorization/session state cached,
  so no cache-isolation failure.

### B8 — repo file contents (graph/fallback.py:99-108)
- **SAFE** (LOG). `read_text` + `_ENCLOSING_FN_RE`/`CALL_PATTERN_LANG` matched
  per line; timed linear (no catastrophic backtracking). No LOG sink.

### B9 — cached graph JSON (graph/query.py:33-36)
- **SAFE** (LOG). `load_graph` uses `json.loads` + `GraphDocument.from_dict`
  (dataclass construction, no pickle/eval/code exec). Semi-trusted local cache;
  no unsafe deserialization.

### B10 — residual_vectors / tier (delivery.py:127-163)
- **CROSS-CLASS** (B10, delivery.py:139-148, suspect: INJ / CWE-79). Per guard
  notes, `residual_vectors` interpolated into `- {entry}` Markdown with no
  HTML/markdown escape — a markdown/HTML injection (XSS-family), which is INJ,
  not LOG. LOG angle checked: `check_hand_wave` `_HAND_WAVE_RE` is an alternation
  of escaped literals with no nested quantifiers → no ReDoS.

## Summary
No confirmed LOG-class candidates. ReDoS timed and ruled out (B1,B3,B8,B10);
crypto/idempotency is design-intent (B1); JSON deserialization safe (B5,B9);
grep sink hardened (B6). Cross-class: B2→NAV, B10→INJ.
