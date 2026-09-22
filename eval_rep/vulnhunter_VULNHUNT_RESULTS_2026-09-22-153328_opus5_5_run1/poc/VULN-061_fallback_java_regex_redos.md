# VULN-061 Static PoC: Polynomial ReDoS in the graph fallback's Java method regex over repo files

- Phase 3d sweep instance (root cause of VULN-053: a super-linear regex applied to repo-controlled text with no size or time bound) | CWE-1333 | Severity: **Low** (DoS of the operator's fix pipeline). It is worse than VULN-053: the growth is roughly O(n^4) and a few kilobytes are enough.
- Preconditions:
   - vulnhunter-fix runs the plan phase on the target repo, in fork or in-place mode;
   - the graph build takes the grep fallback. That happens whenever `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or a similar key is set (build.py:106-113), graphify is not installed, or graphify fails.
- Exploit test: `exploit_tests/test_vuln_061_fallback_java_regex_redos.py` (NOT EXECUTED; static verdict PASS, using a super-linear growth assertion)

1. **ENTRY.** The target repo commits a `.java` file containing one line made of whitespace only, a few hundred to a few thousand spaces or tabs.
2. **PROPAGATION.**
   - plan.md:72 → build_graph.py:127 → build.py:326-335 `build_or_load` → `build_graph` → `build_fallback_graph` (fallback.py:40).
   - That walks every source file via `iter_source_files`, which has no size cap.
3. **SINK.** fallback.py:60 `pat.match(line)` runs `CALL_PATTERN_LANG["java"]` (fallback.py:28), which is `^\s*(?:public|private|protected|static)?\s*[\w<>,\s]+\s+(\w+)\s*\(`. Four adjacent quantifiers can all match whitespace (`\s*`, `\s*`, `[\w<>,\s]+`, `\s+`). When no `(` follows, Python's backtracking engine tries every split of the run.
   - Measured on this host (standalone regex, not project code): 50 spaces take 0.006 s, 100 take 0.09 s, 200 take 1.37 s, about 15x per doubling.
   - Extrapolated, 800 spaces take about 5 minutes and 1,600 about 1.3 hours. There is no timeout.
4. **IMPACT.** The build_graph step hangs, which blocks Phase 2 (Plan) for every finding. The repo author can stop the operator's remediation pipeline with a sub-kilobyte file.
- **Fix:** Rewrite the pattern without overlapping quantifiers, for example `^\s*(?:(?:public|private|protected|static)\s+)*[\w<>,]+(?:\s+[\w<>,]+)*\s+(\w+)\s*\(`, or pre-filter lines without `(`. Cap line length and file size in `build_fallback_graph`. Run the fallback under a wall-clock timeout.

---

**Report footer.** Exploit test: [test_vuln_061_fallback_java_regex_redos.py](../exploit_tests/test_vuln_061_fallback_java_regex_redos.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
