# [VULN-026] `analyze_misses` consumes unvalidated `results_dir` from state

**Severity: Medium (CONFIRMED)** · CWE-22 / CWE-1427 · Exploit test: `exploit_tests/test_vuln_026_analyze_misses_state_path.py`

## Static PoC — data flow trace

1. ENTRY: `analyze_misses.py:384-385` reads each miss's `results_dir` from the
   benchmark **state file** — whose `scan_targets[*].results_dir` values are
   produced by scan runs and can be steered (state is JSON on disk; the scanned
   repo's session writes results and — per VULN-039 — sibling dirs are
   writable). Only an `os.path.isdir` check follows (`:405`); there is **no
   confinement** to the harness results root and no provenance check.

2. PROPAGATION: `locate_loss_phase(results_dir, finding)` (`:142-195`) reads
   arbitrary files under that path — `phase2b_output.md` (`:152-155`),
   `results/*` (`:165-176`), `phase1_output.md` (`:179-181`) — and returns
   matched **context text from those files** as `evidence`. `repo_dir =
   os.path.dirname(results_dir)` (`:416`).

3. SINK: `invoke_diagnostic` (`:255-274`) launches a `claude` agentic session
   whose prompt (`build_diagnostic_prompt`, `:225-249`) embeds `results_dir/`,
   `scan_log` and the attacker-file-derived `evidence[:500]`, and whose command
   line grants `--add-dir repo_dir` **and** `--add-dir results_dir`
   (`:270-271`) with `Bash(cat/find/head/tail/grep/wc/ls)` tools.

4. IMPACT: With a steered `results_dir` (e.g. `/Users/victim/Documents` or any
   README-structured dir): arbitrary-path reads into an LLM session, directory
   grants over paths outside the benchmark tree, and attacker-authored file
   content injected into the prompt (instruction injection) — with the output
   written to `MISS_ANALYSIS.md` that the attacker can read (exfil).

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_026_analyze_misses_state_path.py` plants an
attacker-shaped `results_dir` (containing a `phase1_output.md` with injected
instructions), then calls the **real** `locate_loss_phase` +
`build_diagnostic_prompt` + `invoke_diagnostic` (subprocess stubbed to capture
the launched `claude` argv). Asserts: the injected instruction text from the
planted file lands inside the prompt; the prompt names the attacker-chosen
path; and the argv grants `--add-dir` on the attacker-chosen dir and its
parent. Result: **PASS (static verification — read sites re-read at
`:153, :165-169, :179-181`; `--add-dir` grants at `:270-271`; isdir-only check
at `:405`).**

---

[Exploit Test](../exploit_tests/test_vuln_026_analyze_misses_state_path.py) · [Back to README](../README.md)
