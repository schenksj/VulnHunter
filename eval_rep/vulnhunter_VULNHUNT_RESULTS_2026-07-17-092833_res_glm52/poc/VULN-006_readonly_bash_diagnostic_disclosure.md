# VULN-006: Read-Only Bash Diagnostic Agent File Disclosure

**Severity:** Medium
**CWE:** 94 / 200
**Location:** `harness/local_harness/benchmark/analyze_misses.py:262-274`

## Static PoC (Data Flow Trace)

Static trace. READ-ONLY mode — exploit test written but NOT executed.

1. ENTRY: Operator runs `analyze-misses` over a benchmark that included
   an external (attacker-controlled) repo. The attacker controls repo
   content (input #27) and the benchmark ground-truth `finding`
   description (attacker-influenceable via the scanned repo's structure).
   -> `main` → `_analyze_one` (`analyze_misses.py:399`) →
      `invoke_diagnostic` (`analyze_misses.py:255`).

2. PROMPT CONSTRUCTION: `analyze_misses.py:233-252`
   `build_diagnostic_prompt` interpolates attacker-influenceable fields:
   -> `:238`: `finding['description']` (from ground truth, attacker-
      influenceable)
   -> `:242`: `results_dir` (from the scanned repo)
   -> `:243`: `scan_log_path` (`repo_dir/benchmark_scan.log`)
   -> `:244`: `repo_dir` (the cloned external repo)
   The diagnostic prompt is a free-form string fed to `claude -p`. A
   crafted repo can embed prompt-injection inside `description`/file
   contents.

3. SINK (subprocess with read-only Bash variants + acceptEdits):
   `analyze_misses.py:262-274`:
   ```
   cmd = ["claude", "-p", prompt, ..., "--allowedTools", "Read",
     "Bash(grep:*)", "Bash(wc:*)", "Bash(ls:*)", "Bash(find:*)",
     "Bash(head:*)", "Bash(tail:*)", "Bash(cat:*)",
     "--permission-mode", "acceptEdits",
     "--add-dir", repo_dir, "--add-dir", results_dir, ...]
   ```
   -> `:269`: `--permission-mode acceptEdits` auto-approves every
      read-only Bash variant call.
   -> `:270`: `--add-dir repo_dir` exposes a cloned external repo
      (attacker-controlled).
   -> Tool set is restricted to `Read` + read-only `Bash(variant:*)`
      subcommands — NO `Write`/`Edit`/full `Bash`/`Agent`. So no host
      mutation/RCE via this path (this is what bounds severity to
      Medium, vs VULN-001).

4. EXPLOITATION: `acceptEdits` (`:269`) auto-approves the read-only
   Bash variants. A crafted repo prompt-injects the agent into running:
   ```
   cat /etc/passwd
   cat ~/.ssh/id_rsa
   find ~ -name "*.pem"
   ```
   `cat`/`find`/`head`/`tail` can read files within (and possibly
   beyond, depending on the CLI sandbox) the `--add-dir` scopes. The
   agent's JSON stdout echoes the read content, which the harness writes
   to `miss_analysis.json` / `MISS_ANALYSIS.md` (local files). No
   network tool (no direct exfiltration); impact bounded to what the
   agent writes into local report files.

5. IMPACT: Local file disclosure. The attacker controls repo content;
   with this defect a crafted repo induces the diagnostic agent to read
   files and surface their contents in the analysis output. Lower than
   VULN-001 (no write/full-Bash/Agent, no network exfil). Different
   entry point (`analyze-misses` vs `scan`) and different tool set —
   separate finding per the anti-merge rule.

## Expected vs Actual

- **Expected (secure):** Run the diagnostic agent with NO `Bash`
  variants (use `Read`/`Grep` only); drop `--permission-mode acceptEdits`;
  scope `--add-dir` to trusted prompt files + the single results dir
  (drop `repo_dir` exposure, or mount read-only in a sandbox).
- **Actual (vulnerable):** `cat`/`find`/`head`/`tail` are auto-approved
  via `acceptEdits` over attacker-controlled repo content, with
  `repo_dir` exposed.

---

*VulnHunter audit artifact.* See the [exploit test](../exploit_tests/test_vuln_006_readonly_bash_diagnostic_disclosure.py) and the [audit report](../README.md). Static trace — not executed under read-only mode.
