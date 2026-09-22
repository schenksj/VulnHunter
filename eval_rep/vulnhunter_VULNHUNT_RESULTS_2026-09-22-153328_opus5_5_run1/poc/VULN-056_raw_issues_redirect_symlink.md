# VULN-056 Static PoC: The in-place intake shell redirect writes issue JSON through a committed `raw_issues.json` symlink

- Phase 3d sweep instance (same root cause as VULN-054: predictable write in the committed `.vulnhunter-fix/`) | CWE-59 → CWE-94 | Severity: **Medium**. The command is scripted verbatim by the prompt, and the LLM only executes it.
- Preconditions:
   - in-place mode;
   - the attacker authored a commit in the target repo;
   - the Claude Code session writes outside the project without an OS sandbox. The redirect target looks project-relative to the Bash permission check.
- Exploit test: `exploit_tests/test_vuln_056_raw_issues_redirect_symlink.py` (NOT EXECUTED; static verdict PASS, using a fake `gh` and a canary rc file under tmp_path)

1. **ENTRY.** The attacker commits `.vulnhunter-fix/raw_issues.json` as a symlink, for example to `../../../.bashrc`.
2. **PROPAGATION.** parse_issues.md:76-82 (Step 1 discovery, run on every in-place run) is `gh issue list --repo "$OWNER_REPO" --label vulnhunter ... --json number,url,title,body > .vulnhunter-fix/raw_issues.json`.
3. **SINK.** The shell `>` redirect at parse_issues.md:82 follows the link and truncates the target. It then writes the JSON of every labelled issue: titles and bodies. Step 2 (parse_issues.md:118) reads the same path back, so the run continues normally and the change goes unnoticed.
4. **IMPACT.**
   - Issue titles and bodies are finding text. That text is derived from the repo and passes through the VULN-034 sanitizer, which leaves `$(` alone, or it is written by anyone who can label.
   - That text becomes a JSON string inside a line of the rc file. Bash expands `$(...)` in double-quoted words, so the next shell the operator opens runs attacker commands.
- **Fix:**
   - Before any write, refuse to use a `.vulnhunter-fix/` that is tracked (`git ls-files --error-unmatch`) or that contains symlinks.
   - Write to a `mktemp` file and pass its path. Do not redirect into a fixed name.

---

**Report footer.** Exploit test: [test_vuln_056_raw_issues_redirect_symlink.py](../exploit_tests/test_vuln_056_raw_issues_redirect_symlink.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
