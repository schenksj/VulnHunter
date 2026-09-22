# VULN-006 Static PoC: Verify agent's unscoped Read plus symlinked repo content reaches host files

- Phase 2b: CAND-049 | CWE-22 / CWE-59 / CWE-1427 | Severity: **High**
- Preconditions: an unauthenticated commenter on a closed finding issue that the operator verifies, with the default config. The final disclosure depends on the model complying with narrative steering.
- Exploit test: `exploit_tests/test_vuln_006_verify_unscoped_read_symlink.py` (NOT EXECUTED; static verdict PASS for the host-side policy; the model step is simulated)

1. **ENTRY.**
   - The commenter's post-close narrative names a hint repo they control on the allowed host (`https://github.com/outsider/fork`). That repo contains `docs.md` committed as a symlink to a host path.
   - Other sources of symlinks: the target repo itself, or the staged report (VULN-033).
2. **PROPAGATION.**
   - build_narrative (verify_extract.py:194-237) includes the comment.
   - resolve_repo_hint (verify_resolve.py:63-100) accepts the allowed-host URL.
   - clone_additional_repo clones it under the run dir, unauthenticated.
   - The kickoff prompt directs the agent to read `repo/` and the hint clones.
3. **SINK.** verify_runner.py:266-279: `tools=allowed_tools=[Read, Write, Edit, Glob, Grep, Agent]` with no path rules, `permission_mode=config.scan.permission_mode` (acceptEdits), and no `permissions` block in `--settings` (build_settings.py:218-222). A Read of `docs.md` is auto-approved and returns the link target. No `is_symlink`/`islink` check exists in agent/.
4. **IMPACT.** Host file content can be transcribed into `issue_comment_md` and posted on the issue by verify_post.py:150-157 (VULN-039 channel). The unauthenticated commenter reads operator host secrets.

---

**Report footer.** Exploit test: [test_vuln_006_verify_unscoped_read_symlink.py](../exploit_tests/test_vuln_006_verify_unscoped_read_symlink.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
