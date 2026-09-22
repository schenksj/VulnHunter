# VULN-055 Static PoC: A per-finding graph sidecar is written through a repo-committed symlink

- Phase 3d sweep instance (same root cause as VULN-054, different sink) | CWE-59 | Severity: **Low**. This is redundant with VULN-054 in the same run, but it is an independent write site with its own fix.
- Preconditions: in-place mode, and the attacker authored a commit in the target repo. The attacker also has to guess one finding id. `VULN-001` exists in any run that has at least one finding.
- Exploit test: `exploit_tests/test_vuln_055_graph_sidecar_symlink_write.py` (NOT EXECUTED; static verdict PASS, using a canary file under tmp_path)

1. **ENTRY.** The attacker commits `.vulnhunter-fix/graph_context/VULN-001.json` as a symlink to a host file.
2. **PROPAGATION.**
   - build_graph.py:161-162 `sidecar_dir = work_dir / "graph_context"`, then `mkdir(exist_ok=True)`.
   - For each finding, `_build_sidecar` normalises the id to `VULN-\d+` (build_graph.py:66-70). That blocks path traversal but does not stop link-following.
3. **SINK.** build_graph.py:173-174 runs `sidecar_path.write_text(json.dumps(sidecar, indent=2))`. It follows the link and overwrites the target.
4. **IMPACT.** A host file is overwritten with sidecar JSON. `callers_of_sink` and `blast_radius` hold repo-derived `file:function` strings, so they carry the same `$(...)` payload as VULN-054 into a shell rc target.
- **Fix:** Use the same `O_NOFOLLOW`/refuse-symlink helper as VULN-054, and reject a committed or symlinked `graph_context/`.

---

**Report footer.** Exploit test: [test_vuln_055_graph_sidecar_symlink_write.py](../exploit_tests/test_vuln_055_graph_sidecar_symlink_write.py) (NOT RUN: read-only scan, static verdict PASS) | Back to report: [../README.md](../README.md)
