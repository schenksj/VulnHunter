[VULN-019] Static PoC: Symlinked README.md read into extractor prompt on --no-scan (CWE-59) — MEDIUM

READ-ONLY AUDIT — static data flow trace, not executed.

Shares root cause RC-11 (no symlink screening on downloaded report trees) with
VULN-011, but a DISTINCT sink and flow: VULN-011 is copytree-follows-symlink on
the verify staging path (verify_resolve.py:252); this candidate is
read_text-follows-symlink on the `--no-scan --issues` extraction path
(issues_extract.py:195-198). Anti-merge rule: different sink, different
delivery flow, different fix location — separate finding.

Precondition: attacker has write access to the publish destination repo
(established per VULN-011 threat model) and the operator runs
`--no-scan --issues`.

1. ENTRY: Attacker commits to the publish dest repo under
   `<source_owner>/<source_name>/`:

     ~~~_VULNHUNT_RESULTS_2026-99-99-999999/
       README.md -> /Users/operator/.aws/credentials   (SYMLINK)

   Git checkout materializes symlinks as symlinks by default; `~`-prefixed
   basename wins the newest-by-name selection.

2. PROPAGATION:
   -> agent/issues_remote_report.py:112-131  clone + sparse-checkout +
      `git checkout` — symlinks preserved on disk
   -> agent/issues_remote_report.py:140-144  candidates: `p.is_dir() and
      (p / "README.md").is_file()` — Path.is_file() FOLLOWS symlinks, so the
      symlinked README satisfies the validity check (already noted in
      VULN-011's PoC for the verify twin of this check at :266)
   -> agent/issues_remote_report.py:152-163  newest = max(...); DownloadedReport
      returned. NO symlink screening anywhere between match and read —
      `grep -rn "is_symlink|symlink" agent/` returns zero matches.
   -> agent/__main__.py:997,1022  results_dir = download.path;
      issues_extract.extract_findings(results_dir, ...)

3. SINK:
   -> agent/issues_extract.py:195-198
        readme = results_dir / "README.md"
        if not readme.is_file(): ...          # follows symlink — passes
        content = readme.read_text(...)       # follows symlink — READS
                                              # /Users/operator/.aws/credentials
   -> agent/issues_extract.py:200-206  full file content interpolated verbatim
      into the extractor LLM user message ("----- BEGIN REPORT -----").

4. IMPACT/EXFIL: Arbitrary operator-local file read with an LLM-mediated exfil
   channel: the extractor's JSON finding fields are derived from the prompt
   content and are rendered into issue bodies (issues_render.render_body,
   issues.py:961-976) posted to the attacker-visible source-repo issue tracker.
   The render sanitizer neutralizes markup but preserves TEXT, so quoted file
   content survives into the public issue. Fidelity is lossier than VULN-011's
   deterministic copy (the LLM must volunteer target content into schema
   fields), which calibrates this to MEDIUM rather than High: local file read,
   probabilistic exfil channel, publish-dest-write precondition.


---

**Exploit test**: [exploit_tests/test_vuln_019_symlinked_readme_extractor_prompt.py](../exploit_tests/test_vuln_019_symlinked_readme_extractor_prompt.py) (NOT RUN — read-only audit) · **Back to report**: [README.md](../README.md)
