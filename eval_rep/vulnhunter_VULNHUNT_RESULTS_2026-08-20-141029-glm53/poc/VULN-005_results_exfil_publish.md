# [VULN-005] Repo-steered results content published verbatim under operator identity

**Severity: High (CONFIRMED)** · CWE-1427 (prompt-injection-driven content provenance) · Exploit test: `exploit_tests/test_vuln_005_results_exfil_publish.py`

## Static PoC — data flow trace

1. ENTRY: The scanned repository's own content (README, source comments, issue text
   cited during scanning) reaches the /vulnhunt session's context. The documented
   threat model of this project is that scanned repos are untrusted and will attempt
   prompt injection. The session's output — `README.md`, `poc/`, `exploit_tests/`,
   any file it writes inside `results_dir` — is therefore attacker-steerable prose.

2. PROPAGATION: After the session, the orchestrator treats `results_dir` as trusted
   output. Every scan runs this path (`runner.py:656-702` → session result →
   `__main__.py` publish/issues/manifest stages). No sanitization, provenance
   marker, or content validation is applied between the session and publication —
   the sandbox confines tool *filesystem/network* reach, not what the model writes
   into `results_dir`.

3. SINK: `agent/publish.py:339-343` —
   ```python
   if target.exists():
       shutil.rmtree(target)
   target.parent.mkdir(parents=True, exist_ok=True)
   shutil.copytree(results_dir, target)          # <- entire results dir, verbatim
   ```
   followed by `git add -- rel_path` (:347), `git commit` (:358, author =
   configured `commit_author_name/email`, e.g. "vulnhunter-bot"), and `git push`
   (:370-379) under the **reports token**. The sibling sink posts issue bodies to
   the *target* repo under the **scan token** (`issues.py:960-976`, render path
   `issues_render.render_body`).

4. IMPACT: A prompt-injected repo steers arbitrary attacker-chosen content into the
   (private) destination reports repo — e.g. exfiltrating text, planting fabricated
   findings/reports that downstream `--no-scan --issues` and `--mode=verify` runs
   consume as ground truth (feeds VULN-009/016) — and into public-facing GitHub
   issue bodies posted under the operator's bot identity (phishing markdown,
   fake advisories). The operator's own credentials/identity provide the trust.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_005_results_exfil_publish.py` builds a results dir whose
content is attacker-steered (a README carrying injected instructions plus a planted
`attacker_exfil/loot.md`), then calls the **real** `publish.publish_results` with the
git/HTTP boundary redirected to a local bare "destination repo"
(`ensure_destination_repo` and `inject_token` monkeypatched; every git call between
`copytree` and `push` runs for real). Asserts the pushed destination tree contains
the planted files verbatim under the publish identity. Result: **PASS (static
verification — `copytree(results_dir, target)` at `publish.py:343` has no
allowlist/filter between source and destination; each git step re-read at
`publish.py:283-379`).**

---

[Exploit Test](../exploit_tests/test_vuln_005_results_exfil_publish.py) · [Back to README](../README.md)
