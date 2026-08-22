# Partition SG-6 — INJ Class Results

Agent: INJ trace, partition SG-6 (fix skill). Scope: SQL, command, path
traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code
eval/SSTI, file upload.

## Disposition Summary

| # | Disposition | Sink | Notes |
|---|-------------|------|-------|
| B1 | NO-MATCH / DESIGN-INTENT | `parse_results.py:329` README read | CLI results-dir is operator-supplied (design intent). README `content` is regex-extracted into data fields only — no INJ sink in-file. Extracted `location`/`root_cause`/residual text flow downstream (see B6, B10). |
| B2 | SAFE | `parse_results.py:136-171` | `f.name` from `poc/`,`exploit_tests/` iterdir is regex-matched and stored via `str(f)`; no new path is built from the name and no shell arg. Downstream symbol use is `re.escape`'d (see B6). |
| B3 | NO-MATCH | `issue_intake.py:64-83` | Issue body parsed by anchored HTML-comment regexes. `results_dir` marker `([^\s<>]+)` is only string-compared in `enforce_homogeneity`; not used as a filesystem path or any INJ sink within scope. |
| B4 | SAFE | `issue_intake.py:93-123` | `edits`/`snapshot` → returns oldest body string; type-checked (`isinstance str`), no sink. Exits to caller. |
| B5 | DESIGN-INTENT / SAFE | `build_graph.py:117-174` | `--repo-root`/`--work-dir` operator CLI paths, `.resolve()`, used to walk repo + write cache/sidecars (design intent). `--findings` JSON: `vuln_id` constrained by `VULN-\d+` regex before use in `sidecar_dir/{vuln_id}.json` — no traversal. Finding `location` traced in B6. |
| B6 | SAFE | `fallback.py:119-131` grep | `loc`→`sink_symbol`→`callers_of`→`grep_callers_of`: `re.escape(symbol_name)` at :119, `subprocess.run` with argv list (no `shell=True`), resolved Path root. HARDENED (matches known guard status). `blast_radius` is pure dict lookup. |
| B7 | NO-MATCH | `build.py:63-82,316-323` | Repo file bytes → `hashlib.sha256` (content hash) and `graphify` AST extract. Paths use `.resolve()/.relative_to`. No SQL/cmd/path/eval sink in scope. |
| B8 | SAFE | `fallback.py:99-108` | File text → regex `(\w+)` def-name capture → node names; `_enclosing_symbol` read only. Symbol reaches grep via `re.escape` (B6). No injection sink. |
| B9 | SAFE | `query.py:33-36` | Cached graph `json.loads`→`from_dict`; no `eval`/`pickle`. Node `name`/`file` flow to `re.escape`'d grep and dict lookups only. |
| **B10** | **CANDIDATE (CWE-79)** | `delivery.py:139` | Untrusted `residual_vectors` interpolated verbatim into Markdown PR/issue body with no HTML/markdown escape. |

## CANDIDATE

### [VULN-SG6-01] Unescaped residual-vector text injected into PR/issue Markdown body
- **Input**: B10 — finding `residual_vectors` (untrusted scan-report / issue text)
- **Class**: CWE-79 (content/markdown injection in rendered PR/issue)
- **Severity**: Medium (stored injection into GitHub PR/issue body; enables
  link/image/markdown-structure injection, phishing; requires developer to view PR)
- **Location**: `vulnhunter_fix/delivery.py:139` (`render_residual_risk_section`,
  `bullets = "\n".join(f"- {entry}" for entry in residual_vectors)`)
- **Gate 0**: Not a designed feature — these are honesty guards, not a
  markdown-passthrough feature. Rendering attacker text into a body is incidental.
- **Gate 1 (reachable?)**: Production-reachable. `prompts/deliver.md:472-473`
  imports `render_residual_risk_section`/`render_pr_body_with_residuals`; output
  becomes the `gh pr create`/`gh issue create` body.
- **Gate 2a (attacker-controlled?)**: Yes. `residual_vectors` originate from
  finding text (malicious scan report B1, or malicious issue author B3).
- **Gate 2b (sanitization?)**: Only `check_hand_wave` (regex for phrases like
  "tbd"/"properly validated") and tier/residual consistency. Neither escapes
  markdown/HTML metacharacters (`[` `]` `(` `)` `<` `>` `` ` `` `!`). No escape
  on the sink path (contrast the escaped agent path noted in guard status).
- **Gate 3 (new capability?)**: Attacker who controls only finding text gets to
  inject arbitrary markdown/links/images into a PR/issue a maintainer reviews —
  an output surface they otherwise do not control. Do not downgrade on GitHub's
  own sanitizer (downstream infra, not in audited codebase).
- **Entry Point**: Delivery phase (`prompts/deliver.md`) → PR/issue body.
- **Data Flow**: scan README / issue text (B1/B3) → finding `residual_vectors`
  → `render_residual_risk_section` (`delivery.py:139`) →
  `render_pr_body_with_residuals` (:158) → PR/issue body via `gh`.
- **Root Cause**: Residual-vector strings interpolated into Markdown without
  escaping; guards check for hand-wave phrasing, not injection metacharacters.
- **Exploitability**: Practical — a malicious scan report/issue supplies a
  non-FULL tier with a crafted residual entry (e.g. `[click](http://evil)` or an
  image beacon) that renders in the delivered PR/issue body.

## Notes
- No SQL, command, path-traversal, SSRF, XXE, LDAP, code-eval, or file-upload
  sink reached by any assigned input. The only outbound-exec sink (`grep` in
  `fallback.py`) is `re.escape`'d + argv-list (B6, HARDENED).
- `os.execv` (`_skill_bootstrap.py:57`) re-execs the same script under a bundled
  venv with trusted argv — not attacker-controlled; out of INJ scope.
