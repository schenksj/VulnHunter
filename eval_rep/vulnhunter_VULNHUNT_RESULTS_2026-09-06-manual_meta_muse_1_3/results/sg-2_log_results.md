# SG-2 LOG trace results (Race / Cache / Credential-scope / Resource-exhaustion / Prototype-pollution / Crypto / Integer-overflow)

Scope files read: `verify.py`, `_github_verify.py`, `_body_reconstruct.py`, `verify_extract.py`, `verify_refs.py`, `verify_resolve.py`, `verify_runner.py`, `verify_post.py`, `clone.py`, `issues_remote_report.py`, `_url.py`, `config.py`, `auth.py`, `token_client.py`, `_llm.py`.

## Per-input dispositions

- #2 (issue URLs): SAFE — operator-local trusted origin (Gate 2a eliminates); target-clone token attach uses `allowed_path_prefixes=None` by design for operator-supplied URL.
- #4 (verify CLI flags): SAFE — `commit` constrained to hex-SHA regex (`clone.py:28,205-208`); scratch dir contained via `_contained_run_dir` (`verify.py:751-764`).
- #5 (audit/repo-props flags): NO-MATCH — reaches audit JSONL writes only; no LOG-class sink.
- #6/#7 (env overlay / TOML): SAFE — operator-trusted origin; resource bounds have fail-closed defaults (`config.py:813-833`); TLS never disableable (`auth.py:53-58`).
- #12 (issue-body markers): CROSS-CLASS (sink `verify_resolve.py:236 stage_report`, suspected class: NAV/trust — CWE-345 report-selection skew is documented accepted risk, wrapper's job, `verify_resolve.py:218-232`). LOG: path-traversal blocked (`verify_extract.py:88-95,136-140`).
- #13 (issue comments): CROSS-CLASS (sink LLM prompt via `comments.md` / `verify_refs.py:132-139`, suspected class: INJ prompt-injection). LOG resource side SAFE — pagination + byte caps (`_github_verify.py:34-42,273-330`).
- #14 (userContentEdits diffs): CROSS-CLASS (sink reconstructed-body marker extraction, `verify.py:556-579`, suspected class: NAV/trust). LOG resource side SAFE — per-edit + cumulative caps (`_github_verify.py:505-531`).
- #15 (issue events): NO-MATCH — timestamps/actors flow to narrative text only; no LOG sink.
- #16 (repo_hint strings): CANDIDATE — see [VULN-SG2-01] below (`_url.py:63-77`).
- #20 (LLM JSON outputs): CANDIDATE — same sink as #16; LLM-derived hints funnel through `resolve_repo_hint` + token-scoped clone (`verify.py:895-913`, `verify_refs.py:164-199`). Shape-coercion truncates excerpt but not `reason`; bounded by model output.
- #21 (repo-properties values): NO-MATCH — operator org config to findings stream; no LOG sink.
- #22 (git remote metadata): NO-MATCH — not consumed by in-scope verify files for security decisions.
- #23 (broker token files): SAFE — privileged operator-daemon origin; tokens never logged (only host label, `clone.py:105`); origin remote scrubbed post-clone (`clone.py:145-164`); `redact()` covers audit surface (`_url.py:28-48`).
- #24 (OAuth token response): SAFE — internal operator-IdP origin (Gate 2a); `expires_in` only affects refresh timing (`auth.py:144-148`).
- #26 (additional-repo checkouts): CROSS-CLASS (sink skill LLM context via staged checkouts, suspected class: INJ prompt-injection). LOG clone-target selection is #16's CANDIDATE.

## Candidate(s)

#### [VULN-SG2-01] Token path-prefix scope bypass via dot-segments (CWE-441)
- **Input**: #16 repo_hint strings (URL-shaped hints from untrusted comments via #20 LLM extraction); #20 same sink.
- **Class**: CWE-441 (confused deputy — credential scope over-permissioning)
- **Severity**: High (operator credential attached across trust boundary; downgraded exploitability — requires operator-configured aliases + allow-listed attacker-influenced host)
- **Location**: `vulnhunter-agent/agent/_url.py:63-77` (`_path_is_authorized`), enforced at `_url.py:116-119`, consumed by `clone.py:98-103,239-244` with prefixes from `verify_resolve.py:103-122`, wired in `verify.py:910-912`.
- **Gate 0**: Pass — token scoping is an explicit security control, not a feature parameter.
- **Gate 1**: Reachable — production caller `verify.py:_process_clone_request` passes attacker-influenced resolved URLs with restricted prefixes.
- **Gate 2a**: Attacker-controlled — hint originates from issue/PR comments (untrusted) via LLM extraction; URL-shaped hints on allow-listed hosts resolve as-is (`verify_resolve.py:89-93`).
- **Gate 2b**: No effective sanitization — `_normalize_repo_path` strips slashes/`.git` but never resolves `.`/`..` dot-segments; `victim/../evil/repo` startswith `victim/` → authorized. Percent-encoding fails closed (not decoded), case mismatch fails closed.
- **Gate 3**: New capability — attacker causes the operator `scan` token to be sent to an attacker-influenced path/host (e.g. `https://<allow-listed-evil-host>/victim/../evil/repo`), disclosing the bearer to infrastructure the operator never authorized. Comment authorship alone gives no such credential.
- **Entry Point**: `--mode=verify` pre-flight (`verify.py:842-918`).
- **Data Flow**: issue comment (#13) → `extract_cross_repo_references` (#20) → `resolve_repo_hint` (`verify_resolve.py:63-100`) → `clone_additional_repo` → `shallow_clone` → `inject_token` → `_path_is_authorized` (`_url.py:63-77`) → token-bearing git clone (`clone.py:118-123`).
- **Root Cause**: Path-prefix authorization compares raw (non-dot-normalized) URL paths, so `..` segments satisfy a victim prefix while the request routes to an attacker path.
- **Exploitability**: Conditional — needs (a) operator `repo_aliases`/`token_path_prefixes` configured (else attachment denied entirely) and (b) an allow-listed host the attacker can observe (e.g. attacker-controlled host in `allowed_clone_hosts`, or same-host redirect capture). Suggested fix: normalize dot-segments (`posixpath.normpath`) + reject paths containing `..` before prefix comparison in `_normalize_repo_path`.

## Absent-input analysis (mandatory)

- Missing `repo_aliases`/prefixes → empty tuple denies ALL token attachment (fail closed, `clone.py:73-77`, `_url.py:116-119`). Missing/empty hint → `None` (fail closed, `verify_resolve.py:86-100`). Non-allow-listed URL host → `None` (fail closed). No comments → pre-flight skipped, skill R6/R2 handles (fail closed). No edits → current body used (normal path). No `commit` → HEAD clone (intended). No fail-open conditional-validation bypass found. Single-auth path (scan token); no multi-auth branches to enumerate.

## Notes for Phase 2b

- No crypto sinks with attacker control found (TLS hardening is non-disableable; `hashlib.sha256` uses are non-security: dedup key `issues_extract.py:121`, subdir fallback `verify.py:1061`).
- No race-condition, cache-isolation, integer-overflow (Python ints; no user-sized allocations outside capped pagination), or prototype-pollution (Python, no deep-merge of untrusted input) findings. Regexes (`verify_extract.py:77-95`) are linear, no ReDoS.
- Completeness: all 15 assigned inputs dispositioned above.
