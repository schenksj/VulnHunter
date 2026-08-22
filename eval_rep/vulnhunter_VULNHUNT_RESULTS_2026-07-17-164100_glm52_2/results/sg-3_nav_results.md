# Partition SG-3 — NAV Trace Results

**Class group**: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
**Scope**: `vulnhunter-fix/scripts/*.py` + `vulnhunter-fix/vulnhunter_fix/` — local CLI gate/validation/lint scripts invoked via `main(sys.argv)` / argparse.
**Threat model**: app-layer auth, caller identity binding, per-resource authorization = all NONE (local CLI tools operating on operator-supplied paths/branches). No HTTP layer, no sessions, no CSRF tokens, no request bodies, no identity/security-signal headers set on outbound calls within this scope.

## Summary

No NAV-class sinks exist in this partition. The scripts are offline CLI linters/validators operating on operator-supplied paths, branches, and JSON files. There are:
- No HTTP endpoints → no CSRF surface (CWE-352), no request bodies → no mass assignment (CWE-915), no parameter pollution.
- No session/JWT/token validation logic → no auth bypass, no CVB on session binding, no identity spoofing.
- No outbound identity or security-signal headers constructed from input → no CWE-290 security-signal/identity spoofing.
- No per-resource authorization decisions binding a resource ID to a caller → no IDOR (CWE-639) ownership check to bypass.
- No service-account outbound calls carrying machine credentials + user identity → no confused deputy (CWE-441).

The sinks the inputs DO reach are all INJ-class (path traversal CWE-22, argument/flag injection CWE-88, JSON deserialization). These are flagged CROSS-CLASS below.

## Input Dispositions

### Input #27 — CLI args (argparse `Namespace`: paths, branch, base_ref, findings paths)
- **NAV disposition**: NO-MATCH (#27) — does not reach any NAV-class sink. CLI args flow to file paths, git refs, and script argv tails; these reach INJ-class sinks only.
- **CROSS-CLASS** (#27, `vulnhunter-fix/scripts/check-committed-test-naming.py:80`, suspected class: INJ) — `--base` (operator-supplied in CI / PR-influenced) reaches `git rev-parse --verify --quiet <cand>` and `git diff <ref>...HEAD` (`:117`) with no flag-injection guard (`_looks_like_ref` is NOT applied here, contrast `check-scope.py:23-25`). CWE-88 argument injection. (Note: argv is a list, no shell; but a `--`-prefixed value may be honored as a git flag.)
- **CROSS-CLASS** (#27, `vulnhunter-fix/scripts/run-gates.py:293`, suspected class: INJ) — `_run([sys.executable, script, *argv_tail])` dispatches second-order argv built from JSON-loaded fields; indirect dispatch / argv-injection concern.
- **Gate 0**: CLI args are operator-controlled by design (threat model: "Attacker does NOT control the script argv flags directly (operator)"); in CI the `--base` value can be PR-influenced. Either way these are INJ-class concerns, not NAV.
- **Reachability (Gate 1) for any NAV path**: N/A — no NAV sink present.

### Input #28 — config file `collaborators.json` (read by `clone_repo.sh:61` + scripts)
- **NAV disposition**: NO-MATCH (#28) — collaborator list is consumed as data (membership checks), not as an identity assertion or authorization credential. It does not flow into any outbound identity header, session binding, or resource-ownership check. No NAV sink reached.
- **Trust**: config (attacker does NOT control per threat model).
- **Cross-class**: none identified in NAV scope; if collaborators data reached an injection sink that would be an INJ agent matter, but no such flow was identified here for NAV.

### Input #29 — second-order scan-result/finding JSON (`parse_results.py:373`, `sweep-root-causes.py:116`, `build_graph.py`, validators)
- **NAV disposition**: NO-MATCH (#29) — finding JSON contents (cwe, location, vuln_id, severity, clusters) flow into parsing, CWE-class routing tables, graph building, and jsonschema validation. None of these constitute a NAV-class sink: no CSRF check, no IDOR ownership check, no identity/session header construction, no mass-assignment body, no authz decision. The CWE-class routing (`sweep-root-causes.py:34-44`) merely classifies findings into buckets (e.g. `639: "authz"`) — it does not enforce authorization.
- **CROSS-CLASS** (#29, `vulnhunter-fix/scripts/validate-verification.py:100,104`, suspected class: INJ) — `file` extracted from PR-body citation via `CITATION_RE=([^:()]+):(\d+)` (`:49`) → `p = worktree / file` → `p.open("r")` (`:104`). Path traversal CWE-22; regex does not anchor against `../` or absolute paths. (PR body is the second-order attacker-controlled source in CI.)
- **CROSS-CLASS** (#29, `vulnhunter-fix/scripts/sweep-root-causes.py:146`, suspected class: INJ) — `triage_dir / f"{vuln_id}.json"` path built from finding-JSON `vuln_id`; safety depends on the upstream `VULN-\d+` constraint holding. Verify-constraint item, INJ.
- **CROSS-CLASS** (#29, `vulnhunter-fix/scripts/build_graph.py:173`, suspected class: INJ) — `sidecar_dir / f"{sidecar['vuln_id']}.json"` (constrained `VULN-\d+` `:67`). INJ verify-constraint.
- **CROSS-CLASS** (#29, json.loads sites `cluster_score.py:157`, `sweep-root-causes.py:116,127,150`, `vulnhunter_fix/graph/query.py:35`, `build.py:89`, suspected class: INJ) — deserialization of attacker-influenced scan-result/LLM JSON. INJ-class.

## Absent-Input / Conditional Validation Bypass (CVB) Analysis

Per the mandatory absent-input check: for each inventory input that gates a security-critical block (auth, authorization, session validation, CSRF, rate limiting), does omitting it cause fail-open?

- **No security-critical blocks gated on input presence** exist in this partition's scripts. There are no `if (cookie/header/token) { validate(); }` patterns guarding auth/session/CSRF/rate-limit logic — because these CLI scripts perform no such validation. The only "fail closed" logic found (`run-gates.py:297-304`, `missing = [g for g in REQUIRED_GATES if ...]`) is a gate-completeness check (fail closed if a required gate contributed zero invocations) — a linter correctness feature, not an auth/session/CSRF check, and not gated on a security-input presence. No CVB candidate (CWE-306).

## Post-Trace Audit: Authorization Helper Coverage

Per the mandatory audit: compare auth/authorization calls across handlers; any handler missing authz helpers while siblings have them → CWE-306/862 candidate.

- **N/A.** These are not HTTP handlers/controllers; there are no auth decorators, role guards, or permission annotations, and no sibling-handler comparison applies. `check_repo_access.sh` invokes `gh api` for repo push permission, but that is a shell script outside the Python-script scope and is not an application-layer authz check bypassable via the inventory inputs. No NAV auth-helper-coverage gaps.

## Conclusion

- **NAV CANDIDATE count: 0**
- **NO-MATCH**: #27, #28, #29 (no NAV-class sinks reached; scope is offline CLI tooling with all-NONE auth threat model).
- **CROSS-CLASS (INJ)** flagged for: `validate-verification.py:100,104` (CWE-22), `check-committed-test-naming.py:80,117` (CWE-88), `run-gates.py:293` (argv dispatch), `sweep-root-causes.py:146` / `build_graph.py:173` (path build from JSON), `json.loads` sites (deserialization). All routed to the INJ trace agent's class group.
- **CVB findings: 0** — no security-critical blocks gated on input presence.
- **Auth-helper-coverage gaps: 0** — CLI scripts, no HTTP handlers.
