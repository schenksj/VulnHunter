# Partition SG-6 — NAV Class Results

**Agent:** NAV trace (SG-6)
**Class group:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution.

## Context

`vulnhunter-fix` is a **local, single-operator CLI tool** (parse scan results → build code graph → deliver PR/GitHub issue). It has:
- No HTTP request handlers, no web framework, no routes/middleware.
- No authentication or authorization layer (Phase 1 auth fields effectively all-NONE).
- No multi-principal / multi-tenant resources — the operator acts on their own checkout.
- No outbound identity/security-signal headers, no session/JWT/cookie handling.
- No request-body DTO with role-restricted fields (Request Body Gate N/A — no HTTP body deserialization into a persistence model).
- No resource IDs selecting an authorization scope (Resource ID Gate N/A).

**Missing Auth Assessment (all-NONE model):** every entry point is self-service — the caller IS the subject (runs the tool on their own machine against a repo they chose). No endpoint mutates/reads resources scoped to distinct principals. Per phase2_class_nav.md, self-service initiation is NOT a finding. No CWE-306/862 gap: there are no sibling handlers with auth checks to diverge from.

The real sinks in this partition are **INJ-class**: markdown/PR-body injection (B10, CWE-79), path traversal in file discovery (B2/B7/B8, CWE-22), and a (hardened) grep sink (B6). None are NAV.

## Dispositions

| # | Disposition | Reason |
|---|-------------|--------|
| B1 | NO-MATCH | CLI results-dir + README content → regex finding extraction / SHA-256 vulnfix_key hashing. No auth/IDOR/CSRF sink. (Content later reaches PR markdown = INJ, tracked at B10.) |
| B2 | CROSS-CLASS (B2, `scripts/parse_results.py:129-173`, INJ) | Repo dir-listing filenames used to build file paths — path-traversal is INJ (CWE-22), not NAV. |
| B3 | NO-MATCH | GitHub issue body → anchored marker regexes (`vulnfix-key` 16-hex, `VULN-\d{3}`, results-dir), normalized `.lower()/.upper()`. Markers are idempotency correlators, not auth credentials; no authz decision keys off them. |
| B4 | NO-MATCH | `reconstruct_original` (GraphQL edits/snapshot) is documented unused and only returns the oldest body snapshot as a string; no NAV sink. Not an identity/trust boundary in a multi-user sense. |
| B5 | NO-MATCH | CLI args + findings JSON → graph build. No auth/IDOR sink. |
| B6 | CROSS-CLASS (B6, `graph/fallback.py:119-131`, INJ) | Finding `location` → `sink_symbol` → grep regex; `re.escape`'d, argv list (no shell). INJ-class sink, and already HARDENED. Not NAV. |
| B7 | NO-MATCH | Repo file contents / root_dir → graph build (`p.read_bytes`). Path/traversal concern is INJ; no NAV sink. |
| B8 | NO-MATCH | Repo file contents → fallback graph (`read_text`). INJ scope at most; no NAV sink. |
| B9 | NO-MATCH | Cached graph JSON → `load_graph`. Local cache deserialization; no NAV sink. |
| B10 | CROSS-CLASS (B10, `vulnhunter_fix/delivery.py:139-163`, INJ) | Untrusted residual vectors interpolated into PR/issue Markdown with no HTML/markdown escaping — markdown/HTML injection (CWE-79), INJ class. Per partition guard notes, this is the WEAK path. |

## Summary
- CANDIDATE (NAV): none
- SAFE (NAV sinks): none (no NAV sinks present in partition)
- NO-MATCH: B1, B3, B4, B5, B7, B8, B9
- CROSS-CLASS → INJ: B2 (CWE-22), B6 (CWE-22/78, hardened), B10 (CWE-79)
- DESIGN-INTENT: none

No NAV-class (CSRF / IDOR / auth-bypass / identity-spoofing / mass-assignment / confused-deputy) vulnerabilities: the tool has no authentication, authorization, or cross-principal boundary for these classes to apply to.
